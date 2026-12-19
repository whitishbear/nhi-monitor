// Looks for machine credentials on disk, in every git repo under SCAN_ROOTS:
//
//   1. Exact copies of known secrets: every Keycloak client secret (read
//      through view-clients) and every value at a declared secretLocation in
//      policy/inventory.json. A copy where the inventory doesn't expect one
//      is a leak (in git), a near-leak (untracked and not ignored: one
//      `git add -A` away) or sprawl (an ignored file nobody declared).
//   2. Files that should never be in git (.env, *.tfstate, private keys),
//      tracked or not ignored.
//   3. Credential-shaped strings (Okta SSWS, Entra ID secrets, Brevo keys,
//      Cloudflare tunnel tokens, private keys, NAME_SECRET=<long value>) in
//      tracked files and in the whole git history.
//
// Values stay in memory. Results name the file, the variable and the
// identity, never the value. A line with "nhi-monitor:allow" is skipped.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';

const SENSITIVE_FILE = /(^|\/)(\.env(\.[^/]+)?|[^/]+\.tfstate(\.backup)?|[^/]+\.(pem|key|p12|pfx)|credentials\.json)$/;
const SAFE_FILE = /(^|\/)\.env\.(example|sample|template)$/;
const STATE_FILE = /\.tfstate(\.backup)?$/;
const MAX_BYTES = 2 * 1024 * 1024;

export const PATTERNS = [
  { rule: 'okta-api-token', re: /\b00[A-Za-z0-9_-]{40}\b/ },
  { rule: 'entra-client-secret', re: /(?:^|[^A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])/ },
  { rule: 'brevo-key', re: /\bx(?:smtp|key)sib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b/ },
  { rule: 'cloudflare-tunnel-token', re: /\beyJhIjoi[A-Za-z0-9+/=_-]{80,}/ },
  { rule: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/ },
  { rule: 'secret-assignment', re: /\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|SMTP_KEY)\s*[:=]\s*["']?[A-Za-z0-9_+/=.~-]{20,}/ },
];

const git = (cwd, args) =>
  execFileSync('git', ['-c', 'safe.directory=*', '-c', 'core.quotepath=off', ...args], { cwd, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
const files = (cwd, args) => git(cwd, ['ls-files', '-z', ...args]).split('\0').filter(Boolean);

/** Every git repo directly under each root (and the root itself if it is one). */
export function findRepos(roots) {
  const out = new Map();
  for (const root of roots) {
    if (!existsSync(root)) continue;
    const add = (dir) => existsSync(join(dir, '.git')) && out.set(basename(dir), dir);
    add(root);
    for (const name of readdirSync(root)) {
      const dir = join(root, name);
      try { if (statSync(dir).isDirectory()) add(dir); } catch { /* unreadable */ }
    }
  }
  return out; // repo name -> path
}

/** "jml-scim/.env:JML_CLIENT_SECRET" -> { repo, file, variable } */
export function parseLocation(loc) {
  const m = /^([^/]+)\/(.+?)(?::([A-Za-z_][A-Za-z0-9_]*))?$/.exec(loc);
  return m ? { repo: m[1], file: m[2], variable: m[3] ?? null } : null;
}

/** NAME=value lines of a .env file. */
export function parseEnv(text) {
  const out = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && !line.trimStart().startsWith('#')) out.set(m[1], m[2].replace(/^(['"])(.*)\1$/, '$2'));
  }
  return out;
}

/** "okta=abc,entra=def" holds two secrets; most values hold one. */
const valuesOf = (v) => (v.includes(',') ? v.split(',').map((p) => p.replace(/^[A-Za-z0-9_-]+=/, '')) : [v]).filter((s) => s.length >= 8);

/**
 * Secret values from the declared locations on disk, so that Entra, Okta and
 * declared secrets (which no API returns) can be traced too. Also reports
 * declared locations whose copy differs from Keycloak's live secret.
 */
export function readDeclaredSecrets(inventory, repos, live) {
  const values = new Map(); // nhi id -> Set of values
  const locations = [];
  for (const e of inventory.nhis) {
    for (const loc of e.secretLocations || []) {
      const l = parseLocation(loc);
      const dir = l && repos.get(l.repo);
      const path = dir && join(dir, l.file);
      let value = null;
      if (path && existsSync(path) && l.variable) value = parseEnv(readFileSync(path, 'utf8')).get(l.variable) || null;
      locations.push({ nhiId: e.id, location: loc, found: !!value, matchesLive: live.has(e.id) && value ? valuesOf(value).includes(live.get(e.id)) : null });
      if (value) for (const v of valuesOf(value)) (values.get(e.id) ?? values.set(e.id, new Set()).get(e.id)).add(v);
    }
  }
  for (const [id, v] of live) (values.get(id) ?? values.set(id, new Set()).get(id)).add(v);
  return { values, locations };
}

function lineHits(text, known, allowAssign) {
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.includes('nhi-monitor:allow')) continue;
    for (const [nhiId, vals] of known) {
      for (const v of vals) if (line.includes(v)) out.push({ type: 'known-secret', nhiId, line: i + 1, variable: /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*[=:]/.exec(line)?.[1] ?? null });
    }
    if (allowAssign && !out.some((h) => h.line === i + 1 && h.type === 'known-secret')) {
      for (const p of PATTERNS) if (p.re.test(line)) out.push({ type: 'pattern', rule: p.rule, line: i + 1, variable: /\b([A-Z][A-Z0-9_]*)\s*[:=]/.exec(line)?.[1] ?? null });
    }
  }
  return out;
}

export function scanRepos({ roots, inventory, liveSecrets = new Map() }) {
  const repos = findRepos(roots);
  const { values: known, locations } = readDeclaredSecrets(inventory, repos, liveSecrets);
  const declared = new Set();
  for (const e of inventory.nhis) for (const loc of e.secretLocations || []) {
    const l = parseLocation(loc);
    if (l) declared.add(`${e.id}|${l.repo}/${l.file}`);
  }
  const hits = [];
  const errors = [];

  for (const [repo, dir] of repos) {
    try {
      const tracked = files(dir, []);
      const untracked = files(dir, ['--others', '--exclude-standard']);
      const ignored = files(dir, ['--others', '--ignored', '--exclude-standard', '--directory']).filter((f) => SENSITIVE_FILE.test(f) && !f.endsWith('/'));
      const where = new Map([...tracked.map((f) => [f, 'tracked']), ...untracked.map((f) => [f, 'untracked']), ...ignored.map((f) => [f, 'ignored'])]);

      for (const [file, w] of where) {
        const sensitive = SENSITIVE_FILE.test(file) && !SAFE_FILE.test(file);
        if (sensitive && w !== 'ignored') hits.push({ type: 'sensitive-file', repo, file, where: w });
        const path = join(dir, file);
        let text;
        try {
          if (!existsSync(path) || statSync(path).size > MAX_BYTES) continue;
          const buf = readFileSync(path);
          if (buf.includes(0)) continue; // binary
          text = buf.toString('utf8');
        } catch { continue; }
        for (const h of lineHits(text, known, w !== 'ignored' && !SAFE_FILE.test(file))) {
          if (h.type === 'known-secret' && declared.has(`${h.nhiId}|${repo}/${file}`)) continue; // where it belongs
          hits.push({ ...h, repo, file, where: w, state: STATE_FILE.test(file) });
        }
      }

      // Whole history: secrets deleted later are still in every clone.
      if (tracked.length || untracked.length) {
        let log = '';
        try { log = git(dir, ['log', '--all', '-p', '--no-color', '--no-ext-diff', '-U0', '--format=@@commit %H']); } catch { /* no commits yet */ }
        let commit = null;
        let file = null;
        const seen = new Set(hits.map((h) => `${h.type}|${h.nhiId ?? h.rule}|${h.file}`));
        for (const line of log.split('\n')) {
          if (line.startsWith('@@commit ')) { commit = line.slice(9); continue; }
          if (line.startsWith('+++ ')) { file = line.startsWith('+++ b/') ? line.slice(6) : null; continue; }
          if (!file || !line.startsWith('+')) continue;
          for (const h of lineHits(line.slice(1), known, !SAFE_FILE.test(file))) {
            const key = `${h.type}|${h.nhiId ?? h.rule}|${file}`;
            if (seen.has(key)) continue;
            seen.add(key);
            hits.push({ ...h, line: null, repo, file, where: 'history', commit: commit?.slice(0, 12) ?? null, state: STATE_FILE.test(file) });
          }
        }
      }
    } catch (err) {
      errors.push({ repo, error: err.message.split('\n')[0] });
    }
  }
  return { repos: [...repos.keys()], hits, locations, errors, knownCount: [...known.values()].reduce((n, s) => n + s.size, 0) };
}
