// npm run discover | findings | inventory | watch | scan | rotate | disable | enable | report | verify-log
// Options: --now 2027-02-01T09:00:00Z (rehearse a later date), --hr <csv> (what-if HR file),
//          --no-scan, --once (watch), --yes (skip the typed confirmation)
import { createInterface } from 'node:readline/promises';
import { verifyAudit } from './audit.js';
import { loadConfig } from './config.js';
import { keycloakConnector, keycloakRotator } from './connectors/keycloak.js';
import { openDb } from './db.js';
import { discover } from './discover.js';
import { openFindings } from './findings.js';
import { inventoryRows } from './inventory-view.js';
import { mailer } from './mail.js';
import { setClientEnabled } from './remediate/disable.js';
import { rotate, rotationPlan } from './remediate/rotate.js';
import { writeReport } from './report.js';
import { scanRepos } from './scan/repos.js';
import { watchOnce } from './watch.js';

const [cmd, ...rest] = process.argv.slice(2);
const flags = {};
const args = [];
for (let i = 0; i < rest.length; i++) {
  if (['--yes', '--once', '--no-scan'].includes(rest[i])) flags[rest[i].slice(2)] = true;
  else if (rest[i].startsWith('--')) flags[rest[i].slice(2)] = rest[++i];
  else args.push(rest[i]);
}
const now = flags.now ? new Date(flags.now) : new Date();
if (Number.isNaN(now.getTime())) throw new Error('--now must be a date like 2027-02-01T09:00:00Z');

const cfg = loadConfig();
const db = openDb(cfg.dbPath);
const send = mailer(cfg);
const sevPad = (s) => s.padEnd(8);

function printFindings(list) {
  for (const f of list) console.log(`  ${sevPad(f.severity)} ${f.check_id.padEnd(21)} ${f.message}`);
  if (!list.length) console.log('  (none)');
}

async function confirm(question) {
  if (flags.yes) return true;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const answer = await rl.question(`${question} Only "yes" is accepted: `);
  rl.close();
  return answer.trim() === 'yes';
}

function needClient() {
  const clientId = args[0];
  if (!clientId) throw new Error(`Usage: npm run ${cmd} -- <keycloak client id>`);
  return clientId;
}

switch (cmd) {
  case 'discover': {
    const r = await discover(db, cfg, send, { now, actor: 'cli', scan: !flags['no-scan'], hrCsv: flags.hr });
    console.log(`Discovery ${r.snapshotId}: ${r.nhis.length} machine identities from ${r.sources.filter((s) => s !== 'scan').join(', ')}${r.scan ? `; scanned ${r.scan.repos.length} repos (${r.scan.repos.join(', ')}) for ${r.scan.knownCount} known secrets` : ''}; ${r.events} new sign-in events.`);
    for (const e of r.errors) console.log(`  FAILED ${e.source}: ${e.error}`);
    console.log(`${r.found.length} findings: ${r.opened.length} new, ${r.resolved.length} resolved. Alerts: ${r.alerts.alerted} (${r.alerts.emails} emails${cfg.mail.mode === 'outbox' ? ` in ${cfg.mail.outboxDir}/` : ''}).`);
    if (r.opened.length) {
      console.log('New:');
      printFindings(r.opened.map((f) => ({ ...f, check_id: f.check, severity: f.status === 'accepted' ? 'accepted' : f.severity })));
    }
    for (const f of r.resolved) console.log(`  resolved ${f.check_id.padEnd(21)} ${f.nhi_id}`);
    break;
  }
  case 'findings': {
    const open = openFindings(db);
    console.log(`${open.length} open findings:`);
    printFindings(open);
    const acc = db.prepare("SELECT * FROM findings WHERE status = 'accepted'").all();
    if (acc.length) {
      console.log(`${acc.length} accepted risks:`);
      for (const f of acc) { const a = JSON.parse(f.accepted); console.log(`  ${f.check_id.padEnd(21)} ${f.nhi_id} (by ${a.approvedBy} until ${a.until})`); }
    }
    break;
  }
  case 'inventory': {
    const { snap, rows } = inventoryRows(db, cfg, now);
    if (!snap) { console.log('No discovery yet: npm run discover'); break; }
    console.log(`From discovery at ${snap.takenAt}:`);
    for (const r of rows) {
      console.log(`  ${r.tier.padEnd(6)} ${r.id.padEnd(48)} ${(r.owner ?? 'NO OWNER').padEnd(13)} secret ${String(r.secretAgeDays ?? '-').padStart(4)}d  used ${r.lastUsed ? r.lastUsed.slice(0, 10) : r.lastUsedKnown ? 'never     ' : 'unknown   '}  ${r.findings ? `${r.findings} open (${r.worst})` : ''}${r.enabled ? '' : '  DISABLED'}`);
    }
    break;
  }
  case 'watch': {
    if (!cfg.keycloak.clientSecret) throw new Error('MONITOR_CLIENT_SECRET is empty.');
    const kc = keycloakConnector(cfg.keycloak, cfg.policy);
    const tick = async () => {
      const r = await watchOnce(db, cfg, send, kc, { now: flags.now ? now : new Date() });
      const stamp = new Date().toLocaleTimeString();
      console.log(`${stamp}  ${r.events} new events, ${r.opened.length} new findings, ${r.resolved.length} resolved.`);
      if (r.opened.length) printFindings(r.opened.map((f) => ({ ...f, check_id: f.check })));
    };
    await tick();
    if (flags.once) break;
    console.log(`Watching every ${cfg.watchSeconds} s. Ctrl+C to stop.`);
    setInterval(() => tick().catch((e) => console.error(e.message)), cfg.watchSeconds * 1000);
    await new Promise(() => {});
    break;
  }
  case 'scan': {
    // Without Keycloak's secrets: declared locations and patterns only.
    const r = scanRepos({ roots: cfg.scanRoots, inventory: cfg.inventory });
    console.log(`Scanned ${r.repos.length} repos (${r.repos.join(', ')}) for ${r.knownCount} known secrets.`);
    const state = new Map();
    for (const h of r.hits) {
      if (h.state) { state.set(`${h.repo}/${h.file}`, (state.get(`${h.repo}/${h.file}`) ?? new Set()).add(h.nhiId)); continue; }
      console.log(`  ${h.where.padEnd(9)} ${h.type.padEnd(14)} ${(h.nhiId ?? h.rule ?? '').padEnd(32)} ${h.repo}/${h.file}${h.line ? `:${h.line}` : ''}${h.commit ? ` @${h.commit}` : ''}`);
    }
    for (const [file, ids] of state) console.log(`  state     ${String(ids.size).padStart(2)} secrets in ${file}`);
    for (const e of r.errors) console.log(`  FAILED ${e.repo}: ${e.error}`);
    console.log('Run npm run discover to turn these into findings (it also knows every Keycloak secret).');
    break;
  }
  case 'rotate': {
    const clientId = needClient();
    const { entry, locations } = rotationPlan(cfg, clientId);
    console.log(`Rotate the secret of Keycloak client "${clientId}"${entry ? ` (owner ${entry.owner})` : ' (NOT in the inventory)'}.`);
    console.log('The old secret stops working at once. The new one is written to:');
    for (const l of locations) console.log(`  ${l.location}  ${l.exists ? l.path : '(not found on this machine: update it by hand)'}`);
    if (!locations.length) console.log('  (no declared locations: you will have to put it somewhere yourself; the CLI will not print it)');
    if (!(await confirm('Rotate now?'))) { console.log('Nothing changed.'); break; }
    const r = await rotate(db, cfg, keycloakRotator(cfg.keycloak), clientId, { now });
    for (const w of r.written) console.log(`  ${w.result.padEnd(26)} ${w.location}`);
    console.log(`New secret accepted by Keycloak: ${r.newAccepted ? 'yes' : 'NO'}. Old secret refused: ${r.oldRefused ? `yes (${r.oldError})` : 'NO'}.`);
    console.log('Restart the apps that use it. Then: terraform -chdir=terraform/keycloak apply -refresh-only in iam-lab (outputs pick up the new secret), and npm run discover.');
    break;
  }
  case 'disable':
  case 'enable': {
    const clientId = needClient();
    const enable = cmd === 'enable';
    if (!(await confirm(`${enable ? 'Enable' : 'Disable'} Keycloak client "${clientId}"${enable ? '' : ' (every app using it stops getting tokens)'}?`))) { console.log('Nothing changed.'); break; }
    const r = await setClientEnabled(db, cfg, keycloakRotator(cfg.keycloak), clientId, enable, { now });
    console.log(`${clientId} is now ${r.enabled ? 'enabled' : 'disabled'}.${r.probe ? ` Its secret is ${r.probe.accepted ? 'accepted' : `refused (${r.probe.error})`}.` : ''} Verified: ${r.verified ? 'yes' : 'NO'}.`);
    if (!enable) console.log('Tokens issued before this stay valid until they expire (5 minutes for the lab\'s machine clients). Next: npm run rotate, then find the leak.');
    break;
  }
  case 'report': {
    const r = writeReport(db, cfg, now);
    console.log(`Report: ${r.file} (${r.open} open findings). Audit chain ${r.chain.ok ? 'intact' : 'BROKEN'}.`);
    break;
  }
  case 'verify-log': {
    const r = verifyAudit(db);
    console.log(r.ok ? `Audit log intact: ${r.entries} entries, last hash ${r.lastHash}` : `Audit log BROKEN at entry ${r.brokenAt}: ${r.reason}`);
    process.exitCode = r.ok ? 0 : 1;
    break;
  }
  default:
    console.log('Commands: discover, findings, inventory, watch, scan, rotate, disable, enable, report, verify-log');
    process.exitCode = 1;
}
db.close();
