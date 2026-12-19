// Demo: someone found a machine secret (in a repo, a backup, a laptop) and
// uses it from somewhere else. Reads the secret from its declared location,
// gets a token "from" another address and reads three users with it.
// The monitor should alert within WATCH_SECONDS.
//
//   npm run demo:stolen-secret -- jml-sync                 through the tunnel (KEYCLOAK_ISSUER)
//   npm run demo:stolen-secret -- jml-sync --direct        straight to http://localhost:8080
//   npm run demo:stolen-secret -- jml-sync --from <ip>     pretend to be <ip> (default 198.51.100.23)
//   npm run demo:stolen-secret -- jml-sync --real          no pretending: run it on another network
//
// --from works because Keycloak (KC_PROXY_HEADERS=xforwarded) logs the
// left-most X-Forwarded-For entry and Cloudflare appends to what the client
// sent. Pretending to be your home address makes the attack invisible to the
// address check: that is the lesson of demo 4.
import { readFileSync } from 'node:fs';
import { loadConfig } from '../src/config.js';
import { resolveLocations } from '../src/remediate/env-file.js';
import { parseEnv } from '../src/scan/repos.js';

const args = process.argv.slice(2);
const clientId = args.find((a) => !a.startsWith('--'));
const opt = (name) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : null; };
if (!clientId) { console.log('Usage: npm run demo:stolen-secret -- <client id> [--direct] [--from <ip>] [--real]'); process.exit(1); }

const cfg = loadConfig();
const entry = cfg.inventory.nhis.find((e) => e.id === `keycloak:${clientId}`);
const loc = resolveLocations(cfg, entry).find((l) => l.exists && l.variable);
if (!loc) { console.log(`No declared secret location for ${clientId} on this machine.`); process.exit(1); }
const secret = parseEnv(readFileSync(loc.path, 'utf8')).get(loc.variable);
console.log(`"Found" the secret of ${clientId} in ${loc.location}.`);

const issuer = args.includes('--direct') ? cfg.keycloak.issuer.replace(/^https?:\/\/[^/]+/, 'http://localhost:8080') : cfg.keycloak.issuer;
const adminUrl = issuer.replace('/realms/', '/admin/realms/');
const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
if (!args.includes('--real')) {
  headers['X-Forwarded-For'] = opt('from') ?? '198.51.100.23';
  headers['X-Forwarded-Proto'] = 'https';
  console.log(`Asking ${issuer} for a token, as ${headers['X-Forwarded-For']}.`);
} else {
  console.log(`Asking ${issuer} for a token from this network.`);
}
const res = await fetch(`${issuer}/protocol/openid-connect/token`, {
  method: 'POST', headers,
  body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: secret }),
});
const body = await res.json().catch(() => ({}));
if (!res.ok) { console.log(`Refused: ${res.status} ${body.error} ${body.error_description ?? ''}`); process.exit(0); }
console.log(`Got an access token for ${clientId} (valid ${body.expires_in} s).`);
// Same forwarded headers, so Keycloak sees the same issuer as in the token.
const { 'Content-Type': _ct, ...forwarded } = headers;
const users = await fetch(`${adminUrl}/users?max=3&briefRepresentation=true`, { headers: { ...forwarded, Authorization: `Bearer ${body.access_token}` } });
if (users.ok) console.log(`With it: read ${(await users.json()).map((u) => u.username).join(', ')} ... (and could ${entry?.permissions.join(', ') || 'do whatever its roles allow'}).`);
else console.log(`Admin API with it: ${users.status}${users.status === 403 ? ' (this client has no rights to read users)' : ''}.`);
console.log('Now watch the monitor: npm run watch -- --once, or the dashboard.');
