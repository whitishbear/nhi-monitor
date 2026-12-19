// Demo: an NHI owner leaves. Writes a what-if copy of the HR file with that
// person as a leaver (the real HR file is not touched), for:
//   npm run discover -- --hr data/hr-what-if.csv --no-scan
// The next regular discovery uses the real HR file and resolves the finding
// again. Doing it for real is project 1's leaver flow: status=leaver in
// iam-lab/hr/employees.csv, by PR.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { loadConfig } from '../src/config.js';

const username = process.argv[2];
if (!username) { console.log('Usage: npm run demo:hr-leaver -- <username>   (for example zoe.campbell)'); process.exit(1); }
const cfg = loadConfig();
const text = readFileSync(cfg.hrCsv, 'utf8');
const eol = text.includes('\r\n') ? '\r\n' : '\n';
const lines = text.split(/\r?\n/);
const header = lines[0].replace(/^\uFEFF/, '').split(',');
const ui = header.indexOf('username');
const si = header.indexOf('status');
let found = false;
const out = lines.map((line, i) => {
  const cells = line.split(',');
  if (i === 0 || cells[ui] !== username) return line;
  found = true;
  cells[si] = 'leaver';
  return cells.join(',');
});
if (!found) { console.log(`${username} is not in ${cfg.hrCsv}.`); process.exit(1); }
mkdirSync('data', { recursive: true });
writeFileSync('data/hr-what-if.csv', out.join(eol));
const owns = cfg.inventory.nhis.filter((e) => e.owner === username).map((e) => e.id);
console.log(`Wrote data/hr-what-if.csv: ${username} has left. They own ${owns.length ? owns.join(', ') : 'no machine identities'}.`);
console.log('Next: npm run discover -- --hr data/hr-what-if.csv --no-scan');
