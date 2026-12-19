// A dated Markdown report (inventory, open and accepted findings, what was
// resolved, the audit chain's last hash). Commit it somewhere and the audit
// log is anchored outside the database.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyAudit } from './audit.js';
import { SEVERITY_ORDER } from './findings.js';
import { inventoryRows } from './inventory-view.js';

const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function writeReport(db, cfg, now = new Date()) {
  const { snap, rows } = inventoryRows(db, cfg, now);
  if (!snap) throw new Error('No discovery yet: run npm run discover first.');
  const open = db.prepare(`SELECT * FROM findings WHERE status = 'open' ORDER BY ${SEVERITY_ORDER}, nhi_id`).all();
  const accepted = db.prepare("SELECT * FROM findings WHERE status = 'accepted' ORDER BY nhi_id").all();
  const resolved = db.prepare("SELECT * FROM findings WHERE status = 'resolved' AND resolved_at >= ? ORDER BY resolved_at DESC").all(new Date(now.getTime() - 30 * 86_400_000).toISOString());
  const chain = verifyAudit(db);
  const md = [
    `# Northwind NHI report, ${now.toISOString().slice(0, 10)}`,
    '',
    `Discovery ${snap.takenAt} from ${snap.sources.join(', ')}. ${rows.length} machine identities, ${rows.filter((r) => !r.declared).length} not in the inventory. ${open.length} open findings, ${accepted.length} accepted risks.`,
    snap.errors.length ? `\nSources that failed: ${snap.errors.map((e) => `${e.source} (${e.error})`).join('; ')}` : '',
    '',
    '## Inventory',
    '',
    '| Identity | Kind | Owner | Privilege | Secret age (days) | Last used | Open findings |',
    '|---|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${cell(r.id)}${r.enabled ? '' : ' (disabled)'} | ${r.kind} | ${r.owner ?? '**none**'} | ${r.tier} | ${r.secretAgeDays ?? '-'} | ${r.lastUsed ? r.lastUsed.slice(0, 10) : r.lastUsedKnown ? 'never' : 'unknown'} | ${r.findings ? `${r.findings} (worst ${r.worst})` : '0'} |`),
    '',
    '## Open findings',
    '',
    ...(open.length ? open.map((f) => `- **${f.severity}** \`${f.check_id}\` ${cell(f.message)}\n  - Fix: ${cell(f.fix)}\n  - Since ${f.first_seen.slice(0, 10)}`) : ['None.']),
    '',
    '## Accepted risks',
    '',
    ...(accepted.length ? accepted.map((f) => { const a = JSON.parse(f.accepted); return `- \`${f.check_id}\` ${cell(f.message)}\n  - Accepted by ${a.approvedBy} until ${a.until}: ${cell(a.reason)}`; }) : ['None.']),
    '',
    '## Resolved in the last 30 days',
    '',
    ...(resolved.length ? resolved.map((f) => `- ${f.resolved_at.slice(0, 10)} \`${f.check_id}\` ${cell(f.message)}`) : ['None.']),
    '',
    '## Audit log',
    '',
    chain.ok ? `Intact: ${chain.entries} entries, last hash \`${chain.lastHash}\`.` : `**BROKEN** at entry ${chain.brokenAt}: ${chain.reason}.`,
    '',
  ].join('\n');
  const dir = join(cfg.reportsDir, now.toISOString().slice(0, 10));
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'report.md'), md);
  return { file: join(dir, 'report.md'), open: open.length, chain };
}
