// The life of a finding: opened the first time a check reports it, kept
// (last_seen) while it is reported, resolved when a run that covered it no
// longer reports it, reopened if it comes back. An acceptedRisks entry in the
// inventory turns it to "accepted" until its end date.
import { audit } from './audit.js';
import { tx } from './db.js';

const SOURCE_OF = (nhiId) => {
  const p = nhiId.split(':')[0];
  return p.startsWith('okta') ? 'okta' : p === 'repo' ? 'scan' : p;
};

export function acceptanceFor(inventory, f, now) {
  const entry = inventory.get(f.nhiId);
  const a = (entry?.acceptedRisks || []).find((r) => r.check === f.check && (!r.key || r.key === f.key));
  if (!a) return null;
  if (a.until && Date.parse(a.until) < now.getTime()) return null; // expired: it opens again
  return a;
}

/**
 * @param scope { checks: Set of check ids that ran, sources: Set of sources that answered }
 * Only findings inside the scope can be resolved, so a source that failed
 * this run doesn't close its findings.
 */
export function reconcile(db, inventory, found, { now = new Date(), scope, actor = 'monitor' }) {
  const at = now.toISOString();
  const opened = [];
  const resolved = [];
  tx(db, () => {
    const seen = new Set();
    for (const f of found) {
      seen.add(f.fingerprint);
      const accepted = acceptanceFor(inventory, f, now);
      const status = accepted ? 'accepted' : 'open';
      const row = db.prepare('SELECT status FROM findings WHERE fingerprint = ?').get(f.fingerprint);
      if (!row) {
        db.prepare(`INSERT INTO findings (fingerprint, check_id, nhi_id, severity, message, fix, evidence, status, accepted, first_seen, last_seen)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
          f.fingerprint, f.check, f.nhiId, f.severity, f.message, f.fix, JSON.stringify(f.evidence ?? {}), status,
          accepted ? JSON.stringify(accepted) : null, at, at);
        audit(db, actor, 'finding.opened', { fingerprint: f.fingerprint, severity: f.severity, status }, at);
        opened.push({ ...f, status });
      } else {
        const reopened = row.status === 'resolved';
        db.prepare(`UPDATE findings SET severity = ?, message = ?, fix = ?, evidence = ?, status = ?, accepted = ?, last_seen = ?,
          resolved_at = NULL, alerted_at = CASE WHEN ? THEN NULL ELSE alerted_at END WHERE fingerprint = ?`).run(
          f.severity, f.message, f.fix, JSON.stringify(f.evidence ?? {}), status, accepted ? JSON.stringify(accepted) : null, at,
          reopened ? 1 : 0, f.fingerprint);
        if (reopened) {
          audit(db, actor, 'finding.reopened', { fingerprint: f.fingerprint, severity: f.severity }, at);
          opened.push({ ...f, status, reopened: true });
        } else if (row.status !== status) {
          audit(db, actor, `finding.${status}`, { fingerprint: f.fingerprint }, at);
        }
      }
    }
    for (const row of db.prepare("SELECT fingerprint, check_id, nhi_id FROM findings WHERE status != 'resolved'").all()) {
      if (seen.has(row.fingerprint)) continue;
      if (!scope.checks.has(row.check_id) || !scope.sources.has(SOURCE_OF(row.nhi_id))) continue;
      db.prepare("UPDATE findings SET status = 'resolved', resolved_at = ? WHERE fingerprint = ?").run(at, row.fingerprint);
      audit(db, actor, 'finding.resolved', { fingerprint: row.fingerprint }, at);
      resolved.push(row);
    }
  });
  return { opened, resolved };
}

export const SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END";

export const openFindings = (db) =>
  db.prepare(`SELECT * FROM findings WHERE status = 'open' ORDER BY ${SEVERITY_ORDER}, nhi_id, check_id`).all();
