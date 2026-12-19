// One row per machine identity for the CLI, the dashboard and the report:
// what it is, who owns it, how powerful it is, how old its secret is, when it
// was last used and how many findings it has.
import { latestSnapshot } from './db.js';
import { privilegeOf } from './privilege.js';
import { daysBetween } from './checks/util.js';

export function inventoryRows(db, cfg, now = new Date()) {
  const snap = latestSnapshot(db);
  if (!snap) return { snap: null, rows: [] };
  const inv = new Map(cfg.inventory.nhis.map((e) => [e.id, e]));
  const counts = new Map(db.prepare("SELECT nhi_id, COUNT(*) AS n, MIN(CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END) AS worst FROM findings WHERE status = 'open' GROUP BY nhi_id").all().map((r) => [r.nhi_id, r]));
  const iso = now.toISOString();
  const rows = snap.nhis.map((n) => {
    const e = inv.get(n.id);
    const ages = n.credentials.filter((c) => c.createdAt).map((c) => daysBetween(c.createdAt, iso));
    const c = counts.get(n.id);
    return {
      id: n.id,
      source: n.source,
      kind: n.kind,
      name: n.name,
      enabled: n.enabled,
      owner: e?.owner ?? null,
      declared: !!e,
      purpose: e?.purpose ?? '',
      tier: privilegeOf(n.permissions, cfg.policy).tier,
      permissions: n.permissions,
      credentials: n.credentials.length,
      secretAgeDays: ages.length ? Math.max(...ages) : null,
      lastUsed: n.lastUsed,
      lastUsedKnown: n.lastUsedKnown,
      findings: c?.n ?? 0,
      worst: c ? ['critical', 'high', 'medium', 'low'][c.worst] : null,
    };
  });
  const tierRank = { tier0: 0, admin: 1, limited: 2, none: 3 };
  rows.sort((a, b) => tierRank[a.tier] - tierRank[b.tier] || a.id.localeCompare(b.id));
  return { snap, rows };
}
