// Holds a permission the inventory doesn't declare. Someone granted it by
// hand (a quick fix that stayed), or the inventory is out of date.
import { privilegeOf } from '../privilege.js';

export default {
  id: 'privilege-drift',
  title: 'More rights than declared',
  run(ctx) {
    const out = [];
    for (const n of ctx.nhis) {
      const entry = ctx.inventory.get(n.id);
      if (!entry) continue; // "unowned" covers it
      const declared = new Set(entry.permissions || []);
      const extra = n.permissions.filter((p) => !declared.has(p));
      const missing = [...declared].filter((p) => !n.permissions.includes(p));
      if (extra.length) {
        const { tier } = privilegeOf(extra, ctx.policy);
        out.push({
          nhiId: n.id, key: 'extra',
          severity: tier === 'tier0' ? 'critical' : 'high',
          message: `${n.name} holds ${extra.join(', ')}, which the inventory doesn't declare.`,
          fix: n.source === 'keycloak'
            ? 'Remove the role in Keycloak (Clients > the client > Service account roles), or declare it by pull request if it is needed. Then find out who added it (admin events).'
            : 'Remove the permission, or declare it in policy/inventory.json by pull request.',
          evidence: { extra, declared: [...declared] },
        });
      }
      if (missing.length && n.source !== 'declared') {
        out.push({
          nhiId: n.id, key: 'missing',
          severity: 'low',
          message: `${n.name}: the inventory declares ${missing.join(', ')}, which it doesn't hold.`,
          fix: 'Update policy/inventory.json so it says what is true.',
          evidence: { missing },
        });
      }
    }
    return out;
  },
};
