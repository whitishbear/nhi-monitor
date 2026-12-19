// Tier 0: a permission that lets this identity take over the identity system
// (grant itself anything, read or reset every secret). Declared or not, each
// one needs an owner's signed-off acceptance with an end date.
import { privilegeOf, whyDangerous } from '../privilege.js';

export default {
  id: 'dangerous-permission',
  title: 'Can take over the identity system',
  run(ctx) {
    const out = [];
    for (const n of ctx.nhis) {
      if (!n.enabled) continue;
      const { tier0 } = privilegeOf(n.permissions, ctx.policy);
      if (!tier0.length) continue;
      out.push({
        nhiId: n.id,
        severity: 'critical',
        message: `${n.name}: ${tier0.map((p) => `${p} (${whyDangerous(p, ctx.policy)})`).join('; ')}.`,
        fix: 'Narrow it to what the job needs. If it truly needs this, record an acceptedRisks entry (reason, approvedBy, until) in policy/inventory.json, rotate its secret often and keep it out of long-running services.',
        evidence: { tier0 },
      });
    }
    return out;
  },
};
