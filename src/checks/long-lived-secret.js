// A secret made to last longer than policy allows (Entra ID offers up to
// 2 years). Short lifetimes force the rotation habit.
import { daysBetween } from './util.js';

export default {
  id: 'long-lived-secret',
  title: 'Secret lives too long',
  run(ctx) {
    const out = [];
    const max = ctx.policy.maxSecretLifetimeDays;
    for (const n of ctx.nhis) {
      if (!n.enabled) continue;
      for (const c of n.credentials) {
        if (c.type !== 'secret' || !c.createdAt || !c.expiresAt) continue;
        const life = daysBetween(c.createdAt, c.expiresAt);
        if (life <= max) continue;
        out.push({
          nhiId: n.id, key: c.id, severity: 'medium',
          message: `${n.name}: secret${c.name ? ` "${c.name}"` : ''} was made to last ${life} days (policy: ${max} at most).`,
          fix: `Replace it with one that expires within ${max} days, or with a certificate or federated credential (no secret at all).`,
          evidence: { credential: c.id, createdAt: c.createdAt, expiresAt: c.expiresAt, lifetimeDays: life },
        });
      }
    }
    return out;
  },
};
