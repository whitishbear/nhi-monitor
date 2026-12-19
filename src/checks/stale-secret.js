// A secret older than its rotation period. The longer a secret lives, the
// more copies of it exist (laptops, CI logs, old .env backups, ex-staff).
import { byPrivilege, daysBetween } from './util.js';

export default {
  id: 'stale-secret',
  title: 'Secret not rotated',
  run(ctx) {
    const out = [];
    for (const n of ctx.nhis) {
      if (!n.enabled) continue;
      const entry = ctx.inventory.get(n.id);
      const limit = entry?.rotateEveryDays ?? ctx.policy.rotateEveryDays;
      for (const c of n.credentials) {
        if (c.type === 'certificate') continue; // certificates: see expiring-secret
        if (!c.createdAt) {
          out.push({
            nhiId: n.id, key: c.id, severity: 'low',
            message: `${n.name}: nobody knows how old this ${c.type} is.`,
            fix: n.source === 'declared'
              ? 'Rotate it, then put the date in createdAt in policy/inventory.json.'
              : 'Rotate it so its age is recorded (npm run rotate for Keycloak).',
            evidence: { credential: c.id },
          });
          continue;
        }
        const age = daysBetween(c.createdAt, ctx.now.toISOString());
        if (age <= limit) continue;
        out.push({
          nhiId: n.id, key: c.id,
          severity: byPrivilege(n, ctx, 'medium'),
          message: `${n.name}: ${c.type}${c.name ? ` "${c.name}"` : ''} is ${age} days old (rotate every ${limit}).`,
          fix: n.source === 'keycloak'
            ? `npm run rotate -- ${n.name}   (new secret, written to its declared .env files, old one verified dead)`
            : 'Add a new secret, update the app, then delete the old one.',
          evidence: { credential: c.id, createdAt: c.createdAt, ageDays: age, rotateEveryDays: limit },
        });
      }
    }
    return out;
  },
};
