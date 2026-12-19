// A secret or certificate that expires soon (the app will break) or has
// already expired but was never removed (clutter that hides real ones).
import { daysBetween } from './util.js';

export default {
  id: 'expiring-secret',
  title: 'Expires soon or expired',
  run(ctx) {
    const out = [];
    const now = ctx.now.toISOString();
    for (const n of ctx.nhis) {
      for (const c of n.credentials) {
        if (!c.expiresAt) continue;
        const left = daysBetween(now, c.expiresAt);
        if (left < 0) {
          out.push({
            nhiId: n.id, key: c.id, severity: 'low',
            message: `${n.name}: ${c.type}${c.name ? ` "${c.name}"` : ''} expired ${-left} days ago and is still there.`,
            fix: 'Delete the expired credential.',
            evidence: { credential: c.id, expiresAt: c.expiresAt },
          });
        } else if (left <= ctx.policy.expiringWithinDays && n.enabled) {
          out.push({
            nhiId: n.id, key: c.id, severity: left <= 3 ? 'high' : 'medium',
            message: `${n.name}: ${c.type}${c.name ? ` "${c.name}"` : ''} expires in ${left} days. Whatever uses it stops working then.`,
            fix: 'Add a new credential now, update the app, then delete the old one after it expires.',
            evidence: { credential: c.id, expiresAt: c.expiresAt, daysLeft: left },
          });
        }
      }
    }
    return out;
  },
};
