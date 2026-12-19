// Enabled, holding a secret, and not used for dormantDays. An unused
// credential is pure risk: nobody would notice it being used by someone else.
// Only where there is evidence (Keycloak events, Okta token windows); Entra
// ID Free can't say.
import { byPrivilege, daysBetween } from './util.js';

export default {
  id: 'dormant',
  title: 'Not used',
  run(ctx) {
    const out = [];
    const limit = ctx.policy.dormantDays;
    const now = ctx.now.toISOString();
    for (const n of ctx.nhis) {
      if (!n.enabled || !n.lastUsedKnown || n.credentials.length === 0) continue;
      // How far back the evidence goes: since events were on, and since the
      // current secret was made.
      const from = [ctx.evidenceSince, n.credentials[0]?.createdAt, n.createdAt].filter(Boolean).sort().at(-1);
      if (!from || daysBetween(from, now) < limit) continue;
      if (n.lastUsed && daysBetween(n.lastUsed, now) < limit) continue;
      out.push({
        nhiId: n.id,
        severity: byPrivilege(n, ctx, 'low'),
        message: n.lastUsed
          ? `${n.name}: last used ${daysBetween(n.lastUsed, now)} days ago (${n.lastUsedHow}).`
          : `${n.name}: no use at all since ${from.slice(0, 10)}.`,
        fix: 'Ask the owner. If nothing needs it, disable it (npm run disable for Keycloak) and delete it after a quiet week.',
        evidence: { lastUsed: n.lastUsed, evidenceFrom: from },
      });
    }
    return out;
  },
};
