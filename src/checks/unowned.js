// A machine identity nobody declared: no owner, no purpose, nobody to ask
// before it is changed or removed. Shadow NHIs are how "temporary" test
// clients with admin rights end up living for years.
import { byPrivilege, tierOf } from './util.js';

export default {
  id: 'unowned',
  title: 'Not in the inventory',
  run(ctx) {
    return ctx.nhis.filter((n) => !ctx.inventory.has(n.id)).map((n) => ({
      nhiId: n.id,
      severity: byPrivilege(n, ctx, 'medium'),
      message: `${n.name} (${n.source} ${n.kind}) is not in policy/inventory.json: no owner, no declared purpose${tierOf(n, ctx) !== 'none' ? `, and it holds ${n.permissions.join(', ')}` : ''}.`,
      fix: 'Find who made it. Either add it to policy/inventory.json by pull request (owner, purpose, permissions, secret locations), or disable it (npm run disable) and delete it.',
      evidence: { kind: n.kind, enabled: n.enabled, permissions: n.permissions, lastUsed: n.lastUsed },
    }));
  },
};
