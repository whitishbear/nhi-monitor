// A machine signed in (client credentials) from an address outside its
// declared networks, or, with no networks declared, from an address it never
// used during its learning window. The classic sign of a stolen secret.
//
// Caveat (tested on Keycloak 26.6.3 with KC_PROXY_HEADERS=xforwarded): the
// address is the left-most X-Forwarded-For entry, and Cloudflare appends to
// whatever the client sent, so a careful attacker can choose the address
// Keycloak logs. Treat a hit as strong evidence and a miss as no evidence.
import { inNetworks, networkList } from '../networks.js';
import { tierOf } from './util.js';

export function networksFor(ctx, entry) {
  const names = entry?.networks ?? [];
  const { list, unknown } = networkList(ctx.cfg, names);
  // Declared (and every name resolves): authoritative. Otherwise: learn.
  return { list, declared: names.length > 0 && unknown.length === 0, names, unknown };
}

export default {
  id: 'unexpected-network',
  title: 'Used from an unexpected address',
  events: true,
  run(ctx) {
    const out = [];
    const rows = ctx.db.prepare('SELECT * FROM seen_ips ORDER BY nhi_id, first_seen').all();
    for (const r of rows) {
      const entry = ctx.inventory.get(r.nhi_id);
      const net = networksFor(ctx, entry);
      if (inNetworks(net.list, r.ip)) continue;
      if (!net.declared && r.learned) continue;
      const nhi = ctx.nhis.find((n) => n.id === r.nhi_id) ?? { id: r.nhi_id, name: r.nhi_id.replace(/^keycloak:/, ''), permissions: [] };
      const tier = tierOf(nhi, ctx);
      out.push({
        nhiId: r.nhi_id, key: r.ip,
        severity: tier === 'tier0' || tier === 'admin' ? 'critical' : 'high',
        message: `${nhi.name} signed in from ${r.ip}, ${net.declared ? `outside its networks (${net.names.join(', ')})` : 'an address it never used before'}: ${r.count} time(s), first ${r.first_seen}.`,
        fix: `If that wasn't you: npm run disable -- ${nhi.name}  (kill switch), then npm run rotate -- ${nhi.name}, then find where the secret leaked (npm run scan). If it was you: add the network to NETWORK_<NAME> in .env and to the inventory.`,
        evidence: { ip: r.ip, firstSeen: r.first_seen, lastSeen: r.last_seen, count: r.count, networks: net.names, unknownNetworks: net.unknown },
      });
    }
    return out;
  },
};
