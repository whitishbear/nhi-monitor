// Named networks (NETWORK_HOME=203.0.113.7/32 in .env) and address checks,
// with Node's built-in BlockList.
import { BlockList, isIP } from 'node:net';

export function networkList(cfg, names) {
  const list = new BlockList();
  const unknown = [];
  for (const name of names) {
    const cidrs = cfg.networks[name.toLowerCase()];
    if (!cidrs) { unknown.push(name); continue; }
    for (const cidr of cidrs) {
      const [addr, bits] = cidr.split('/');
      const type = isIP(addr) === 6 ? 'ipv6' : 'ipv4';
      if (bits === undefined) list.addAddress(addr, type);
      else list.addSubnet(addr, Number(bits), type);
    }
  }
  return { list, unknown };
}

export function inNetworks(list, ip) {
  if (!ip) return false;
  const v4 = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  const type = isIP(v4);
  if (!type) return false;
  return list.check(v4, type === 6 ? 'ipv6' : 'ipv4');
}
