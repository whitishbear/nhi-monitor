// How much damage a machine identity could do if its secret leaked.
// tier0 = it can take over the identity system itself; admin = it can change
// people, groups or apps; limited = anything else (read rights,
// sending mail, running a tunnel); none = sign-in only.
const glob = (pattern) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);

export function privilegeOf(permissions, policy) {
  const p = policy.privilege;
  const tier0 = p.tier0.map(glob);
  const admin = p.admin.map(glob);
  const hits = { tier0: [], admin: [], limited: [] };
  for (const perm of permissions) {
    if (tier0.some((r) => r.test(perm))) hits.tier0.push(perm);
    else if (admin.some((r) => r.test(perm))) hits.admin.push(perm);
    else hits.limited.push(perm);
  }
  const tier = hits.tier0.length ? 'tier0' : hits.admin.length ? 'admin' : hits.limited.length ? 'limited' : 'none';
  return { tier, ...hits };
}

export const whyDangerous = (perm, policy) => policy.privilege.why?.[perm] ?? 'can take over the identity system';

export const TIER_RANK = { none: 0, limited: 1, admin: 2, tier0: 3 };
