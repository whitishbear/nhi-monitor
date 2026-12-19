// Small helpers shared by the checks.
import { privilegeOf, TIER_RANK } from '../privilege.js';

export const DAY = 86_400_000;
export const daysBetween = (a, b) => Math.floor((Date.parse(b) - Date.parse(a)) / DAY);
export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const bump = (sev, by = 1) => SEVERITIES[Math.min(3, SEVERITIES.indexOf(sev) + by)];

/** medium for an identity that can only read, high for admin, critical for tier0, etc. */
export function byPrivilege(nhi, ctx, base = 'medium') {
  const { tier } = privilegeOf(nhi.permissions, ctx.policy);
  return TIER_RANK[tier] >= 3 ? bump(base, 2) : TIER_RANK[tier] === 2 ? bump(base, 1) : base;
}

export const tierOf = (nhi, ctx) => privilegeOf(nhi.permissions, ctx.policy).tier;
