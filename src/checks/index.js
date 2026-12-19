// Every check, one file each. A check gets the context and returns findings:
// { nhiId, key?, severity, message, fix, evidence }.
import dangerousPermission from './dangerous-permission.js';
import dormant from './dormant.js';
import expiringSecret from './expiring-secret.js';
import failedClientAuth from './failed-client-auth.js';
import longLivedSecret from './long-lived-secret.js';
import orphanedOwner from './orphaned-owner.js';
import privilegeDrift from './privilege-drift.js';
import retiredStillActive from './retired-still-active.js';
import riskyClientConfig from './risky-client-config.js';
import secretInGit from './secret-in-git.js';
import secretNotIgnored from './secret-not-ignored.js';
import secretSprawl from './secret-sprawl.js';
import secretsInState from './secrets-in-state.js';
import staleCopy from './stale-copy.js';
import staleSecret from './stale-secret.js';
import unexpectedNetwork from './unexpected-network.js';
import unowned from './unowned.js';

export const CHECKS = [
  unowned, orphanedOwner, dangerousPermission, privilegeDrift, staleSecret, expiringSecret,
  longLivedSecret, dormant, riskyClientConfig, retiredStillActive,
  unexpectedNetwork, failedClientAuth,
  secretInGit, secretNotIgnored, secretSprawl, secretsInState, staleCopy,
];

/** Run checks; returns findings tagged with check id and a fingerprint. */
export function runChecks(ctx, which = CHECKS) {
  const out = [];
  for (const check of which) {
    for (const f of check.run(ctx)) {
      out.push({ ...f, check: check.id, fingerprint: `${check.id}|${f.nhiId}|${f.key ?? ''}` });
    }
  }
  return out;
}
