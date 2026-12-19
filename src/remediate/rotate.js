// Rotate a Keycloak client secret, closed loop:
//   1. nhi-rotator asks Keycloak for a new secret (the old one stops working
//      at once: Keycloak has no grace period without a client policy),
//   2. the new value is written into every declared location
//      (policy/inventory.json secretLocations), nowhere else,
//   3. the new secret is tried (must be accepted) and the old one too (must
//      be refused),
//   4. the next discovery shows stale-secret and stale-copy resolved, and
//      failed-client-auth catches any app that still has the old secret.
// The values pass through memory only; the audit log records names and
// results.
import { audit } from '../audit.js';
import { secretAccepted, trySecret } from '../connectors/keycloak.js';
import { resolveLocations, setEnvValue } from './env-file.js';

export function rotationPlan(cfg, clientId) {
  const entry = cfg.inventory.nhis.find((e) => e.id === `keycloak:${clientId}`);
  return { entry, locations: resolveLocations(cfg, entry) };
}

export async function rotate(db, cfg, rotator, clientId, { now = new Date(), actor = 'cli', fetchImpl = fetch } = {}) {
  const { entry, locations } = rotationPlan(cfg, clientId);
  const { old, fresh } = await rotator.rotateSecret(clientId);
  const written = [];
  for (const l of locations) {
    if (!l.exists || !l.variable) { written.push({ location: l.location, result: 'not found on this machine' }); continue; }
    // SCIM-style lists keep their other entries; plain values are replaced.
    const n = setEnvValue(l.path, l.variable, (v) => (v.includes(old) ? v.split(old).join(fresh) : fresh));
    written.push({ location: l.location, result: n ? 'updated' : 'variable not in file' });
  }
  const newTry = await trySecret(cfg.keycloak.issuer, clientId, fresh, fetchImpl);
  const oldTry = await trySecret(cfg.keycloak.issuer, clientId, old, fetchImpl);
  const result = {
    clientId,
    declared: !!entry,
    written,
    newAccepted: secretAccepted(newTry),
    oldRefused: !secretAccepted(oldTry),
    oldError: oldTry.description ?? oldTry.error,
  };
  audit(db, actor, 'remediate.rotate', result, now.toISOString());
  return result;
}
