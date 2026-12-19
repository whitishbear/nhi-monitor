// Kill switch: disable a Keycloak client so no secret (stolen or not) gets a
// new token, then prove it with the client's current secret. Tokens already
// issued live until they expire (300 s for the lab's machine clients), which
// is why short token lifetimes matter. "enable" undoes it.
import { audit } from '../audit.js';
import { secretAccepted, trySecret } from '../connectors/keycloak.js';

export async function setClientEnabled(db, cfg, rotator, clientId, enabled, { now = new Date(), actor = 'cli', fetchImpl = fetch } = {}) {
  const before = await rotator.find(clientId);
  await rotator.setEnabled(clientId, enabled);
  const after = await rotator.find(clientId);
  let probe = null;
  if (!before.publicClient && before.secret) {
    const r = await trySecret(cfg.keycloak.issuer, clientId, before.secret, fetchImpl);
    probe = { accepted: secretAccepted(r), status: r.status, error: r.description ?? r.error };
  }
  const result = {
    clientId,
    enabled: after.enabled !== false,
    // Disabled works if the secret no longer gets a token.
    verified: enabled ? after.enabled !== false && (!probe || probe.accepted) : after.enabled === false && (!probe || !probe.accepted),
    probe,
  };
  audit(db, actor, enabled ? 'remediate.enable' : 'remediate.disable', result, now.toISOString());
  return result;
}
