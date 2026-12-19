// Which connectors run: Keycloak always (it is the lab), Entra ID and Okta
// only when their settings are in .env, declared identities always.
import { declaredConnector } from './connectors/declared.js';
import { entraConnector } from './connectors/entra.js';
import { keycloakConnector } from './connectors/keycloak.js';
import { oktaConnector } from './connectors/okta.js';

export function connectorsFor(cfg, fetchImpl = fetch) {
  const list = [];
  if (cfg.keycloak.clientSecret) list.push(keycloakConnector(cfg.keycloak, cfg.policy, fetchImpl));
  if (cfg.entra.tenantId && cfg.entra.clientSecret) list.push(entraConnector(cfg.entra, fetchImpl));
  if (cfg.okta.orgUrl && cfg.okta.token) list.push(oktaConnector(cfg.okta, fetchImpl));
  list.push(declaredConnector(cfg.inventory));
  return list;
}
