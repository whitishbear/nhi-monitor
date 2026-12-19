// Keycloak admin API, as the nhi-monitor service account (view-clients,
// view-users, view-events). Every client in the realm is a machine identity:
// confidential clients hold a secret, service accounts also hold roles.
//
// view-clients returns each client's secret in clear text. The monitor keeps
// those values in memory only, to look for copies of them on disk (see
// src/scan/repos.js), and never stores or logs them.
//
// The write half (rotate, disable, enable) uses the separate nhi-rotator
// client (manage-clients), from the CLI only.

const HIDDEN_ROLES = /^(default-roles-.*|offline_access|uma_authorization)$/;

function tokenSource(issuer, clientId, clientSecret, fetchImpl) {
  let cached = { token: null, exp: 0 };
  return async function token() {
    if (cached.token && Date.now() < cached.exp - 30_000) return cached.token;
    const res = await fetchImpl(`${issuer}/protocol/openid-connect/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Keycloak token request for ${clientId} failed (${res.status}): ${body.error_description || body.error || 'no detail'}`);
    cached = { token: body.access_token, exp: Date.now() + body.expires_in * 1000 };
    return cached.token;
  };
}

function api(adminUrl, token, fetchImpl) {
  return async function call(method, path, body) {
    const res = await fetchImpl(`${adminUrl}${path}`, {
      method,
      headers: { Authorization: `Bearer ${await token()}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`Keycloak ${method} ${path} failed (${res.status}): ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  };
}

/** Does this client id + secret get a token? (Used to verify a rotation.) */
export async function trySecret(issuer, clientId, clientSecret, fetchImpl = fetch) {
  const res = await fetchImpl(`${issuer}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret }),
  });
  const body = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, error: body.error ?? null, description: body.error_description ?? null };
}

/**
 * Did Keycloak accept the secret? A client without a service account, or one
 * that needs DPoP, refuses the grant after checking the secret, so only these
 * answers mean "wrong secret" (Keycloak 26.6: unauthorized_client "Invalid
 * client or Invalid client credentials"; disabled client: invalid_client).
 */
export const secretAccepted = (r) => r.ok || !(r.error === 'invalid_client' || /invalid client credentials/i.test(r.description ?? ''));

export function keycloakConnector(kc, policy, fetchImpl = fetch) {
  const call = api(kc.adminUrl, tokenSource(kc.issuer, kc.clientId, kc.clientSecret, fetchImpl), fetchImpl);
  const ignored = new Set(policy.ignoreKeycloakClients);

  return {
    source: 'keycloak',

    async discover() {
      const events = await call('GET', '/events/config');
      const types = new Set(events.enabledEventTypes || []);
      const clients = (await call('GET', '/clients?max=1000')).filter((c) => !ignored.has(c.clientId));
      const nhis = [];
      const secrets = new Map();
      for (const c of clients) {
        const id = `keycloak:${c.clientId}`;
        const confidential = !c.publicClient && !c.bearerOnly && c.protocol !== 'saml';
        const created = Number(c.attributes?.['client.secret.creation.time']);
        if (confidential && c.secret) secrets.set(id, c.secret);

        let permissions = [];
        let serviceAccount = null;
        if (c.serviceAccountsEnabled) {
          const sa = await call('GET', `/clients/${c.id}/service-account-user`);
          serviceAccount = sa.username;
          const maps = await call('GET', `/users/${sa.id}/role-mappings`);
          permissions = [
            ...(maps.realmMappings || []).filter((r) => !HIDDEN_ROLES.test(r.name)).map((r) => `realm:${r.name}`),
            ...Object.values(maps.clientMappings || {}).flatMap((m) => m.mappings.map((r) => `${m.client}:${r.name}`)),
          ].sort();
        }

        const [last] = types.size
          ? await call('GET', `/events?client=${encodeURIComponent(c.clientId)}&type=CLIENT_LOGIN&type=LOGIN&max=1`)
          : [];

        nhis.push({
          id,
          source: 'keycloak',
          kind: c.serviceAccountsEnabled ? 'service-account' : c.protocol === 'saml' ? 'saml-client' : confidential ? 'client' : 'public-client',
          name: c.clientId,
          ref: c.id,
          enabled: c.enabled !== false,
          createdAt: null, // Keycloak doesn't record when a client was made
          credentials: confidential
            ? [{ type: 'secret', id: 'client-secret', createdAt: created ? new Date(created * 1000).toISOString() : null, expiresAt: null }]
            : [],
          permissions,
          serviceAccount,
          owners: [],
          lastUsed: last ? new Date(last.time).toISOString() : null,
          lastUsedHow: last ? (last.type === 'CLIENT_LOGIN' ? 'client credentials' : 'user sign-in') : null,
          lastUsedKnown: types.has('CLIENT_LOGIN') && types.has('LOGIN'),
          config: {
            publicClient: !!c.publicClient,
            standardFlow: !!c.standardFlowEnabled,
            implicitFlow: !!c.implicitFlowEnabled,
            directAccessGrants: !!c.directAccessGrantsEnabled,
            serviceAccounts: !!c.serviceAccountsEnabled,
            redirectUris: c.redirectUris || [],
            webOrigins: c.webOrigins || [],
          },
        });
      }
      return {
        nhis,
        secrets,
        evidence: {
          clientLogin: events.eventsEnabled === true && types.has('CLIENT_LOGIN'),
          clientLoginError: events.eventsEnabled === true && types.has('CLIENT_LOGIN_ERROR'),
          eventsExpirationDays: events.eventsExpiration ? Math.round(events.eventsExpiration / 86400) : null,
        },
      };
    },

    /** Machine sign-ins and failed ones since a time (ms), oldest first. */
    async clientEvents(sinceMs) {
      const out = [];
      for (let first = 0; ; first += 500) {
        const page = await call('GET', `/events?type=CLIENT_LOGIN&type=CLIENT_LOGIN_ERROR&dateFrom=${sinceMs}&direction=asc&first=${first}&max=500`);
        out.push(...page);
        if (page.length < 500) break;
      }
      return out.filter((e) => e.time >= sinceMs).map((e) => ({
        id: e.id,
        at: new Date(e.time).toISOString(),
        time: e.time,
        type: e.type,
        clientId: e.clientId,
        ip: e.ipAddress ?? null,
        error: e.error ?? null,
        grantType: e.details?.grant_type ?? null,
      }));
    },
  };
}

/** The write half, as nhi-rotator. Only the CLI builds this. */
export function keycloakRotator(kc, fetchImpl = fetch) {
  if (!kc.rotatorClientSecret) throw new Error('ROTATOR_CLIENT_SECRET is empty: put terraform output nhi_rotator_env in .env.rotator.');
  const call = api(kc.adminUrl, tokenSource(kc.issuer, kc.rotatorClientId, kc.rotatorClientSecret, fetchImpl), fetchImpl);
  async function find(clientId) {
    const [c] = await call('GET', `/clients?clientId=${encodeURIComponent(clientId)}`);
    if (!c) throw new Error(`No client "${clientId}" in the realm.`);
    return c;
  }
  return {
    find,
    async rotateSecret(clientId) {
      const c = await find(clientId);
      const old = (await call('GET', `/clients/${c.id}/client-secret`)).value;
      const fresh = (await call('POST', `/clients/${c.id}/client-secret`)).value;
      return { old, fresh };
    },
    async setEnabled(clientId, enabled) {
      const c = await find(clientId);
      // Only the one field: sending the whole client back makes Keycloak
      // re-add the "service_account" default scope, which Terraform then
      // sees as drift (tested on 26.6.3).
      await call('PUT', `/clients/${c.id}`, { clientId: c.clientId, enabled });
    },
  };
}
