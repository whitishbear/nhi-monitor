import assert from 'node:assert/strict';
import { test } from 'node:test';
import { entraConnector } from '../src/connectors/entra.js';
import { durationMs, oktaConnector } from '../src/connectors/okta.js';
import { privilegeOf } from '../src/privilege.js';
import { loadConfig } from '../src/config.js';

const json = (body, headers = {}) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json', ...headers } });

test('Entra: app registrations, credentials and granted Graph permissions (mocked Graph)', async () => {
  const GRAPH_SP = { id: 'graph-sp', appId: '00000003-0000-0000-c000-000000000000', displayName: 'Microsoft Graph', appRoles: [{ id: 'r1', value: 'Application.ReadWrite.All' }, { id: 'r2', value: 'AppRoleAssignment.ReadWrite.All' }] };
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.includes('/oauth2/v2.0/token')) return json({ access_token: 't', expires_in: 3600 });
    if (u.includes('/applications?')) return json({ value: [{ id: 'app1', appId: 'a1', displayName: 'terraform', createdDateTime: '2026-12-11T00:00:00Z', passwordCredentials: [{ keyId: 'k1', displayName: 'tf', hint: 'abc', startDateTime: '2026-12-11T00:00:00Z', endDateTime: '2028-12-11T00:00:00Z' }], keyCredentials: [] }] });
    if (u.includes('/servicePrincipals?$filter')) return json({ value: [{ id: 'sp1', accountEnabled: true }] });
    if (u.includes('/servicePrincipals/sp1/appRoleAssignments')) return json({ value: [{ resourceId: 'graph-sp', appRoleId: 'r1' }, { resourceId: 'graph-sp', appRoleId: 'r2' }] });
    if (u.includes('/servicePrincipals/graph-sp')) return json(GRAPH_SP);
    if (u.includes('/owners')) return json({ value: [{ id: 'u1', userPrincipalName: 'admin@lab.onmicrosoft.com' }] });
    throw new Error(`unexpected ${u}`);
  };
  const { nhis } = await entraConnector({ tenantId: 't', clientId: 'c', clientSecret: 's' }, fetchImpl).discover();
  assert.equal(nhis[0].id, 'entra:terraform');
  assert.deepEqual(nhis[0].permissions, ['graph:AppRoleAssignment.ReadWrite.All', 'graph:Application.ReadWrite.All']);
  assert.equal(nhis[0].credentials[0].expiresAt, '2028-12-11T00:00:00Z');
  assert.equal(privilegeOf(nhis[0].permissions, loadConfig().policy).tier, 'tier0');
});

test('Okta: API tokens carry their admin\'s roles; last use estimated from the token window (mocked API)', async () => {
  assert.equal(durationMs('P30D'), 30 * 86_400_000);
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.endsWith('/api/v1/api-tokens')) return json([{ id: 't1', name: 'terraform', userId: 'u1', created: '2026-12-11T00:00:00.000Z', expiresAt: '2027-01-16T00:00:00.000Z', tokenWindow: 'P30D', network: { connection: 'ANYWHERE' } }]);
    if (u.endsWith('/api/v1/users/u1/roles')) return json([{ type: 'SUPER_ADMIN' }]);
    if (u.includes('/api/v1/apps?')) return json([{ id: 'a1', label: 'Northwind One App (OIDC)', signOnMode: 'OPENID_CONNECT', status: 'ACTIVE', created: '2026-12-12T00:00:00Z', credentials: { oauthClient: { token_endpoint_auth_method: 'client_secret_post' } }, settings: { oauthClient: { application_type: 'web' } } }]);
    if (u.endsWith('/credentials/secrets')) return json([{ id: 's1', status: 'ACTIVE', created: '2026-12-12T00:00:00Z' }]);
    if (u.endsWith('/grants')) return json([]);
    throw new Error(`unexpected ${u}`);
  };
  const { nhis } = await oktaConnector({ orgUrl: 'https://x.okta.com', token: 't' }, fetchImpl).discover();
  assert.equal(nhis[0].id, 'okta-token:terraform');
  assert.deepEqual(nhis[0].permissions, ['okta-role:SUPER_ADMIN']);
  assert.equal(nhis[0].lastUsed, '2026-12-17T00:00:00.000Z');
  assert.equal(nhis[1].id, 'okta-app:Northwind One App (OIDC)');
  assert.equal(nhis[1].credentials.length, 1);
});
