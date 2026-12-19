// Microsoft Graph, read only (Application.Read.All, see iam-lab
// terraform/entra/nhi-monitor.tf). Each app registration in the tenant is a
// machine identity: its client secrets and certificates (dates only: Graph
// never returns the values), its owners, and the application permissions
// granted to its service principal.
//
// Entra ID Free has no service principal sign-in activity (needs P1), so
// "last used" stays unknown here.
//
// Not tested against a live tenant (see HANDOVER.md).

const GRAPH = 'https://graph.microsoft.com/v1.0';

export function entraConnector({ tenantId, clientId, clientSecret }, fetchImpl = fetch) {
  let cached = { token: null, exp: 0 };

  async function token() {
    if (cached.token && Date.now() < cached.exp - 60_000) return cached.token;
    const res = await fetchImpl(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret,
        scope: 'https://graph.microsoft.com/.default',
      }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Entra token request failed (${res.status}): ${body.error_description || body.error || 'no detail'}`);
    cached = { token: body.access_token, exp: Date.now() + body.expires_in * 1000 };
    return cached.token;
  }

  async function get(url) {
    const res = await fetchImpl(url.startsWith('http') ? url : `${GRAPH}${url}`, { headers: { Authorization: `Bearer ${await token()}` } });
    const body = await res.json().catch(() => ({}));
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`Graph GET ${url} failed (${res.status}): ${body.error?.message || 'no detail'}`);
    return body;
  }

  async function all(url) {
    const out = [];
    let next = url;
    while (next) {
      const body = await get(next);
      if (!body) break;
      out.push(...body.value);
      next = body['@odata.nextLink'] ?? null;
    }
    return out;
  }

  return {
    source: 'entra',

    async discover() {
      const apps = await all('/applications?$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials&$top=999');
      const resources = new Map(); // resource service principal id -> { name, roles }
      async function resource(id) {
        if (!resources.has(id)) {
          const sp = await get(`/servicePrincipals/${id}?$select=id,appId,displayName,appRoles`);
          const name = sp?.appId === '00000003-0000-0000-c000-000000000000' ? 'graph' : (sp?.displayName ?? id);
          resources.set(id, { name, roles: new Map((sp?.appRoles || []).map((r) => [r.id, r.value])) });
        }
        return resources.get(id);
      }

      const nhis = [];
      for (const app of apps) {
        const sp = (await all(`/servicePrincipals?$filter=${encodeURIComponent(`appId eq '${app.appId}'`)}&$select=id,accountEnabled`))[0];
        const permissions = [];
        if (sp) {
          for (const a of await all(`/servicePrincipals/${sp.id}/appRoleAssignments`)) {
            const r = await resource(a.resourceId);
            permissions.push(`${r.name}:${r.roles.get(a.appRoleId) ?? a.appRoleId}`);
          }
        }
        const owners = (await all(`/applications/${app.id}/owners?$select=id,userPrincipalName,displayName`))
          .map((o) => o.userPrincipalName || o.displayName || o.id);
        nhis.push({
          id: `entra:${app.displayName}`,
          source: 'entra',
          kind: 'app-registration',
          name: app.displayName,
          ref: app.appId,
          enabled: sp ? sp.accountEnabled !== false : true,
          createdAt: app.createdDateTime ?? null,
          credentials: [
            ...(app.passwordCredentials || []).map((p) => ({
              type: 'secret', id: p.keyId, name: p.displayName || '', hint: p.hint || '',
              createdAt: p.startDateTime ?? null, expiresAt: p.endDateTime ?? null,
            })),
            ...(app.keyCredentials || []).map((k) => ({
              type: 'certificate', id: k.keyId, name: k.displayName || '',
              createdAt: k.startDateTime ?? null, expiresAt: k.endDateTime ?? null,
            })),
          ],
          permissions: permissions.sort(),
          serviceAccount: null,
          owners,
          lastUsed: null,
          lastUsedHow: null,
          lastUsedKnown: false, // servicePrincipalSignInActivities needs Entra ID P1
          config: null,
        });
      }
      return { nhis, secrets: new Map(), evidence: {} };
    },
  };
}
