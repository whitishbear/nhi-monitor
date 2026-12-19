// Okta management API with an SSWS API token (read calls only). Two kinds of
// machine identity:
//   API tokens  carry the rights of the admin who made them, can't be scoped,
//               and expire only after 30 days unused (tokenWindow). Okta
//               slides expiresAt forward on each use, so
//               expiresAt - tokenWindow ~ when it was last used.
//   OIDC apps   client secrets (dates and status) and the Okta API scopes
//               granted to the app.
//
// The monitor's own token is one of the tokens it lists, and it is a super
// admin token: Integrator Free has no read-only way to read API tokens.
//
// Not tested against a live org (see HANDOVER.md).

const DURATION = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$/;
export function durationMs(iso) {
  const m = DURATION.exec(iso || '');
  if (!m) return null;
  return ((Number(m[1] || 0) * 24 + Number(m[2] || 0)) * 60 + Number(m[3] || 0)) * 60_000;
}

export function oktaConnector({ orgUrl, token }, fetchImpl = fetch) {
  async function all(path) {
    const out = [];
    let next = `${orgUrl}${path}`;
    while (next) {
      const res = await fetchImpl(next, { headers: { Authorization: `SSWS ${token}`, Accept: 'application/json' } });
      const body = await res.json().catch(() => null);
      if (!res.ok) throw new Error(`Okta GET ${next} failed (${res.status}): ${body?.errorSummary || 'no detail'}`);
      out.push(...[].concat(body ?? []));
      const link = res.headers.get('link') || '';
      next = /<([^>]+)>;\s*rel="next"/.exec(link)?.[1] ?? null;
    }
    return out;
  }

  return {
    source: 'okta',

    async discover() {
      const nhis = [];
      const roleCache = new Map();
      for (const t of await all('/api/v1/api-tokens')) {
        if (!roleCache.has(t.userId)) {
          const roles = await all(`/api/v1/users/${t.userId}/roles`).catch(() => []);
          roleCache.set(t.userId, roles.map((r) => `okta-role:${r.type}`));
        }
        const window = durationMs(t.tokenWindow);
        const lastUsed = t.expiresAt && window ? new Date(Date.parse(t.expiresAt) - window).toISOString() : null;
        nhis.push({
          id: `okta-token:${t.name}`,
          source: 'okta',
          kind: 'api-token',
          name: t.name,
          ref: t.id,
          enabled: true,
          createdAt: t.created ?? null,
          credentials: [{ type: 'token', id: t.id, createdAt: t.created ?? null, expiresAt: null }],
          permissions: roleCache.get(t.userId),
          serviceAccount: t.userId,
          owners: [],
          // Okta only moves expiresAt when the token is used.
          lastUsed: lastUsed && lastUsed > t.created ? lastUsed : null,
          lastUsedHow: 'API call (estimated from expiresAt)',
          lastUsedKnown: !!window,
          config: { network: t.network?.connection ?? 'ANYWHERE' },
        });
      }

      const apps = (await all('/api/v1/apps?limit=200')).filter((a) => a.signOnMode === 'OPENID_CONNECT' && a.status === 'ACTIVE');
      for (const a of apps) {
        const auth = a.credentials?.oauthClient?.token_endpoint_auth_method;
        if (auth === 'none') continue; // public client: no secret
        const secrets = auth === 'private_key_jwt' ? [] : await all(`/api/v1/apps/${a.id}/credentials/secrets`).catch(() => []);
        const grants = await all(`/api/v1/apps/${a.id}/grants`).catch(() => []);
        nhis.push({
          id: `okta-app:${a.label}`,
          source: 'okta',
          kind: a.settings?.oauthClient?.application_type === 'service' ? 'service-app' : 'oidc-app',
          name: a.label,
          ref: a.id,
          enabled: a.status === 'ACTIVE',
          createdAt: a.created ?? null,
          credentials: secrets.filter((s) => s.status === 'ACTIVE').map((s) => ({
            type: 'secret', id: s.id, createdAt: s.created ?? null, expiresAt: null,
          })),
          permissions: grants.filter((g) => g.status === 'ACTIVE').map((g) => `okta-scope:${g.scopeId}`).sort(),
          serviceAccount: null,
          owners: [],
          lastUsed: null,
          lastUsedHow: null,
          lastUsedKnown: false,
          config: { tokenEndpointAuthMethod: auth },
        });
      }
      return { nhis, secrets: new Map(), evidence: {} };
    },
  };
}
