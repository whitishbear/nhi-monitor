// Client settings that project 3's attacks used: implicit flow (tokens in the
// URL), password grant (the app sees passwords), wildcard redirect URIs
// (codes sent to the attacker), CORS for every origin. Plus machine clients
// that also allow user sign-in, and Okta tokens usable from anywhere.
export default {
  id: 'risky-client-config',
  title: 'Risky settings',
  run(ctx) {
    const out = [];
    for (const n of ctx.nhis) {
      if (!n.enabled || !n.config) continue;
      const c = n.config;
      const add = (key, severity, message, fix) => out.push({ nhiId: n.id, key, severity, message: `${n.name}: ${message}`, fix, evidence: { setting: key } });
      if (n.source === 'keycloak') {
        if (c.implicitFlow) add('implicit-flow', 'high', 'implicit flow is on (tokens travel in the URL).', 'Turn off implicit flow; use code flow with PKCE.');
        if (c.directAccessGrants) add('password-grant', 'high', 'password grant (direct access grants) is on: the app handles users\' passwords and skips MFA.', 'Turn off direct access grants.');
        if (c.redirectUris.some((u) => u.includes('*'))) add('wildcard-redirect', 'high', `redirect URIs with a wildcard: ${c.redirectUris.filter((u) => u.includes('*')).join(', ')}.`, 'List exact redirect URIs.');
        if (c.webOrigins.includes('*')) add('cors-any', 'medium', 'web origins "*": any website can call the token endpoint from a browser.', 'List exact origins, or "+" (the redirect URIs\' origins).');
        if (c.serviceAccounts && (c.standardFlow || c.directAccessGrants)) add('mixed-identity', 'medium', 'a service account that also allows user sign-in: one secret, two kinds of identity.', 'Split it into a machine client and a sign-in client.');
      }
      if (n.source === 'okta' && n.kind === 'api-token' && c.network === 'ANYWHERE') {
        add('token-any-network', 'low', 'API token usable from any network.', 'Restrict it to a network zone (Security > API > Tokens > the token > Network).');
      }
    }
    return out;
  },
};
