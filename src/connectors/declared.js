// Machine identities the monitor can't see through an API, declared by hand in
// policy/inventory.json: the Keycloak master realm's "terraform" client, the
// Cloudflare Tunnel token, the Brevo SMTP key, the static SCIM tokens. They
// still get the owner, age and leak checks, and their values are read from
// their declared .env locations to look for copies (see src/scan/repos.js).

export function declaredConnector(inventory) {
  return {
    source: 'declared',
    async discover() {
      const nhis = inventory.nhis.filter((e) => e.source === 'declared').map((e) => ({
        id: e.id,
        source: 'declared',
        kind: 'declared',
        name: e.name || e.id,
        ref: null,
        enabled: e.status !== 'retired',
        createdAt: e.createdAt ?? null,
        credentials: [{ type: 'secret', id: 'declared', createdAt: e.createdAt ?? null, expiresAt: e.expiresAt ?? null }],
        permissions: e.permissions || [],
        serviceAccount: null,
        owners: [],
        lastUsed: null,
        lastUsedHow: null,
        lastUsedKnown: false,
        config: null,
      }));
      return { nhis, secrets: new Map(), evidence: {} };
    },
  };
}
