// Repeated failed client sign-ins (CLIENT_LOGIN_ERROR): someone trying
// secrets, or an app still holding an old secret after a rotation.
const DESCRIPTIONS = {
  invalid_client_credentials: 'wrong secret',
  client_disabled: 'client is disabled',
  client_not_found: 'no such client',
  invalid_dpop_proof: 'no or bad DPoP proof, e.g. a secret used without the app\'s DPoP key',
};

export default {
  id: 'failed-client-auth',
  title: 'Failed client sign-ins',
  events: true,
  run(ctx) {
    const { count, minutes } = ctx.policy.failedAuth;
    const since = new Date(ctx.now.getTime() - minutes * 60_000).toISOString();
    const rows = ctx.db.prepare(`SELECT client_id, error, COUNT(*) AS n, GROUP_CONCAT(DISTINCT ip) AS ips, MAX(at) AS last
      FROM client_events WHERE type = 'CLIENT_LOGIN_ERROR' AND at >= ? GROUP BY client_id, error`).all(since);
    return rows.filter((r) => r.n >= count).map((r) => ({
      nhiId: `keycloak:${r.client_id}`, key: r.error,
      severity: r.error === 'client_disabled' ? 'high' : 'medium',
      message: `${r.client_id}: ${r.n} failed sign-ins in ${minutes} minutes (${DESCRIPTIONS[r.error] ?? r.error}) from ${r.ips}.`,
      fix: r.error === 'client_disabled'
        ? 'Something still uses a client you disabled. If it is the attacker, good: the kill switch works. If it is your app, decide whether to enable it again.'
        : 'If you just rotated this secret, an app still has the old one: update its .env and restart it. Otherwise someone is guessing or using an old copy: check the addresses.',
      evidence: { error: r.error, count: r.n, ips: r.ips?.split(',') ?? [], last: r.last },
    }));
  },
};
