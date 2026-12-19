// A declared location holds a different secret than Keycloak has: the app
// there will fail to sign in (typical after a rotation that missed a file).
export default {
  id: 'stale-copy',
  title: 'Old copy of a secret',
  scan: true,
  run(ctx) {
    return (ctx.scan?.locations ?? []).filter((l) => l.found && l.matchesLive === false).map((l) => ({
      nhiId: l.nhiId, key: l.location, severity: 'medium',
      message: `${l.location} holds an old secret for ${l.nhiId}: that app can't sign in.`,
      fix: `npm run rotate -- ${l.nhiId.replace(/^keycloak:/, '')} writes the current secret to every declared location, or copy it from terraform output.`,
      evidence: { location: l.location },
    }));
  },
};
