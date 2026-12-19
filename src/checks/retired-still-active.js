// The inventory says retired, but the identity still exists and is enabled
// (or was even used). Decommissioning that stopped half way.
export default {
  id: 'retired-still-active',
  title: 'Retired but still enabled',
  run(ctx) {
    return ctx.nhis.filter((n) => n.enabled && ctx.inventory.get(n.id)?.status === 'retired').map((n) => ({
      nhiId: n.id,
      severity: n.lastUsed && n.lastUsed > (ctx.inventory.get(n.id).retiredAt ?? '') ? 'critical' : 'high',
      message: `${n.name} is retired in the inventory but still enabled${n.lastUsed ? ` (last used ${n.lastUsed.slice(0, 10)})` : ''}.`,
      fix: n.source === 'keycloak' ? `npm run disable -- ${n.name}, then delete it.` : 'Disable it, then delete it.',
      evidence: { lastUsed: n.lastUsed, retiredAt: ctx.inventory.get(n.id).retiredAt ?? null },
    }));
  },
};
