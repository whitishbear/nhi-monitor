// A copy of a known secret in an ignored file the inventory doesn't list
// (an old .env.bak, a second app reusing the same key). Not leaked yet, but
// every copy is another place to rotate and another place to lose it from.
export default {
  id: 'secret-sprawl',
  title: 'Undeclared copy',
  scan: true,
  run(ctx) {
    return (ctx.scan?.hits ?? [])
      .filter((h) => h.type === 'known-secret' && h.where === 'ignored' && !h.state)
      .map((h) => ({
        nhiId: h.nhiId, key: `${h.repo}/${h.file}`, severity: 'medium',
        message: `A copy of the secret of ${h.nhiId} sits in ${h.repo}/${h.file}${h.variable ? ` (${h.variable})` : ''}, which the inventory doesn't list.`,
        fix: 'Delete the copy, or add the location to secretLocations by pull request if that app really needs it (then rotation updates it too).',
        evidence: { repo: h.repo, file: h.file, line: h.line, variable: h.variable },
      }));
  },
};
