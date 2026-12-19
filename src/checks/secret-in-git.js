// A credential in git: tracked now, or anywhere in the history. Deleting the
// file doesn't help (every clone and fork has the history): rotate.
export default {
  id: 'secret-in-git',
  title: 'Secret in git',
  scan: true,
  run(ctx) {
    const out = [];
    for (const h of ctx.scan?.hits ?? []) {
      if (h.where !== 'tracked' && h.where !== 'history') continue;
      if (h.type === 'known-secret' && !h.state) {
        out.push({
          nhiId: h.nhiId, key: `${h.repo}/${h.file}`, severity: 'critical',
          message: `The secret of ${h.nhiId} is in git: ${h.repo}/${h.file}${h.line ? ` line ${h.line}` : ''}${h.where === 'history' ? ` (history, commit ${h.commit})` : ''}.`,
          fix: `Rotate it first (${h.nhiId.startsWith('keycloak:') ? `npm run rotate -- ${h.nhiId.slice(9)}` : 'in its console'}). Then remove it from the file. If the repo is public, assume it is already copied.`,
          evidence: { repo: h.repo, file: h.file, line: h.line, where: h.where, commit: h.commit ?? null, variable: h.variable },
        });
      } else if (h.type === 'sensitive-file' && h.where === 'tracked') {
        out.push({
          nhiId: `repo:${h.repo}`, key: h.file, severity: 'critical',
          message: `${h.repo}/${h.file} is tracked by git: files like this hold secrets.`,
          fix: `git rm --cached ${h.file}, add it to .gitignore, and rotate every secret it held.`,
          evidence: { repo: h.repo, file: h.file },
        });
      } else if (h.type === 'pattern') {
        out.push({
          nhiId: `repo:${h.repo}`, key: `${h.file}|${h.rule}`, severity: 'high',
          message: `Something shaped like a credential (${h.rule}${h.variable ? `, ${h.variable}` : ''}) in ${h.repo}/${h.file}${h.line ? ` line ${h.line}` : ''}${h.where === 'history' ? ` (history, commit ${h.commit})` : ''}.`,
          fix: 'Check it. A real credential: rotate it and remove it. A test value: add "nhi-monitor:allow" on that line.',
          evidence: { repo: h.repo, file: h.file, line: h.line, rule: h.rule, where: h.where, commit: h.commit ?? null },
        });
      }
    }
    return out;
  },
};
