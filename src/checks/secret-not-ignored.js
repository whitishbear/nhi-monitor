// A secret file that git would add with the next `git add -A`: untracked
// and not in .gitignore. Every handover in this lab uses `git add -A`.
export default {
  id: 'secret-not-ignored',
  title: 'One git add away from a leak',
  scan: true,
  run(ctx) {
    const out = [];
    for (const h of ctx.scan?.hits ?? []) {
      if (h.where !== 'untracked') continue;
      if (h.type === 'sensitive-file') {
        out.push({
          nhiId: `repo:${h.repo}`, key: h.file, severity: 'high',
          message: `${h.repo}/${h.file} is not in .gitignore: the next "git add -A" commits it.`,
          fix: `Add ${h.file.split('/').pop()} to ${h.repo}/.gitignore now.`,
          evidence: { repo: h.repo, file: h.file },
        });
      } else if (h.type === 'known-secret') {
        out.push({
          nhiId: h.nhiId, key: `${h.repo}/${h.file}`, severity: 'high',
          message: `The secret of ${h.nhiId} is in ${h.repo}/${h.file}, which git doesn't ignore.`,
          fix: 'Delete the copy, or ignore the file. Copies spread: keep secrets in the declared .env only.',
          evidence: { repo: h.repo, file: h.file, line: h.line, variable: h.variable },
        });
      }
    }
    return out;
  },
};
