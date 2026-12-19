// Terraform state holds every secret Terraform made or read, in clear text
// (client secrets, Entra app passwords, sensitive outputs). It is ignored by
// git here, but it is the richest file on the disk.
export default {
  id: 'secrets-in-state',
  title: 'Secrets in Terraform state',
  scan: true,
  run(ctx) {
    const byFile = new Map();
    for (const h of ctx.scan?.hits ?? []) {
      if (h.type !== 'known-secret' || !h.state || h.where === 'history') continue;
      const k = `${h.repo}/${h.file}`;
      byFile.set(k, (byFile.get(k) ?? new Set()).add(h.nhiId));
    }
    return [...byFile].map(([file, ids]) => ({
      nhiId: `repo:${file.split('/')[0]}`, key: file, severity: 'low',
      message: `${file} holds the secrets of ${ids.size} machine identities in clear text.`,
      fix: 'Keep it out of git and backups you share. For a team, move state to an encrypted remote backend.',
      evidence: { file, identities: [...ids].sort() },
    }));
  },
};
