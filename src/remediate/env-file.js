// Write a new value into NAME=... lines of .env files, keeping everything
// else (comments, order, line endings) as it was.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { findRepos, parseLocation } from '../scan/repos.js';

export function setEnvValue(path, name, replace) {
  const text = readFileSync(path, 'utf8');
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  let changed = 0;
  const lines = text.split(/\r?\n/).map((line) => {
    const m = new RegExp(`^(\\s*(?:export\\s+)?${name}\\s*=\\s*)(.*)$`).exec(line);
    if (!m) return line;
    changed++;
    return m[1] + replace(m[2]);
  });
  if (changed) writeFileSync(path, lines.join(eol));
  return changed;
}

/** Where a secret's declared locations are on this machine. */
export function resolveLocations(cfg, entry) {
  const repos = findRepos(cfg.scanRoots);
  return (entry?.secretLocations ?? []).map((loc) => {
    const l = parseLocation(loc);
    const dir = l && repos.get(l.repo);
    const path = dir ? join(dir, l.file) : null;
    return { location: loc, path, variable: l?.variable ?? null, exists: !!path && existsSync(path) };
  });
}
