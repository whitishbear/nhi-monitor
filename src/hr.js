// The HR feed (iam-lab/hr/employees.csv). Every machine identity needs a
// human owner who still works here: an owner who left, or who was never in
// HR, makes the identity an orphan.
import { readFileSync } from 'node:fs';

export function readHr(path) {
  return parseHr(readFileSync(path, 'utf8'));
}

export function parseHr(text) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).filter((l) => l.trim() !== '');
  const header = lines.shift().split(',').map((h) => h.trim());
  const people = lines.map((line) => {
    const cells = line.split(',');
    const row = Object.fromEntries(header.map((h, i) => [h, (cells[i] ?? '').trim()]));
    return {
      username: row.username,
      first: row.first,
      last: row.last,
      dept: row.dept,
      title: row.title,
      manager: row.manager || null,
      roles: row.roles ? row.roles.split(';').map((r) => r.trim()).filter(Boolean) : [],
      status: row.status || 'active',
    };
  });
  return { header, people, byUsername: new Map(people.map((p) => [p.username, p])) };
}
