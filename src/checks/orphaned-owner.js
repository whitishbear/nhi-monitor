// The owner has left (HR status leaver) or was never in HR. The identity
// keeps working, but nobody is accountable for it any more: this is the
// machine side of project 1's leaver process.
import { tierOf } from './util.js';

export default {
  id: 'orphaned-owner',
  title: 'Owner left or unknown',
  run(ctx) {
    const out = [];
    for (const n of ctx.nhis) {
      const entry = ctx.inventory.get(n.id);
      if (!entry || !n.enabled) continue;
      const person = entry.owner ? ctx.hr.byUsername.get(entry.owner) : null;
      let why = null;
      if (!entry.owner) why = 'has no owner in the inventory';
      else if (!person) why = `is owned by ${entry.owner}, who is not in HR`;
      else if (person.status === 'leaver') why = `is owned by ${entry.owner}, who has left (HR status leaver)`;
      if (!why) continue;
      out.push({
        nhiId: n.id,
        severity: tierOf(n, ctx) === 'tier0' ? 'critical' : 'high',
        message: `${n.name} ${why}.`,
        fix: `Give it a new owner who still works here (their manager by default${person?.manager ? `: ${person.manager}` : ''}) by pull request, and have them rotate its secret: the person who left may have a copy.`,
        evidence: { owner: entry.owner ?? null, hrStatus: person?.status ?? 'not in HR', manager: person?.manager ?? null },
      });
    }
    return out;
  },
};
