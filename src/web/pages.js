// Server-rendered pages. Everything shown is escaped.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const layout = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · NHI monitor</title><link rel="stylesheet" href="/style.css"></head><body>
<header><strong>Northwind NHI monitor</strong><nav><a href="/">Inventory</a><a href="/findings">Findings</a><a href="/activity">Activity</a></nav></header>
<main>${body}</main></body></html>`;

const sev = (s) => (s ? `<span class="sev ${esc(s)}">${esc(s)}</span>` : '');
const tier = (t) => `<span class="tier ${esc(t)}">${esc(t)}</span>`;
const date = (d) => (d ? esc(d.slice(0, 10)) : '');
const link = (id) => `<a href="/nhi/${encodeURIComponent(id)}">${esc(id)}</a>`;

export function inventoryPage({ snap, rows, summary }) {
  if (!snap) return layout('Inventory', '<p>No discovery yet. It runs at start-up and every hour; or run <code>npm run discover</code>.</p>');
  return layout('Inventory', `
<h1>Machine identities</h1>
<p class="meta">Discovery ${esc(snap.takenAt)} from ${esc(snap.sources.join(', '))}. ${rows.length} identities, ${rows.filter((r) => !r.declared).length} not in the inventory.
${summary.map((s) => `${sev(s.severity)} ${s.n}`).join(' ')}</p>
${snap.errors.length ? `<p class="warn">Failed: ${snap.errors.map((e) => esc(`${e.source}: ${e.error}`)).join('<br>')}</p>` : ''}
<table><thead><tr><th>Identity</th><th>Kind</th><th>Owner</th><th>Privilege</th><th>Secret age</th><th>Last used</th><th>Findings</th></tr></thead><tbody>
${rows.map((r) => `<tr class="${r.enabled ? '' : 'disabled'}"><td>${link(r.id)}${r.enabled ? '' : ' <small>(disabled)</small>'}</td><td>${esc(r.kind)}</td>
<td>${r.owner ? esc(r.owner) : '<span class="sev high">none</span>'}</td><td>${tier(r.tier)}</td>
<td>${r.secretAgeDays ?? '-'}${r.secretAgeDays !== null ? ' d' : ''}</td>
<td>${r.lastUsed ? date(r.lastUsed) : r.lastUsedKnown ? 'never' : '<small>unknown</small>'}</td>
<td>${r.findings ? `${r.findings} ${sev(r.worst)}` : ''}</td></tr>`).join('')}
</tbody></table>`);
}

const findingRow = (f) => `<tr><td>${sev(f.severity)}</td><td><code>${esc(f.check_id)}</code></td><td>${link(f.nhi_id)}</td>
<td>${esc(f.message)}<details><summary>Fix</summary>${esc(f.fix)}</details></td><td>${date(f.first_seen)}</td></tr>`;

export function findingsPage({ open, accepted, resolved }) {
  return layout('Findings', `
<h1>Open findings (${open.length})</h1>
<table><thead><tr><th></th><th>Check</th><th>Identity</th><th>What</th><th>Since</th></tr></thead><tbody>${open.map(findingRow).join('') || '<tr><td colspan="5">None.</td></tr>'}</tbody></table>
<h2>Accepted risks (${accepted.length})</h2>
<table><tbody>${accepted.map((f) => { const a = JSON.parse(f.accepted); return `<tr><td><code>${esc(f.check_id)}</code></td><td>${link(f.nhi_id)}</td><td>${esc(f.message)}<br><small>Accepted by ${esc(a.approvedBy)} until ${esc(a.until)}: ${esc(a.reason)}</small></td></tr>`; }).join('') || '<tr><td>None.</td></tr>'}</tbody></table>
<h2>Recently resolved</h2>
<table><tbody>${resolved.map((f) => `<tr><td>${date(f.resolved_at)}</td><td><code>${esc(f.check_id)}</code></td><td>${link(f.nhi_id)}</td><td>${esc(f.message)}</td></tr>`).join('') || '<tr><td>None.</td></tr>'}</tbody></table>`);
}

export function nhiPage({ nhi, entry, findings, ips, events }) {
  if (!nhi && !findings.length) return layout('Not found', '<p>No such identity in the latest discovery.</p>');
  const n = nhi ?? { id: findings[0].nhi_id, name: findings[0].nhi_id, credentials: [], permissions: [] };
  return layout(n.name, `
<h1>${esc(n.id)}</h1>
<dl>
<dt>Owner</dt><dd>${entry?.owner ? esc(entry.owner) : '<span class="sev high">not in the inventory</span>'}</dd>
<dt>Purpose</dt><dd>${esc(entry?.purpose ?? '')}</dd>
<dt>Kind</dt><dd>${esc(n.kind ?? '')} ${n.enabled === false ? '(disabled)' : ''}</dd>
<dt>Permissions</dt><dd>${n.permissions.map((p) => `<code>${esc(p)}</code>`).join(' ') || 'none'}</dd>
<dt>Declared</dt><dd>${(entry?.permissions ?? []).map((p) => `<code>${esc(p)}</code>`).join(' ') || 'none'}</dd>
<dt>Credentials</dt><dd>${n.credentials.map((c) => `${esc(c.type)} ${esc(c.name || c.id)}: made ${date(c.createdAt) || 'unknown'}${c.expiresAt ? `, expires ${date(c.expiresAt)}` : ''}`).join('<br>') || 'none'}</dd>
<dt>Secret lives in</dt><dd>${(entry?.secretLocations ?? []).map((l) => `<code>${esc(l)}</code>`).join(' ') || 'nowhere declared'}</dd>
<dt>Networks</dt><dd>${(entry?.networks ?? []).map(esc).join(', ') || 'learned'}</dd>
<dt>Last used</dt><dd>${n.lastUsed ? `${esc(n.lastUsed)} (${esc(n.lastUsedHow)})` : n.lastUsedKnown ? 'never' : 'unknown'}</dd>
</dl>
<h2>Findings</h2>
<table><tbody>${findings.map((f) => `<tr><td>${sev(f.status === 'open' ? f.severity : f.status)}</td><td><code>${esc(f.check_id)}</code></td><td>${esc(f.message)}<details><summary>Fix</summary>${esc(f.fix)}</details></td></tr>`).join('') || '<tr><td>None.</td></tr>'}</tbody></table>
<h2>Addresses it signed in from</h2>
<table><thead><tr><th>Address</th><th>First</th><th>Last</th><th>Times</th><th></th></tr></thead><tbody>
${ips.map((r) => `<tr><td>${esc(r.ip)}</td><td>${esc(r.first_seen)}</td><td>${esc(r.last_seen)}</td><td>${r.count}</td><td>${r.learned ? 'learned' : ''}</td></tr>`).join('') || '<tr><td colspan="5">No machine sign-ins recorded.</td></tr>'}</tbody></table>
<h2>Last machine sign-ins</h2>
<table><tbody>${events.map((e) => `<tr><td>${esc(e.at)}</td><td>${esc(e.type)}</td><td>${esc(e.ip)}</td><td>${esc(e.error ?? '')}</td></tr>`).join('') || '<tr><td>None.</td></tr>'}</tbody></table>`);
}

export function activityPage({ audit, chain }) {
  return layout('Activity', `
<h1>Audit log</h1>
<p class="meta">${chain.ok ? `Hash chain intact: ${chain.entries} entries.` : `<span class="sev critical">Hash chain BROKEN at entry ${chain.brokenAt}</span>`}</p>
<table><tbody>${audit.map((a) => `<tr><td>${a.seq}</td><td>${esc(a.at)}</td><td>${esc(a.actor)}</td><td><code>${esc(a.action)}</code></td><td><small>${esc(a.data.slice(0, 300))}</small></td></tr>`).join('')}</tbody></table>`);
}

export const forbiddenPage = () => layout('Local only', '<p>The NHI dashboard is a map of every machine credential, so it answers on the lab machine only (set DASHBOARD_PUBLIC=on to change that, and put it behind sign-in first).</p>');
