// Alerts for new findings at or above ALERT_MIN_SEVERITY: one email per
// person (the identity's owner and the security inbox), plus an optional
// Slack or Discord webhook. A finding alerts once; it alerts again only if it
// was resolved and came back.
import { audit } from './audit.js';
import { SEVERITIES } from './checks/util.js';

export async function sendAlerts(db, cfg, send, findings, { now = new Date(), fetchImpl = fetch } = {}) {
  const min = SEVERITIES.indexOf(cfg.alerts.minSeverity);
  const due = findings.filter((f) => f.status === 'open' && SEVERITIES.indexOf(f.severity) >= min);
  if (!due.length) return { emails: 0, webhook: false, alerted: 0 };

  const to = new Map(); // address -> findings
  const add = (addr, f) => to.set(addr, [...(to.get(addr) || []), f]);
  for (const f of due) {
    add(cfg.alerts.securityEmail, f);
    const owner = cfg.inventory.nhis.find((e) => e.id === f.nhiId)?.owner;
    if (owner) add(`${owner}@${cfg.alerts.emailDomain}`, f);
  }
  const line = (f) => `[${f.severity.toUpperCase()}] ${f.message}\n  Fix: ${f.fix}`;
  let emails = 0;
  for (const [addr, list] of to) {
    const worst = list.reduce((a, f) => (SEVERITIES.indexOf(f.severity) > SEVERITIES.indexOf(a) ? f.severity : a), 'low');
    await send({
      to: addr,
      subject: `[NHI monitor] ${list.length} new ${worst} finding${list.length > 1 ? 's' : ''}: ${list[0].nhiId}${list.length > 1 ? ' and more' : ''}`,
      text: `The Northwind NHI monitor found something that needs a person.\n\n${list.map(line).join('\n\n')}\n\nDashboard (on the lab machine): http://localhost:${cfg.port}/\n`,
    });
    emails++;
  }
  let webhook = false;
  if (cfg.alerts.webhookUrl) {
    const text = `NHI monitor: ${due.length} new finding(s)\n${due.map((f) => `• [${f.severity}] ${f.message}`).join('\n')}`;
    try {
      const res = await fetchImpl(cfg.alerts.webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text, content: text.slice(0, 1900) }) });
      webhook = res.ok;
    } catch { webhook = false; }
  }
  const at = now.toISOString();
  for (const f of due) db.prepare('UPDATE findings SET alerted_at = ? WHERE fingerprint = ?').run(at, f.fingerprint);
  audit(db, 'monitor', 'alert.sent', { findings: due.map((f) => f.fingerprint), emails, webhook }, at);
  return { emails, webhook, alerted: due.length };
}
