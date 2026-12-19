// Settings from the environment (.env, .env.rotator) and the policy/ folder.
import { readFileSync } from 'node:fs';

const POLICY_DIR = new URL('../policy/', import.meta.url);
export const readPolicy = (name) => JSON.parse(readFileSync(new URL(name, POLICY_DIR), 'utf8'));

const list = (v) => (v || '').split(/[;,]/).map((s) => s.trim()).filter(Boolean);

export function loadConfig(overrides = {}, env = process.env) {
  // NETWORK_<NAME>=cidr,cidr  ->  networks.<name>
  const networks = { localhost: ['127.0.0.1/32', '::1/128'] };
  for (const [k, v] of Object.entries(env)) {
    const m = /^NETWORK_([A-Z0-9_]+)$/.exec(k);
    if (m && v) networks[m[1].toLowerCase()] = list(v);
  }
  return {
    port: Number(env.PORT || 3008),
    // 127.0.0.1 when run with npm; the Docker image sets 0.0.0.0.
    host: env.HOST || '127.0.0.1',
    dbPath: env.NHI_DB || 'data/nhi.db',
    reportsDir: env.REPORTS_DIR || 'reports',
    hrCsv: env.HR_CSV || '../iam-lab/hr/employees.csv',
    // The dashboard is a map of every machine credential: localhost only
    // unless this is on.
    dashboardPublic: env.DASHBOARD_PUBLIC === 'on',

    // Continuous mode (npm start): read new sign-in events every
    // WATCH_SECONDS, run a full discovery every DISCOVER_MINUTES.
    watchSeconds: Number(env.WATCH_SECONDS ?? 60),
    discoverMinutes: Number(env.DISCOVER_MINUTES ?? 60),
    // When Keycloak's CLIENT_LOGIN events started (the day project 5's
    // realm events were applied). Before that, "never used" means "unknown".
    evidenceSince: env.EVIDENCE_SINCE || '',

    // Folders that hold your repos (each subfolder with .git is scanned),
    // separated by ; or ,. Empty = no repo scan (the Docker default).
    scanRoots: list(env.SCAN_ROOTS ?? '..'),
    networks,

    keycloak: {
      issuer: env.KEYCLOAK_ISSUER || '',
      adminUrl: env.KEYCLOAK_ADMIN_URL || '',
      clientId: env.MONITOR_CLIENT_ID || 'nhi-monitor',
      clientSecret: env.MONITOR_CLIENT_SECRET || '',
      rotatorClientId: env.ROTATOR_CLIENT_ID || 'nhi-rotator',
      rotatorClientSecret: env.ROTATOR_CLIENT_SECRET || '',
    },
    // Optional sources. Left empty, the source is skipped.
    okta: {
      orgUrl: (env.OKTA_ORG_URL || '').replace(/\/$/, ''),
      token: env.OKTA_MONITOR_TOKEN || '',
    },
    entra: {
      tenantId: env.ENTRA_TENANT_ID || '',
      clientId: env.ENTRA_MONITOR_CLIENT_ID || '',
      clientSecret: env.ENTRA_MONITOR_CLIENT_SECRET || '',
    },

    alerts: {
      // Findings at or above this severity send an alert when they first appear.
      minSeverity: env.ALERT_MIN_SEVERITY || 'high',
      securityEmail: env.SECURITY_EMAIL || 'jamal.wilson@gilbertobi.com',
      emailDomain: env.EMAIL_DOMAIN || 'gilbertobi.com',
      // Optional: a Slack or Discord incoming webhook.
      webhookUrl: env.ALERT_WEBHOOK_URL || '',
    },
    mail: {
      // outbox: write each email to data/outbox/*.eml (no sending).
      // smtp:   send through SMTP_HOST (Brevo's relay in the lab).
      mode: env.MAIL_MODE || 'outbox',
      outboxDir: env.MAIL_OUTBOX || 'data/outbox',
      from: env.MAIL_FROM || 'Northwind NHI monitor <nhi-monitor@gilbertobi.com>',
      host: env.SMTP_HOST || 'smtp-relay.brevo.com',
      port: Number(env.SMTP_PORT || 587),
      user: env.SMTP_USER || '',
      pass: env.SMTP_PASS || '',
    },

    inventory: readPolicy('inventory.json'),
    policy: readPolicy('checks.json'),
    ...overrides,
  };
}
