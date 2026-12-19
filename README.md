# nhi-monitor

Continuous discovery and risk checks for **non-human identities** (NHIs): OAuth clients, service accounts, app registration secrets, API tokens and the static keys that glue a lab together. Project 6 of my IAM portfolio, built on the [Northwind Lab](https://github.com/whitishbear/iam-lab).

Project 5 ([access-review-bot](https://github.com/whitishbear/access-review-bot)) reviews **people**, every quarter. Machine identities outnumber people, nobody signs off on them, and a leaked client secret is used within minutes. So this one runs **all the time**:

- every minute it reads Keycloak's machine sign-ins and alerts when a client signs in from an unexpected address or keeps failing;
- every hour it discovers every machine identity in Keycloak, Entra ID and Okta, checks each one against a declared inventory, and looks for copies of the lab's real secrets on disk and in git history;
- from the CLI, after a typed `yes`, it rotates a Keycloak secret end to end (new secret, written to its declared `.env` files, old one proven dead) or disables a client as a kill switch.

"Northwind" is a fictional company. Everything here is synthetic lab data.

## What it checks

Every finding has a severity, a plain-language message and a fix. One file per check in `src/checks/`.

| Check | Finds | Evidence |
|---|---|---|
| `unowned` | A client or app nobody declared (shadow NHI) | Discovery vs `policy/inventory.json` |
| `orphaned-owner` | Owner left (HR status `leaver`) or was never in HR | `iam-lab/hr/employees.csv` |
| `dangerous-permission` | Tier 0: can take over the identity system (`view-clients`, `manage-clients`, `realm-admin`, Graph `AppRoleAssignment.ReadWrite.All`, Okta super admin token...) | Roles and granted permissions |
| `privilege-drift` | Holds rights the inventory doesn't declare | Same |
| `stale-secret` | Secret older than its rotation period | Keycloak `client.secret.creation.time`, Graph credential dates, Okta |
| `expiring-secret` | Expires within 14 days, or expired and left behind | Graph, declared dates |
| `long-lived-secret` | Made to last longer than 180 days | Graph |
| `dormant` | Holds a secret, not used for 30 days | Keycloak `CLIENT_LOGIN`/`LOGIN` events, Okta token window |
| `risky-client-config` | Implicit flow, password grant, wildcard redirect, CORS `*`, machine client that also allows user sign-in, Okta token usable from any network | Client settings |
| `unexpected-network` | Client credentials used from an address outside its declared networks (or, with none declared, one never seen in its first 7 days) | `CLIENT_LOGIN` events |
| `failed-client-auth` | 5+ failed client sign-ins in 10 minutes: guessing, or an app still holding an old secret | `CLIENT_LOGIN_ERROR` events |
| `secret-in-git` | A real secret (exact match) or a credential-shaped string in a tracked file or anywhere in git history; a tracked `.env`/state file | Local repos |
| `secret-not-ignored` | A secret file one `git add -A` away from GitHub | Same |
| `secret-sprawl` | A copy of a real secret in a file the inventory doesn't list | Same |
| `secrets-in-state` | Terraform state holding N secrets in clear text | Same |
| `stale-copy` | A declared location holding an old secret (that app can't sign in) | Same |
| `retired-still-active` | Retired in the inventory, still enabled | Discovery |

Findings have a life cycle (open, accepted, resolved, reopened), alert once (email to the owner and the security inbox, optional Slack/Discord webhook), and every step lands in a hash-chained audit log.

## The inventory is the policy

`policy/inventory.json` declares every machine identity of the lab: owner (a person in HR), purpose, the permissions it should hold, how often to rotate it, the networks it may sign in from, and **where its secret is allowed to live** (`jml-scim/.env:JML_CLIENT_SECRET`). Change it by pull request: the PR is the approval. A tier-0 permission that is truly needed gets an `acceptedRisks` entry with a reason, an approver and an end date; after that date the finding opens again.

## How it works

```
Keycloak admin API (nhi-monitor: view-clients, view-users, view-events) ─┐
Microsoft Graph (Application.Read.All)                                   ├─> discover ─> checks ─> findings ─> alerts
Okta API (SSWS token)                                                    │        │
Declared NHIs (master realm client, tunnel token, Brevo key, SCIM tokens)┘        └─> repo scan (exact secrets + patterns, history)
Keycloak events (every minute) ─> addresses + failures ─> checks ─> alerts
CLI: rotate / disable / enable (nhi-rotator: manage-clients, separate .env.rotator)
```

Stack: Node 22.13+, Express 5, `node:sqlite`, nodemailer. No other runtime dependencies. Design notes and what I learned about Keycloak along the way: [docs/design.md](docs/design.md).

## Run it

Needs the Northwind Lab with project 6 applied (`terraform/keycloak/nhi-monitor.tf`).

```powershell
npm install
.\scripts\write-env.ps1        # .env and .env.rotator from terraform outputs
npm run discover               # one full run, prints new findings
npm run inventory              # every machine identity: owner, privilege, secret age, last use
npm run dev                    # dashboard http://localhost:3008 + the minute/hour loops
```

| Command | Does |
|---|---|
| `npm run discover` | Full run (`--no-scan`, `--hr <csv>`, `--now <date>`) |
| `npm run findings` | Open findings and accepted risks |
| `npm run watch` | Machine sign-ins every minute (`--once`) |
| `npm run scan` | Repo scan only, without Keycloak's secrets |
| `npm run rotate -- <client>` | Rotate a Keycloak secret, closed loop |
| `npm run disable -- <client>` / `enable` | Kill switch, verified with the client's own secret |
| `npm run report` | Dated Markdown report in `reports/` |
| `npm run verify-log` | Check the audit hash chain |
| `npm test` | Unit tests (no lab needed) |

Docker (`docker compose up -d --build`) runs the always-on part (discovery, events, alerts, dashboard on `127.0.0.1:3008`) without the repo scan and without the rotator's secret.

Demos with expected output: [docs/demo-walkthrough.md](docs/demo-walkthrough.md).

## License

[MIT](LICENSE)
