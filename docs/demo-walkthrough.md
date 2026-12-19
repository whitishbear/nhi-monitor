# Demo walkthrough

Ten short demos, each a video of a few minutes. Every command is PowerShell on the lab machine, in `C:\Users\Admin\nhi-monitor` unless it says otherwise. Expected output is what I got on Keycloak 26.6.3 in the cloud; your ids, dates and counts will differ.

Before each demo, start a transcript for the blog:

```powershell
Start-Transcript -Path C:\Users\Admin\blog-notes\p6-demoN-<name>.txt -Append
# ... demo ...
Stop-Transcript
```

Setup (once): the lab is up with the tunnel (`docker compose --profile tunnel up -d` in iam-lab), project 6 is applied, and `.env` / `.env.rotator` exist (`.\scripts\write-env.ps1`). Keep a second terminal with `npm run dev` running: it is the "always on" monitor (dashboard at http://localhost:3008, sign-ins every minute, discovery every hour).

## Demo 1: day one, what machine identities do we have?

```powershell
npm run discover
npm run inventory
```

Expected: 13 identities from Keycloak plus 4 declared ones (and Entra/Okta ones if configured), and every git repo in C:\Users\Admin scanned. First findings on a clean lab:

```
  critical dangerous-permission  Keycloak master realm client "terraform": realm-management:realm-admin (full control of the realm).
  accepted dangerous-permission  nhi-monitor: realm-management:view-clients (returns every client secret in clear text ...)
  accepted dangerous-permission  nhi-rotator: realm-management:manage-clients (...)
  low      stale-secret          Cloudflare Tunnel token (northwind-lab): nobody knows how old this secret is.
  low      secrets-in-state      iam-lab/terraform/keycloak/terraform.tfstate holds the secrets of 9 machine identities in clear text.
```

Talking points: the inventory table on the dashboard sorted by privilege; the monitor itself is tier 0 (design.md section 2) and says so; the declared ones it can't see through an API. Fill in `createdAt` for the four declared secrets in `policy/inventory.json` (by PR) to clear the "nobody knows" findings, or rotate them.

With Entra ID configured, expect also `critical dangerous-permission terraform: graph:AppRoleAssignment.ReadWrite.All (...)`. **Untested** (no live tenant in my sandbox).

## Demo 2: the shadow service account

Someone makes a "temporary" client by hand. In the Keycloak admin console (northwind realm): Clients > Create client > `quick-test`, Client authentication on, only Service accounts roles ticked. Then Service account roles > Assign role > Filter by clients > `realm-management` `manage-users`.

Wait for the minute tick, or:

```powershell
npm run discover -- --no-scan
```

Expected:

```
  high     unowned               quick-test (keycloak service-account) is not in policy/inventory.json: no owner, no declared purpose, and it holds realm-management:manage-users.
```

and an email in `data/outbox/` for the security inbox. Clean up:

```powershell
npm run disable -- quick-test      # type yes
# quick-test is now disabled. Its secret is refused (Invalid client or Invalid client credentials). Verified: yes.
```

Then delete it in the console and run `npm run discover -- --no-scan`: `resolved unowned keycloak:quick-test`.

## Demo 3: a stolen secret, caught within a minute

The attacker "found" jml-sync's secret (it can read and change every user). With `npm run dev` running in the other terminal:

```powershell
npm run demo:stolen-secret -- jml-sync
```

Expected:

```
"Found" the secret of jml-sync in jml-scim/.env:JML_CLIENT_SECRET.
Asking https://sso.gilbertobi.com/realms/northwind for a token, as 198.51.100.23.
Got an access token for jml-sync (valid 300 s).
With it: read alice.chen, amara.eze, arjun.mehta ... (and could realm-management:view-users, realm-management:manage-users).
```

Within a minute the monitor terminal prints `watch: ... 1 new findings`, and:

```
  critical unexpected-network    jml-sync signed in from 198.51.100.23, ...
```

`198.51.100.23` is a documentation address the script pretends to come from (see demo 4). If the event shows your own address instead (the tunnel may not pass the header through: **untested**), run it with `--direct` (straight to `http://localhost:8080`, tested), or run it with `--real` from another network such as a phone hotspot.

If you haven't set `NETWORK_HOME` yet, the monitor is still learning (first 7 days) and stays quiet. For the demo, look at jml-sync's page on the dashboard ("Addresses it signed in from"), put your usual address in `.env` as `NETWORK_HOME=<that address>/32`, restart `npm run dev`, and run the demo again.

Respond: kill switch, then rotation.

```powershell
npm run disable -- jml-sync        # yes
npm run demo:stolen-secret -- jml-sync
# Refused: 401 invalid_client Invalid client or Invalid client credentials
npm run rotate -- jml-sync         # yes: new secret written to jml-scim/.env
npm run enable -- jml-sync         # yes
```

Expected from rotate:

```
  updated                    jml-scim/.env:JML_CLIENT_SECRET
New secret accepted by Keycloak: yes. Old secret refused: yes (Invalid client or Invalid client credentials).
```

Then in iam-lab: `terraform -chdir=terraform/keycloak apply -refresh-only` (so `terraform output jml_env` has the new secret) and `terraform -chdir=terraform/keycloak plan` says No changes. In jml-scim, `npm run plan` still works (it read the new `.env`).

Side note for the blog: `npm run demo:stolen-secret -- finance-batch` is refused with `DPoP proof is missing`, but DPoP doesn't protect a stolen secret: the attacker can make their own key.

## Demo 4: the same attack, invisible

```powershell
npm run demo:stolen-secret -- jml-sync --from <your NETWORK_HOME address>
```

The token is issued and the monitor says nothing: Keycloak logged the address the attacker chose (design.md section 4). Lesson: the address check is a tripwire, not a wall. Rotate again afterwards (`npm run rotate -- jml-sync`).

## Demo 5: secret sprawl and the near-leak

Make a "backup" the way people do:

```powershell
Copy-Item ..\jml-scim\.env ..\zero-trust-gateway\.env.bak
npm run discover
```

Expected (zero-trust-gateway's `.gitignore` ignores `.env` but not `.env.bak`):

```
  high     secret-not-ignored    zero-trust-gateway/.env.bak is not in .gitignore: the next "git add -A" commits it.
  high     secret-not-ignored    The secret of keycloak:jml-sync is in zero-trust-gateway/.env.bak, which git doesn't ignore.
```

Delete it (`Remove-Item ..\zero-trust-gateway\.env.bak`) and run `npm run discover`: both resolved.

## Demo 6: deleted from git, still leaked

Use a scratch repo that is never pushed:

```powershell
mkdir ..\leak-demo; cd ..\leak-demo; git init -b main
"jml secret for later: $((Get-Content ..\jml-scim\.env | Select-String JML_CLIENT_SECRET) -replace '.*=','')" | Set-Content notes.md
git add -A; git commit -m "notes"
git rm notes.md; git commit -m "oops, remove"
cd ..\nhi-monitor; npm run discover
```

Expected:

```
  critical secret-in-git         The secret of keycloak:jml-sync is in git: leak-demo/notes.md (history, commit 1a2b3c4d5e6f).
```

The file is gone, the secret is not. Fix: `npm run rotate -- jml-sync`, then delete the scratch folder. (Tested with a committed-then-deleted file.)

## Demo 7: the owner leaves

```powershell
npm run demo:hr-leaver -- zoe.campbell
npm run discover -- --hr data/hr-what-if.csv --no-scan
```

Expected:

```
Wrote data/hr-what-if.csv: zoe.campbell has left. They own keycloak:finance-batch.
  high     orphaned-owner        finance-batch is owned by zoe.campbell, who has left (HR status leaver).
```

The real HR file isn't touched: the next `npm run discover` resolves it. Talking point: project 1's leaver flow disables Zoe's account; nothing in it touches the batch job she owns.

## Demo 8: a role granted by hand

Admin console: Clients > `access-review-bot` > Service account roles > Assign role > `realm-management` `manage-clients`.

```powershell
npm run discover -- --no-scan
```

Expected:

```
  critical dangerous-permission  access-review-bot: realm-management:manage-clients (can change any client: redirect URIs, secrets, scopes).
  critical privilege-drift       access-review-bot holds realm-management:manage-clients, which the inventory doesn't declare.
```

In iam-lab, `terraform -chdir=terraform/keycloak plan` says **No changes**: Terraform doesn't remove a role it didn't grant (same lesson as project 5). Remove it in the console (Unassign), discover again: both resolved.

## Demo 9: rehearse next quarter

Use a separate database so the rehearsal doesn't touch the real findings:

```powershell
$env:NHI_DB = 'data/rehearsal.db'
npm run discover -- --now 2027-04-01T09:00:00Z --no-scan
Remove-Item Env:NHI_DB
```

Expected: `stale-secret` for every Keycloak secret older than 90 days (nhi-monitor and nhi-rotator at 30 days, critical), and `dormant` for clients with no use since the first discovery.

## Demo 10: the report and the audit trail

```powershell
npm run report
npm run verify-log
```

Expected: `reports/<date>/report.md` (inventory, open findings, accepted risks, resolved, last audit hash) and `Audit log intact: N entries, last hash ...`. The Activity page of the dashboard shows the same log.

## Okta (optional, untested)

Okta Admin > Security > API > Tokens > Create token `nhi-monitor`. Put `OKTA_ORG_URL` and `OKTA_MONITOR_TOKEN` in `.env`, then `npm run discover`. Expected: each API token (`terraform`, `access-review-bot`, `nhi-monitor`) as `okta-token:<name>` with `okta-role:SUPER_ADMIN` (critical `dangerous-permission`) and `risky-client-config` "usable from any network"; the project 2 OIDC app with its client secret's age. If your Terraform token has another name, rename its id in the inventory (by PR).
