# Design notes

Why the NHI monitor works the way it does, and what the lab taught me. Facts marked **tested** were checked on Keycloak 26.6.3 (the lab's version) with provider keycloak 5.11.0; the rest say where they come from.

## 1. Inventory first, discovery second

A scanner that lists 40 service accounts is a spreadsheet, not a control. The control is the difference between what exists and what someone declared. So `policy/inventory.json` is the policy: each machine identity has a human owner from HR, a purpose, the permissions it should hold, a rotation period, allowed networks and the places its secret may live. Discovery is compared to it on every run. Changing the inventory takes a pull request, which is the approval and the record.

Consequences:

- An identity nobody declared is a finding (`unowned`), and its severity follows its privilege: a forgotten test client with `realm-admin` is critical.
- Owners come from the same HR file as people (projects 1 and 5), so a leaver who owned a service account turns it into an orphan the same day (`orphaned-owner`).
- Risk that is accepted is still recorded, with who accepted it and until when. Expired acceptance reopens the finding.

## 2. "Read only" can still read every secret (tested)

The monitor needs to list clients, so it needs `view-clients`. In Keycloak 26.6, `GET /admin/realms/{realm}/clients` with only `view-clients` returns **each client's `secret` in clear text**, and `GET /clients/{id}/client-secret` answers 200 too. `query-clients` alone returns an empty list. There is no role that lists clients without their secrets.

So the read-only monitor can impersonate every client in the realm. I treat `view-clients` as tier 0, the monitor flags itself, and the inventory records an accepted risk with the mitigations: 30-day rotation, its own address check, secrets held in memory only (used to find copies on disk, never written to the database, logs or reports), and the write half split out into `nhi-rotator`, whose secret lives in a separate `.env.rotator` that the container never sees.

## 3. Finding leaks by exact match

Pattern scanners guess. Because the monitor already knows every Keycloak secret (section 2) and can read the declared locations of the others (Entra, Okta, the tunnel token, the Brevo key, the SCIM tokens), it looks for **exact copies**: no false positives, and it names the identity whose secret leaked. Patterns (Okta SSWS, Entra `xxx8Q~` secrets, Brevo keys, tunnel tokens, private keys, `NAME_SECRET=<long value>`) cover what it doesn't know. It reads tracked files, untracked files that git would add, ignored secret files (`.env*`, `*.tfstate`) and the whole git history (`git log --all -p`), because a secret deleted in a later commit is still in every clone.

Where a copy is matters more than that it exists:

| Where | Finding |
|---|---|
| A declared location | Fine (and checked against the live secret: `stale-copy`) |
| Tracked or in history | `secret-in-git`, critical: rotate first |
| Untracked, not ignored | `secret-not-ignored`: every handover in this lab says `git add -A` |
| Ignored, undeclared | `secret-sprawl`: one more place to rotate and to lose |
| Terraform state | `secrets-in-state`, low: 9 Keycloak secrets in the lab's state file (tested) |

## 4. The address check, and how to fool it (tested)

`CLIENT_LOGIN` events carry `ipAddress`. The watcher records, per identity, every address it used; outside the declared networks it is a stolen-secret alert within a minute. With no networks declared yet, the first 7 days are learned and later new addresses alert.

But with `KC_PROXY_HEADERS=xforwarded`, Keycloak logs the **left-most** `X-Forwarded-For` entry. Sending `X-Forwarded-For: 198.51.100.24, 203.0.113.9` produced an event with `ipAddress=198.51.100.24` (tested). Cloudflare **appends** the connecting address to an `X-Forwarded-For` the client already sent ([Cloudflare docs](https://developers.cloudflare.com/fundamentals/reference/http-headers/)), so through the tunnel an attacker can choose what Keycloak logs, including your home address. Not tested end to end through the tunnel.

Lessons for the write-up: a hit is strong evidence, a miss is no evidence; IP allow-lists are not identity. The real fixes bind the credential to something the attacker doesn't have: `private_key_jwt` or mTLS client authentication, or no secret at all (workload identity federation).

DPoP is not that fix. `finance-batch` (project 4, DPoP required) refused the stolen secret with `DPoP proof is missing` (tested), but an attacker with the secret can make their own DPoP key. DPoP protects stolen **tokens**, not stolen **secrets**.

## 5. Rotation, closed loop (tested)

`npm run rotate -- <client>`:

1. `nhi-rotator` regenerates the secret. The old one stops working at once: Keycloak has no grace period unless you set up a client policy with the secret-rotation executor (not used here).
2. The new value is written into every declared location, keeping each `.env` file's other lines and line endings. Nowhere else.
3. The new secret is tried (accepted) and the old one (refused). The CLI never prints either value; the audit log records names and results only.
4. The next discovery resolves `stale-secret` and `stale-copy`; an app that wasn't updated shows up as `failed-client-auth`.

Rotating outside Terraform is safe: `terraform plan` afterwards says **No changes** (the provider reads the secret back into state), but `terraform output` shows the old value until `terraform apply -refresh-only` (tested).

How Keycloak answers token requests (tested, 26.6.3), which the verification relies on:

| Situation | Answer |
|---|---|
| Wrong secret | 401 `unauthorized_client` "Invalid client or Invalid client credentials" |
| Right secret, no service account | 401 `unauthorized_client` "Client not enabled to retrieve service account" |
| Right secret, DPoP required | 400 `invalid_request` "DPoP proof is missing" |
| Client disabled | 401 `invalid_client` "Invalid client or Invalid client credentials": the same words as a wrong secret, another error code |

`npm run disable` is the kill switch: no new tokens for anyone holding the secret, verified with the client's own secret. Tokens already issued stay valid until they expire, which is why every machine client in the lab has 5-minute tokens.

## 6. Privilege tiers

`policy/checks.json` sorts permissions into **tier 0** (can take over the identity system), **admin** (can change people, groups, apps), **limited** and **none**. Severity follows the tier everywhere. Tier 0 includes:

- Keycloak `view-clients` (section 2), `manage-clients`, `realm-admin`, `manage-realm`, `impersonation`.
- Microsoft Graph `AppRoleAssignment.ReadWrite.All` (an app can grant itself any permission, a known path to Global Administrator), `Application.ReadWrite.All` (add a secret to any app and sign in as it), `RoleManagement.ReadWrite.Directory`. The lab's own `terraform` app registration holds the first two, so the monitor's first Entra run reports it as critical. That is correct: Terraform's identity is the most powerful one in the tenant.
- Okta `SUPER_ADMIN`: an Okta API token carries its admin's rights and can't be scoped. Every SSWS token in the lab, the monitor's included, is a super admin token. The fix (an OAuth service app with `okta.*.read` scopes and `private_key_jwt`) is noted, not built.

## 7. Free-tier limits

- Entra ID Free has no service principal sign-in activity (P1), so `dormant` can't judge Entra apps. Credentials, owners and permissions are all readable with `Application.Read.All`.
- Okta API tokens have no "last used" field, but `expiresAt` slides forward on use, so `expiresAt - tokenWindow` estimates it.
- Keycloak doesn't record when a client was created; the secret's creation time (`client.secret.creation.time`) is the age that matters anyway. A client made with a fixed secret through the API has none ("age unknown").
- The master realm's `terraform` client is invisible from the `northwind` realm. It, the Cloudflare tunnel token, the Brevo key and the SCIM tokens are declared by hand (`source: declared`) and get the owner, age and leak checks.
