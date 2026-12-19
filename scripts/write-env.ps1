# Builds this repo's .env and .env.rotator from the Northwind Lab's Terraform
# outputs (nhi_monitor_env, nhi_rotator_env, plus nhi_monitor_entra_env if
# Entra ID is applied).
#
#   .\scripts\write-env.ps1                              # lab in ..\iam-lab
#   .\scripts\write-env.ps1 -LabPath C:\Users\Admin\iam-lab
param(
  [string] $LabPath = (Join-Path $PSScriptRoot '..\..\iam-lab'),
  [switch] $Force
)
$ErrorActionPreference = 'Stop'

$envFile = Join-Path $PSScriptRoot '..\.env'
$rotFile = Join-Path $PSScriptRoot '..\.env.rotator'
if (((Test-Path $envFile) -or (Test-Path $rotFile)) -and -not $Force) {
  throw ".env or .env.rotator already exists. Use -Force to overwrite them."
}
if (-not (Test-Path (Join-Path $LabPath 'terraform\keycloak'))) { throw "No iam-lab at $LabPath. Pass -LabPath." }

# Terraform needs the lab's .env (Keycloak provider credentials, Brevo key).
. (Join-Path $LabPath 'scripts\load-env.ps1')
$kc = Join-Path $LabPath 'terraform\keycloak'
$out = terraform "-chdir=$kc" output -raw nhi_monitor_env
if ($LASTEXITCODE -ne 0 -or -not $out) { throw "No nhi_monitor_env output. Apply terraform/keycloak in the lab first." }
$rot = terraform "-chdir=$kc" output -raw nhi_rotator_env

$entra = $null
if (Test-Path (Join-Path $LabPath 'terraform\entra\terraform.tfstate')) {
  $entra = terraform "-chdir=$(Join-Path $LabPath 'terraform\entra')" output -raw nhi_monitor_entra_env 2>$null
  if ($LASTEXITCODE -ne 0) { $entra = $null }
}

$hrCsv = (Resolve-Path (Join-Path $LabPath 'hr\employees.csv')).Path -replace '\\', '/'
$root = (Resolve-Path (Join-Path $LabPath '..')).Path -replace '\\', '/'

$lines = @(
  '# Written by scripts/write-env.ps1. Never commit this file.'
  "HR_CSV=$hrCsv"
  "SCAN_ROOTS=$root"
  "EVIDENCE_SINCE="
  '# Empty for the first week: the monitor learns the usual addresses.'
  'NETWORK_HOME='
  'WATCH_SECONDS=60'
  'DISCOVER_MINUTES=60'
  'ALERT_MIN_SEVERITY=high'
  'SECURITY_EMAIL=jamal.wilson@gilbertobi.com'
  'EMAIL_DOMAIN=gilbertobi.com'
  'MAIL_MODE=outbox'
  ''
  '# For MAIL_MODE=smtp: the same Brevo login and key as the lab (declared in the inventory).'
  "SMTP_USER=$env:TF_VAR_brevo_smtp_login"
  "SMTP_PASS=$env:TF_VAR_brevo_smtp_key"
  'ALERT_WEBHOOK_URL='
  ''
  '# Okta (optional): https://<org>.okta.com and an API token named nhi-monitor.'
  'OKTA_ORG_URL='
  'OKTA_MONITOR_TOKEN='
  ''
  '# --- from terraform output nhi_monitor_env ---'
) + ($out -split "`r?`n" | Where-Object { $_ })
if ($entra) {
  $lines += @('', '# --- from terraform output nhi_monitor_entra_env ---') + ($entra -split "`r?`n" | Where-Object { $_ })
}
Set-Content -Path $envFile -Value $lines -Encoding ascii
Set-Content -Path $rotFile -Value (@('# Written by scripts/write-env.ps1. Only rotate, disable and enable read this. Never commit it.') + ($rot -split "`r?`n" | Where-Object { $_ })) -Encoding ascii
Write-Host "Wrote $((Resolve-Path $envFile).Path)$(if ($entra) { ' (with Entra ID)' }) and .env.rotator"
