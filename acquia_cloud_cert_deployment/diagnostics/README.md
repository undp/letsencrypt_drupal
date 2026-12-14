# Production SSL diagnostics (steps 5-9)

These standalone scripts do not execute the renewal/deployment entry point.
Use them after runtime, credential-path, and network checks have passed.
No script starts dehydrated, changes Drupal, updates dependencies, deletes an
Acquia certificate, or sends Slack/Teams notifications.

## Safety and setup

Run as the cron account on the same Acquia host and environment. Coordinate a
window without concurrent scheduled renewal. Do not run the complete cron command.
Do not use `bash -x`, HTTP debug flags, dump environment variables, or print the
secrets file. Keep output private: inventory contains environment/certificate IDs.

The scripts share `CloudApi.php` and the package's PHP/Guzzle dependencies.
Deploy the package and install its locked dependencies together;
do not run the self-updating wrapper to obtain it. Preserve LF line endings in
shell scripts. All paths and commands below are for the Linux production server.

```bash
cd /home/undp/letsencrypt_drupal/acquia_cloud_cert_deployment
php diagnostics/api.php help
bash diagnostics/certificate_checks.sh --help

# Enter the full production environment ID, not an API credential.
read -r -p 'Production environment ID: ' ENV_UUID
```

Environment IDs may be plain UUIDs or numeric-prefix UUIDs such as
`5849-4610b146-aa5a-4aa8-aeaf-d5eead668301`. Supply the complete ID unchanged
to both `--environment` and `--confirm-environment`; the `ENV_UUID` variable
below holds either format. Organization scope still requires a plain UUID.

Credentials are loaded from exactly the same path as the existing client:
`/mnt/files/{$_ENV['AH_SITE_GROUP']}.{$_ENV['AH_SITE_ENVIRONMENT']}/secrets.settings.php`.
It must define `$acquia_cloud_token` and `$acquia_cloud_secret`. Missing PHP
`$_ENV` values fail explicitly rather than silently selecting another file.
Only the existing trusted secrets file is included; that inclusion executes PHP.
Its output and exception details are withheld. Credentials and bearer tokens are
not written to files, arguments, or stdout.

## Step 5: verify OAuth

The legacy HMAC probe has been removed along with its obsolete dependency.
The deployment client now uses the same OAuth implementation as these diagnostics.

```bash
php diagnostics/api.php inventory --environment "$ENV_UUID"
printf 'OAuth/inventory exit=%s\n' "$?"
```

`inventory` exchanges the same credentials for an OAuth bearer token and uses
it for certificate-list GETs. It prints a complete inventory of IDs, labels and
available activation metadata, not certificates/private keys. Pagination is
restricted to the exact target collection on `cloud.acquia.com`, with loop and
100-page limits. Redirects are never followed.

For a federated organization requiring scope:

```bash
read -r -p 'Organization UUID: ' ORG_UUID
php diagnostics/api.php inventory --environment "$ENV_UUID" \
  --scope "organization:${ORG_UUID}"
```

Pass that same scope option to subsequent OAuth actions if required, or set
`$acquia_cloud_scope` in the trusted secrets file for both production and diagnostics.

Interpretation:

| Result | Next step |
| --- | --- |
| OAuth 400/401 | Verify the selected token/secret pair, rotation and revocation |
| OAuth inventory 403 | Verify target permissions and federated scope |
| Inventory 404 | Recheck UUID/application and resource visibility |
| HTML/redirect/5xx | Retain request IDs and investigate platform/gateway behavior |
| OAuth inventory succeeds | Proceed to local validation and inventory reconciliation |

Each attempt has a 5-second connection and 25-second total timeout. Transient
GET transport errors and HTTP 429/502/503/504 receive at most three attempts
with 1/2-second backoff. OAuth and certificate POSTs are never automatically
retried. Expiring tokens are refreshed before subsequent requests. An HTTP 401
still fails explicitly; POSTs are not replayed.

## Step 6: validate today's already-issued files

Identify the actual files from the latest issuance, normally below
`~/.letsencrypt_drupal`. Do not alter certificate symlinks or request a new cert.
The following variables hold paths, not file contents:

```bash
read -r -p 'Existing private-key path: ' KEYFILE
read -r -p 'Existing fullchain path: ' FULLCHAINFILE
read -r -p 'Existing intermediate-chain path: ' CHAINFILE

bash diagnostics/certificate_checks.sh local \
  "$KEYFILE" "$FULLCHAINFILE" "$CHAINFILE" \
  ai.undp.org data.undp.org digitalawards.undp.org \
  go.undp.org popp.undp.org www.undp.org
```

Replace the domain list if the production configuration differs. Validation
checks the unencrypted key, matching public key, expiry, exact fullchain
intermediates, system trust, validity dates and every requested hostname. It
uses a private temporary directory and removes only its own named files.

Do not override the production trust store merely to make a failing test pass.
Separately confirm key type/size requirements for the actual Acquia/CDN tier.
Do not mistake local certificate expiry for the certificate served publicly.

## Step 7: reconcile inventory before writing

```bash
php diagnostics/api.php inventory --environment "$ENV_UUID"
```

Find the latest `letsencrypt_drupal_<UTC ISO-8601 timestamp>` label, and compare
the serial/fingerprint in Acquia UI with the local artifact. The original failed
POST may have succeeded before its response was rejected. Follow task/activity
status in Acquia UI and allow asynchronous completion.

* Matching certificate exists, inactive: skip upload; consider approved activation.
* Matching certificate exists, active: perform live verification.
* No matching certificate: check activity/tasks before approving a single upload.
* Ambiguous/duplicate matches: stop and reconcile; do not delete anything.

Metadata field names vary; omitted activation fields are not interpreted as
inactive. This script does not infer completion from an HTTP 202 or invent
unsupported task endpoints.

## Step 8: explicitly approved recovery

**These actions change production.** A passing read-only probe is not permission
to upload or activate. Before using either action, obtain operational approval,
confirm the product tier's upload/activation semantics, retain the previous
certificate and key in approved secure storage, and verify all affected domains.
Some tiers may activate on installation; omitting an activation API request is
not a guarantee of no live impact.

Three explicit flags are required for every write:

* `--allow-write`: operational approval exists.
* `--confirm-environment "$ENV_UUID"`: exact approved target.
* `--checks-passed`: local checks, inventory reconciliation, CDN/tier review and
  rollback preparation completed. This is an operator attestation, not a dry run.

### Upload once, only if today's artifact is absent

```bash
EXPECTED_FP="$(openssl x509 -in "$FULLCHAINFILE" -noout -fingerprint -sha256 |
  cut -d= -f2)"
LABEL="diagnostic_$(date -u +%Y%m%dT%H%M%SZ)"

# Approval required. No activation API call is made by this command.
php diagnostics/api.php upload --environment "$ENV_UUID" \
  --allow-write --checks-passed --confirm-environment "$ENV_UUID" \
  --label "$LABEL" --key "$KEYFILE" \
  --fullchain "$FULLCHAINFILE" --chain "$CHAINFILE" \
  --expected-fingerprint "$EXPECTED_FP"
```

The upload checks the approved fingerprint, key/certificate match and dates, and
refuses a label already present in inventory. The separate local check is still
required for chain, hostname and platform compatibility.

A 2xx response reports `upload_accepted_not_verified`, never deployment success.
Check its Location path/request ID and Acquia UI task/activity. Rerun inventory
as needed, with a bounded wait appropriate to the platform. Do not keep an
unbounded polling loop running.

**After any POST timeout, 5xx or malformed response, the outcome may be unknown.
Do not rerun with a new label to bypass the duplicate check.** Reconcile inventory,
fingerprint and activity before deciding whether another upload is safe.

### Activate the reconciled certificate ID

```bash
read -r -p 'Reconciled new certificate ID: ' CERT_ID
read -r -p 'Exact existing label of that certificate: ' CERT_LABEL
read -r -p 'Retained previous certificate ID for rollback: ' PREVIOUS_CERT_ID

# Approval required. Exactly one activation POST; no deactivation/deletion.
php diagnostics/api.php activate --environment "$ENV_UUID" \
  --allow-write --checks-passed --confirm-environment "$ENV_UUID" \
  --certificate-id "$CERT_ID" --expected-label "$CERT_LABEL" \
  --previous-certificate-id "$PREVIOUS_CERT_ID"
```

Both IDs must exist in the target inventory, differ, and the target label must
match exactly. Fingerprint, current activation state, domain coverage and
rollback suitability must be checked in the UI before attesting checks passed.
The script does not silently assume an inventory field identifies the active cert.
`activation_accepted_not_verified` means the API accepted the request, not that
it completed. Wait for the platform task, then verify:

```bash
bash diagnostics/certificate_checks.sh tls "$FULLCHAINFILE" \
  ai.undp.org data.undp.org digitalawards.undp.org \
  go.undp.org popp.undp.org www.undp.org
```

Every hostname receives an SNI/hostname/trust check, exact fingerprint comparison,
and HTTPS HEAD check. HEAD HTTP errors, including 405, fail explicitly; review a
site that intentionally disallows HEAD using a separately approved GET.
This is public/edge verification. If a CDN terminates TLS, a different valid
edge certificate can be expected: verify the approved origin separately rather
than weakening the fingerprint or trust check.

On regression use the approved Acquia UI rollback procedure. The scripts do
not automate rollback, change other active certs, or restore cron.

## Step 9: offline failure-reporting tests

These tests use mocks and disposable local certificate fixtures. They make no
network requests, load no production credentials, start no TLS server, and do
not change Drupal/Acquia.

```bash
php diagnostics/api_test.php
bash diagnostics/certificate_checks_test.sh
```

They exercise diagnostic failures, redaction, pagination boundaries, write gates,
ambiguous activation handling and real OpenSSL local certificate checks.
The cron client and diagnostics share OAuth, and the hook/wrapper preserve
failure status. Notification JSON formatting and lack of redeployment on
`unchanged_cert` remain separate issues. A cron rerun can skip deploying today's
newly issued certificate.

Exit 0 from the local/live checker means its checks passed. Exit 0 from API
inventory means that probe completed. Exit 0 from a diagnostic write means a valid
2xx JSON response was received, not task completion or verified live deployment.
All reported failures exit nonzero; never infer deployment from a final `Done!`.
