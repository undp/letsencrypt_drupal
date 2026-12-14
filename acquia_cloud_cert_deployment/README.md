# Acquia Cloud certificate deployment

Uploads an already-issued certificate using OAuth 2.0 client credentials and
optionally activates it, then deactivates and deletes older certificates from
the same pipeline. It does not issue certificates or change domain lists.

## Installation

Requires PHP 8.1+ with JSON and OpenSSL and the locked Composer dependencies:

```bash
cd /home/undp/letsencrypt_drupal/acquia_cloud_cert_deployment
composer install --no-interaction
```

Deploy `cert_deploy.php`, `CloudApi.php`, `composer.json` and `composer.lock`
together, then install from the lock file. No OAuth SDK is required: Guzzle
performs the form-encoded token exchange. Legacy HMAC, Commando and its terminal
color dependency have been removed.

## Credentials

Create an API token with SSL-management access in Acquia. Store the API key and
secret in the existing trusted secrets file, not in this repository or command
arguments. The script loads:

`/mnt/files/{$_ENV['AH_SITE_GROUP']}.{$_ENV['AH_SITE_ENVIRONMENT']}/secrets.settings.php`

That file must define `$acquia_cloud_token` (OAuth client ID) and
`$acquia_cloud_secret` (OAuth client secret). Existing rotated credentials need
not be renamed. For a federated organization, optionally define
`$acquia_cloud_scope` as `organization:<organization UUID>` in the same file.
Do not print or commit these values.

PHP must populate the two `$_ENV` entries, as with the previous client. Missing
environment values or credentials fail explicitly. Tokens are obtained from
`https://accounts.acquia.com/api/auth/oauth/token`, kept in memory, and refreshed
before expiry. Certificate requests use Bearer authentication at
`https://cloud.acquia.com/api/`; no HMAC signing or response signature is used.

## Usage

The cron hook's existing command remains compatible:

```bash
php cert_deploy.php ENVIRONMENT_ID KEYFILE FULLCHAINFILE CHAINFILE TIMESTAMP \
  --activate --label-prefix letsencrypt_drupal
```

* `ENVIRONMENT_ID`: complete Acquia numeric-prefix UUID or plain UUID.
* `KEYFILE`: unencrypted PEM private key matching the leaf certificate.
* `FULLCHAINFILE`: leaf certificate followed by intermediates.
* `CHAINFILE`: intermediate certificates.
* `TIMESTAMP`: nonnegative Unix certificate-creation timestamp.
* `-a`, `--activate`: activate, then retire older same-prefix pipeline certificates;
  omitted means upload only, without cleanup.
* `-p`, `--label-prefix`: prefix for `<prefix>_<UTC ISO-8601 timestamp>`; default `cert`.
* `-h`, `--help`: display help without accessing secrets or the network.

This command **writes to Acquia**, even without `--activate`. Check product-tier
semantics: some tiers may activate during installation. Complete local
certificate/chain/domain checks and inventory reconciliation first.

The client:

1. Checks inventory for duplicate labels before uploading.
2. Uploads once and waits for the response's notification to report `completed`.
3. If activation was requested, identifies exactly one certificate with the label.
4. Activates once and waits for that notification to report `completed`.
5. Confirms the new certificate's `flags.active` is `true`, then finds older
   certificates whose labels match the exact same prefix and canonical UTC
   timestamp format. For the cron pipeline this is
   `letsencrypt_drupal_YYYY-MM-DDTHH:MM:SS+00:00`.
6. Deactivates active matching old certificates, waits for each notification,
   and verifies `flags.active` is `false`. Already inactive matches are also
   eligible for removal. No deletion starts until the entire old set has
   passed this step.
7. Rechecks the new certificate is active and each old certificate is inactive,
   deletes each old match once, and waits for its deletion notification. Finally
   confirms the old IDs are absent from inventory and the new certificate
   remains active.

Unrelated/custom labels, different prefixes, and malformed timestamp labels are
never cleanup targets. An equally recent or newer same-prefix certificate,
ambiguous identity, or missing/non-boolean activation flag stops cleanup with
a nonzero exit. Cleanup is automatic with `--activate`; no extra flag is needed.
Diagnostic recovery commands remain explicitly gated and do not perform cleanup.

**Old matching certificates are permanently removed after activation.** They
will no longer be available for rollback in Acquia. Securely retain any required
rollback material before running this procedure and ensure the new certificate
covers every domain that must remain served. Renaming a label changes whether
it is recognized as pipeline-owned.

Notifications receive at most 60 polls, spaced 5 seconds apart while in progress.
Each HTTP attempt has a 5-second connect and 25-second overall timeout, so slow
responses or retries can extend elapsed polling time beyond five minutes.
Paginated inventory is restricted to the same target collection, with loop and
100-page limits. Redirects are disabled and TLS verification remains enabled.
Only transient GET failures are retried (three attempts, 1/2-second backoff).
POSTs (including token requests) and DELETEs are never automatically retried.

Failures, malformed responses, missing notification links, failed tasks, and
missing/ambiguous certificate matches return a nonzero exit status. The
deployment hook and cron wrapper preserve failures. Error output withholds raw
HTTP bodies, requests, credentials and keys; HTTP failures include status and a
sanitized request ID.

**After an upload/activation/cleanup timeout or ambiguous error, inspect inventory and
Acquia activity before retrying.** The operation may have succeeded. A duplicate
label is an explicit reconciliation error, not permission to generate a new
label and repeat the upload. Exit 0 confirms platform task completion, not live
TLS propagation: verify all domains. A cleanup failure can leave the new
certificate active with some older certificates deactivated or already deleted;
reconcile the current state before any manual recovery.

A normal renewal rerun can skip deployment after a certificate was already
issued locally. Use the approved recovery procedure rather than forcing issuance.

## Production troubleshooting and recovery

See [Production SSL diagnostics](diagnostics/README.md) for read-only OAuth
inventory, local/live checks, and explicitly gated recovery commands. Diagnostics
share the production OAuth client. The obsolete `hmac` probe has been removed.
Notification JSON formatting is unchanged and remains a separate issue.

## Offline validation

```bash
php tests/oauth_test.php
php tests/retirement_test.php
php diagnostics/api_test.php
bash tests/failure_status_test.sh
bash diagnostics/certificate_checks_test.sh
```

Tests use HTTP mocks, local command stubs and disposable certificate fixtures.
They load no production secrets and do not contact Acquia or Let's Encrypt.
