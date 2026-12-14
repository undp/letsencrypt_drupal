#!/usr/bin/env bash

# Tests actual hook/wrapper function bodies with in-memory command stubs.
# Does not source production config, access credentials, or call external APIs.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Extract functions without executing either script's production entry point.
eval "$(awk '/^deploy_cert\(\) \{/ {copy=1} copy {print} copy && /^}/ {exit}' \
  "$root/hooks/letsencrypt_drupal_hooks.sh")"
eval "$(awk '/^main\(\) \{/ {copy=1} copy {print} copy && /^}/ {exit}' \
  "$root/letsencrypt_drupal.sh")"

# @return No-op substitutes prevent notifications and filesystem/lock changes.
slackpost() { :; }
acquire_lock_or_exit() { :; }
logline() { :; }
rm() { :; }
mkdir() { :; }
git() { :; }
# @return Simulates the PHP deployment subprocess with a caller-selected status.
php() { return "$TEST_STATUS"; }

CURRENT_DIR="$root/hooks"
PROJECT_ROOT=unused
DRUSH_ALIAS=unused
CERT_DEPLOY_ENVIRONMENT_UUID=unused
TEST_STATUS=37
if deploy_cert unused unused unused unused unused 1 >/dev/null; then
  printf 'FAIL: deploy_cert masked PHP failure\n' >&2
  exit 1
else
  [[ $? -eq 37 ]]
fi
TEST_STATUS=0
deploy_cert unused unused unused unused unused 1 >/dev/null
printf 'PASS: deployment hook preserves PHP failure/success status\n'

# @return Simulates the dehydrated subprocess without running renewal.
offline-dehydrated/dehydrated/dehydrated() { return "$TEST_STATUS"; }
CURRENT_DIR=offline-dehydrated
TMP_DIR=/dev/null
CERT_DIR=/dev/null
FILE_BASECONFIG=/dev/null
FILE_DOMAINSTXT=/dev/null
DIRECTORY_DEHYDRATED_CONFIG=/dev/null
DEHYDRATED=unused
TEST_STATUS=38
if main >/dev/null; then
  printf 'FAIL: main masked dehydrated failure\n' >&2
  exit 1
else
  [[ $? -eq 38 ]]
fi
TEST_STATUS=0
main >/dev/null
printf 'PASS: cron wrapper preserves dehydrated failure/success status\n'
