#!/usr/bin/env bash

# Exercises actual entry points with local failing-helper fixtures. No renewal,
# credentials, Acquia requests, or production configuration changes are made.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for file in "$root/functions.sh" "$root/letsencrypt_drupal.sh" \
  "$root/hooks/letsencrypt_drupal_hooks.sh" \
  "$root/example_project_config/letsencrypt_drupal/config_undp.env.sh" \
  "$root/example_project_config/letsencrypt_drupal/dehydrated/config.sh"; do
  if LC_ALL=C grep -q $'\r' "$file"; then
    printf 'FAIL: shell file contains CR characters: %s\n' "$file" >&2
    exit 1
  fi
  bash -n "$file"
done
printf 'PASS: production shell scripts and example configs use LF and pass bash -n\n'
work="$(mktemp -d "${TMPDIR:-/tmp}/acquia-bootstrap-test.XXXXXXXX")"

cleanup() {
  # @return Removes only this test's named fixtures and empty directories.
  rm -f -- "$work/letsencrypt_drupal.sh" "$work/functions.sh" \
    "$work/hooks/letsencrypt_drupal_hooks.sh" "$work/output"
  rmdir -- "$work/hooks" "$work"
}
trap cleanup EXIT
mkdir "$work/hooks"
cp "$root/letsencrypt_drupal.sh" "$work/letsencrypt_drupal.sh"
cp "$root/hooks/letsencrypt_drupal_hooks.sh" "$work/hooks/letsencrypt_drupal_hooks.sh"

# @param $1 Expected safe bootstrap failure message.
# @param $2... Command to execute against local fixtures.
# @return Fails unless the entry point stops with status 1 before other work.
expect_bootstrap_failure() {
  local expected="$1"
  shift
  if "$@" > "$work/output" 2>&1; then
    printf 'FAIL: bootstrap error was ignored\n' >&2
    exit 1
  else
    [[ $? -eq 1 ]]
  fi
  grep -q "$expected" "$work/output"
  if grep -Eq 'command not found|composer|EXECUTING:' "$work/output"; then
    printf 'FAIL: entry point continued after bootstrap failure\n' >&2
    exit 1
  fi
}

for fixture in missing failing syntax-error; do
  case "$fixture" in
    missing) rm -f -- "$work/functions.sh" ;;
    failing) printf 'return 41\n' > "$work/functions.sh" ;;
    syntax-error) printf 'broken() {\r\n}\r\n' > "$work/functions.sh" ;;
  esac
  expect_bootstrap_failure 'stopping before self-update or renewal' \
    bash "$work/letsencrypt_drupal.sh" offline offline
  expect_bootstrap_failure 'stopping before running hooks' \
    env PROJECT=offline ENVIRONMENT=offline bash "$work/hooks/letsencrypt_drupal_hooks.sh" exit_hook
  printf 'PASS: both entry points stop on %s helpers\n' "$fixture"
done

# The impossible project path guarantees the real helper cannot read site config.
expect_bootstrap_failure 'Failed to load project configuration' \
  env PROJECT=__acquia_offline_test__/.. ENVIRONMENT=__no_config__ \
    bash -c '. "$1"; status=$?; if [[ $status -ne 0 ]]; then exit "$status"; fi; printf "UNEXPECTED_SUCCESS\n"' \
    _ "$root/functions.sh"
printf 'PASS: helper loading fails explicitly when project configuration is absent\n'
