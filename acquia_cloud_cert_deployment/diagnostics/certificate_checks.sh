#!/usr/bin/env bash

# Validates existing certificate files or live TLS without renewal or writes to
# Acquia/Drupal. Usage and exit semantics are documented in README.md.
set -euo pipefail
umask 077

fail() {
  # @param $1 Failure description.
  # @return Never; prints to stderr and exits nonzero.
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

if [[ "${1:-}" == "--help" || "${1:-}" == "help" ]]; then
  printf '%s\n' \
    'Local: bash certificate_checks.sh local KEY FULLCHAIN CHAIN DOMAIN [DOMAIN...]' \
    'Live:  bash certificate_checks.sh tls EXPECTED_FULLCHAIN DOMAIN [DOMAIN...]'
  exit 0
fi

mode="${1:-}"
case "$mode" in
  local)
    [[ $# -ge 5 ]] || fail "local needs KEY FULLCHAIN CHAIN and at least one domain."
    key="$2"; fullchain="$3"; chain="$4"; shift 4
    [[ -r "$key" && -f "$key" && -r "$chain" && -f "$chain" ]] ||
      fail "Key or chain file is missing/unreadable."
    ;;
  tls)
    [[ $# -ge 3 ]] || fail "tls needs EXPECTED_FULLCHAIN and at least one domain."
    fullchain="$2"; shift 2
    command -v timeout >/dev/null || fail "timeout is required for bounded TLS checks."
    command -v curl >/dev/null || fail "curl is required for HTTPS verification."
    ;;
  *) fail "Unknown mode. Use --help." ;;
esac
command -v openssl >/dev/null || fail "openssl is required."
[[ -r "$fullchain" && -f "$fullchain" ]] || fail "Fullchain file is missing/unreadable."
for domain in "$@"; do
  [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$domain" == *.* ]] ||
    fail "Invalid DNS hostname."
done

work="$(mktemp -d "${TMPDIR:-/tmp}/acquia-cert-check.XXXXXXXX")"
cleanup() {
  # @return Removes only this invocation's named files and empty directory.
  rm -f -- "$work/leaf.pem" "$work/key.der" "$work/cert.der" \
    "$work/peer.txt" "$work/peer.pem" "$work/peer.err" "$work/fullchain-tail" "$work/chain"
  rmdir -- "$work"
}
trap cleanup EXIT
openssl x509 -in "$fullchain" -out "$work/leaf.pem" || fail "Cannot parse leaf certificate."
openssl x509 -in "$work/leaf.pem" -noout -dates -serial -fingerprint -sha256
openssl x509 -in "$work/leaf.pem" -noout -checkend 0 || fail "Certificate is expired."

if [[ "$mode" == "local" ]]; then
  openssl pkey -in "$key" -passin pass: -check -noout ||
    fail "Private key is invalid or encrypted."
  openssl pkey -in "$key" -passin pass: -pubout -outform DER -out "$work/key.der"
  openssl x509 -in "$work/leaf.pem" -pubkey -noout |
    openssl pkey -pubin -outform DER -out "$work/cert.der"
  cmp -s "$work/key.der" "$work/cert.der" || fail "Certificate and private key do not match."
  awk '/-----BEGIN CERTIFICATE-----/{count++; inside=1}
    inside && count > 1 {gsub(/\r/, ""); print}
    /-----END CERTIFICATE-----/{inside=0}' "$fullchain" > "$work/fullchain-tail"
  awk '/-----BEGIN CERTIFICATE-----/{inside=1}
    inside {gsub(/\r/, ""); print}
    /-----END CERTIFICATE-----/{inside=0}' "$chain" > "$work/chain"
  [[ -s "$work/chain" ]] || fail "Intermediate chain is empty."
  cmp -s "$work/fullchain-tail" "$work/chain" ||
    fail "Fullchain intermediates do not match the chain file."
  for domain in "$@"; do
    openssl verify -purpose sslserver -verify_hostname "$domain" \
      -untrusted "$chain" "$work/leaf.pem" || fail "Chain/date/SAN validation failed for $domain."
  done
  printf 'PASS: key, dates, fullchain, trust, and all requested hostnames validated.\n'
else
  expected="$(openssl x509 -in "$work/leaf.pem" -noout -fingerprint -sha256)"
  failed=0
  for domain in "$@"; do
    if ! timeout 20 openssl s_client -connect "${domain}:443" -servername "$domain" \
      -verify_return_error -verify_hostname "$domain" </dev/null \
      > "$work/peer.txt" 2> "$work/peer.err"; then
      printf 'FAIL: TLS transport/trust/hostname check for %s (raw diagnostics withheld).\n' "$domain" >&2
      failed=1
      continue
    fi
    if ! openssl x509 -in "$work/peer.txt" -out "$work/peer.pem"; then
      printf 'FAIL: Cannot parse peer certificate for %s.\n' "$domain" >&2
      failed=1
      continue
    fi
    actual="$(openssl x509 -in "$work/peer.pem" -noout -fingerprint -sha256)"
    printf '%s: %s\n' "$domain" "$actual"
    if [[ "$actual" != "$expected" ]]; then
      printf 'FAIL: Served fingerprint differs from expected for %s.\n' "$domain" >&2
      failed=1
    fi
    if ! curl --silent --show-error --fail --head --output /dev/null \
      --write-out "${domain}: HTTP %{http_code}\n" \
      --connect-timeout 5 --max-time 20 "https://${domain}/"; then
      printf 'FAIL: HTTPS transport/trust check for %s.\n' "$domain" >&2
      failed=1
    fi
  done
  [[ "$failed" -eq 0 ]] || exit 1
  printf 'PASS: every domain served the expected certificate with valid TLS.\n'
fi
