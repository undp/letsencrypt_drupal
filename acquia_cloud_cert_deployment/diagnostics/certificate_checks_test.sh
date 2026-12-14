#!/usr/bin/env bash

# Offline certificate regression tests. Generates disposable certificates and
# uses a local trust file and TLS-command stubs; never contacts a server.
set -euo pipefail
umask 077
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/acquia-cert-test.XXXXXXXX")"

cleanup() {
  # @return Deletes only generated fixture files and the empty test directory.
  rm -f -- "$work/root.key" "$work/root.pem" "$work/leaf.key" "$work/leaf.csr" \
    "$work/leaf.pem" "$work/wrong.key" "$work/fullchain.pem" "$work/output" \
    "$work/bin/timeout" "$work/bin/curl"
  if [[ -d "$work/bin" ]]; then
    rmdir -- "$work/bin"
  fi
  rmdir -- "$work"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/root.key" -out "$work/root.pem" \
  -days 2 -subj /CN=diagnostic-test-root \
  -addext 'basicConstraints=critical,CA:TRUE' > "$work/output" 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout "$work/leaf.key" -out "$work/leaf.csr" \
  -subj /CN=diagnostic.invalid > "$work/output" 2>&1
openssl x509 -req -in "$work/leaf.csr" -CA "$work/root.pem" -CAkey "$work/root.key" \
  -set_serial 2 -days 1 -out "$work/leaf.pem" \
  -extfile <(printf 'subjectAltName=DNS:diagnostic.invalid\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n') \
  > "$work/output" 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/wrong.key" \
  > "$work/output" 2>&1
cat "$work/leaf.pem" "$work/root.pem" > "$work/fullchain.pem"
export SSL_CERT_FILE="$work/root.pem"

bash "$script_dir/certificate_checks.sh" local "$work/leaf.key" "$work/fullchain.pem" \
  "$work/root.pem" diagnostic.invalid > "$work/output" 2>&1
printf 'PASS: valid key, fullchain, trust, and SAN\n'

if bash "$script_dir/certificate_checks.sh" local "$work/wrong.key" "$work/fullchain.pem" \
  "$work/root.pem" diagnostic.invalid > "$work/output" 2>&1; then
  printf 'FAIL: mismatched private key accepted\n' >&2
  exit 1
fi
grep -q 'do not match' "$work/output"
printf 'PASS: mismatched private key rejected\n'

if bash "$script_dir/certificate_checks.sh" local "$work/leaf.key" "$work/fullchain.pem" \
  "$work/root.pem" other.invalid > "$work/output" 2>&1; then
  printf 'FAIL: incorrect hostname accepted\n' >&2
  exit 1
fi
grep -q 'Chain/date/SAN validation failed' "$work/output"
printf 'PASS: incorrect SAN rejected\n'

if bash "$script_dir/certificate_checks.sh" local "$work/leaf.key" "$work/leaf.pem" \
  "$work/root.pem" diagnostic.invalid > "$work/output" 2>&1; then
  printf 'FAIL: incomplete fullchain accepted\n' >&2
  exit 1
fi
grep -q 'intermediates do not match' "$work/output"
printf 'PASS: incomplete fullchain rejected\n'

mkdir -m 700 "$work/bin"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' \
  '[[ "$2" == openssl && "$3" == s_client ]] || exit 2' \
  '[[ "$*" == *"-verify_return_error"* && "$*" == *"-verify_hostname diagnostic.invalid"* ]] || exit 2' \
  '[[ "${ACQUIA_TEST_TRANSPORT_FAIL:-}" != 1 ]] || exit 124' \
  'cat "$ACQUIA_TEST_PEER"' > "$work/bin/timeout"
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' > "$work/bin/curl"
chmod 700 "$work/bin/timeout" "$work/bin/curl"
export PATH="$work/bin:$PATH"
export ACQUIA_TEST_PEER="$work/leaf.pem"
bash "$script_dir/certificate_checks.sh" tls "$work/fullchain.pem" \
  diagnostic.invalid > "$work/output" 2>&1
printf 'PASS: TLS success path uses verification flags and expected fingerprint (offline stubs)\n'

export ACQUIA_TEST_PEER="$work/root.pem"
if bash "$script_dir/certificate_checks.sh" tls "$work/fullchain.pem" \
  diagnostic.invalid > "$work/output" 2>&1; then
  printf 'FAIL: wrong served certificate accepted\n' >&2
  exit 1
fi
grep -q 'Served fingerprint differs' "$work/output"
printf 'PASS: wrong served fingerprint rejected (offline stubs)\n'

export ACQUIA_TEST_TRANSPORT_FAIL=1
if bash "$script_dir/certificate_checks.sh" tls "$work/fullchain.pem" \
  diagnostic.invalid > "$work/output" 2>&1; then
  printf 'FAIL: TLS transport failure accepted\n' >&2
  exit 1
fi
grep -q 'TLS transport/trust/hostname check' "$work/output"
printf 'PASS: TLS transport failure rejected (offline stubs)\n'
