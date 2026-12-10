#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TOOLS_JAR=$(sh "$ROOT/tla-tools.sh")
LOG_DIR=${1:-$(mktemp -d "${TMPDIR:-/tmp}/meta-mesh-identity-signin.XXXXXX")}
mkdir -p "$LOG_DIR"

find_java() {
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    printf '%s\n' "$JAVA_HOME/bin/java"; return
  fi
  if command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    command -v java; return
  fi
  for candidate in /opt/homebrew/opt/openjdk@21/bin/java /opt/homebrew/opt/openjdk/bin/java \
    /usr/local/opt/openjdk@21/bin/java /usr/local/opt/openjdk/bin/java; do
    if [ -x "$candidate" ]; then printf '%s\n' "$candidate"; return; fi
  done
  printf '%s\n' 'Java 17 or newer required.' >&2; exit 1
}
JAVA=$(find_java)

run_case() {
  config=$1
  expected=$2
  log="$LOG_DIR/$config.log"
  metadata="$LOG_DIR/$config-state"
  if "$JAVA" -Xmx512m -XX:+UseParallelGC -cp "$TOOLS_JAR" tlc2.TLC \
      -cleanup -deadlock -noGenerateSpecTE -metadir "$metadata" -workers 2 \
      -config "$ROOT/$config.cfg" "$ROOT/IdentitySignIn.tla" >"$log" 2>&1; then
    if [ "$expected" != pass ] || ! grep -Fq 'No error has been found' "$log"; then
      printf 'Unexpected TLC success for %s; log: %s\n' "$config" "$log" >&2
      tail -n 35 "$log" >&2; exit 1
    fi
    printf 'PASS %s\n' "$config"
  else
    case "$expected" in
      failure) signature='Invariant Safety is violated' ;;
      # BoardEventuallyLoads is the only temporal property in this configuration.
      liveness) signature='Error: Temporal properties were violated.' ;;
      *) signature='unexpected-success-required' ;;
    esac
    if [ "$expected" = pass ] || ! grep -Fq "$signature" "$log"; then
      printf 'Unexpected TLC failure for %s; log: %s\n' "$config" "$log" >&2
      tail -n 45 "$log" >&2; exit 1
    fi
    printf 'CAUGHT %s\n' "$config"
  fi
  grep -m1 'states generated' "$log" || true
  rm -rf "$metadata"
}

run_case IdentitySignIn pass
run_case IdentitySignIn_delivery pass
run_case IdentitySignIn_linked pass
run_case IdentitySignIn_offline pass
run_case IdentitySignIn_empty pass
run_case IdentitySignIn_service_unavailable pass
run_case IdentitySignIn_skip_sync failure
run_case IdentitySignIn_false_empty failure
run_case IdentitySignIn_early_success failure
run_case IdentitySignIn_no_reconnect liveness
printf 'Logs and counterexamples: %s\n' "$LOG_DIR"
