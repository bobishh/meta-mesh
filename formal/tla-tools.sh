#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$ROOT/tla-tools-pin.env"
cache_dir=${XDG_CACHE_HOME:-"$HOME/.cache"}/meta-mesh-tla
jar="$cache_dir/tla2tools-$TOOLS_VERSION.jar"

checksum() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

verified() {
  [ -f "$1" ] && [ "$(checksum "$1")" = "$TOOLS_SHA256" ]
}

fetch() {
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 -o "$download" "$@"
}

if ! verified "$jar"; then
  mkdir -p "$cache_dir"
  download=$(mktemp "$jar.tmp.XXXXXX")
  trap 'rm -f "$download"' EXIT HUP INT TERM

  set -- -H 'Accept: application/octet-stream' -H 'X-GitHub-Api-Version: 2022-11-28'
  if [ -n "${GH_TOKEN:-}" ]; then set -- "$@" -H "Authorization: Bearer $GH_TOKEN"; fi
  if ! fetch "$@" "$TOOLS_ASSET_URL" || ! verified "$download"; then
    # Tag download is the other official endpoint. Both paths require the same pinned bytes.
    fetch "https://github.com/tlaplus/tlaplus/releases/download/v$TOOLS_VERSION/tla2tools.jar"
    if ! verified "$download"; then
      printf 'TLC checksum mismatch: expected %s, got %s\n' "$TOOLS_SHA256" "$(checksum "$download")" >&2
      exit 1
    fi
  fi

  mv "$download" "$jar"
  trap - EXIT HUP INT TERM
fi

printf '%s\n' "$jar"
