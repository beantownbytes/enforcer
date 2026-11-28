#!/usr/bin/env bash
# Install the pinned dsh into .cache/dsh for packages/dsh/integration. Idempotent:
# a run whose lockfile matches the installed one exits without touching npm.
set -euo pipefail

src=packages/dsh/integration
dest=${DSH_DEST:-.cache/dsh}
stamp="$dest/.installed-lock.json"

fail() {
	printf 'fetch-dsh: %s\n' "$1" >&2
	exit 1
}

[ -f "$src/package-lock.json" ] || fail "no $src/package-lock.json; run from the repository root"

if [ -x "$dest/node_modules/.bin/dsh" ] && cmp -s "$src/package-lock.json" "$stamp"; then
	exit 0
fi

command -v npm >/dev/null || fail 'npm is required to install the pinned dsh'
mkdir -p "$dest"
rm -f "$stamp"
cp "$src/package.json" "$src/package-lock.json" "$dest/"
npm ci --prefix "$dest" --ignore-scripts --no-audit --no-fund
[ -x "$dest/node_modules/.bin/dsh" ] || fail "npm ci did not produce an executable $dest/node_modules/.bin/dsh"
cp "$src/package-lock.json" "$stamp"
