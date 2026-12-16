#!/usr/bin/env bash
# Repository checks that need no Swift toolchain: license headers, whitespace,
# example files and the documented environment variables.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
fail() {
    echo "lint: $*" >&2
    status=1
}

tab=$(printf '\t')

while IFS= read -r file; do
    if ! head -n 2 "$file" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
        fail "$file: missing license header"
    fi
    if grep -n "$tab" "$file" >/dev/null; then
        fail "$file: contains tab characters"
    fi
    if grep -n '[[:space:]]$' "$file" >/dev/null; then
        fail "$file: trailing whitespace"
    fi
    if [ -n "$(tail -c 1 "$file")" ]; then
        fail "$file: no newline at end of file"
    fi
done < <(find Sources Tests -name '*.swift' | sort)

for file in docs/*.json; do
    if ! python3 -m json.tool "$file" >/dev/null 2>&1; then
        fail "$file: not valid JSON"
    fi
done

# Every variable in .env.example is described in the README and the other
# way round.
documented=$(grep -o 'AIGATEWAY_[A-Z0-9_]*' README.md | sort -u)
declared=$(grep -o '^#\{0,1\} \{0,1\}AIGATEWAY_[A-Z0-9_]*=' .env.example | grep -o 'AIGATEWAY_[A-Z0-9_]*' | sort -u)
for name in $declared; do
    if ! printf '%s\n' "$documented" | grep -qx "$name"; then
        fail "README.md: $name from .env.example is not documented"
    fi
done
for name in $documented; do
    if ! printf '%s\n' "$declared" | grep -qx "$name"; then
        fail ".env.example: $name from README.md is missing"
    fi
done

if [ "$status" -eq 0 ]; then
    echo "lint: ok"
fi
exit "$status"
