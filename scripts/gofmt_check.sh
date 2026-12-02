#!/usr/bin/env bash
# Fail when any tracked Go file is not gofmt-clean.
#
# The whole tree is checked, not just the files this branch touched: a
# diff-against-base check let unformatted files that were already committed stay
# unformatted for as long as nobody happened to edit them.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

tracked=$(git ls-files '*.go' | wc -l | tr -d ' ')
[[ "$tracked" -gt 0 ]] || { echo "gofmt: no Go files to check"; exit 0; }

bad=$(git ls-files -z '*.go' | xargs -0 gofmt -l)
if [[ -n "$bad" ]]; then
  echo "gofmt: these files need formatting (run: gofmt -w <file>):" >&2
  echo "$bad" >&2
  exit 1
fi
echo "gofmt: ok ($tracked files checked)"
