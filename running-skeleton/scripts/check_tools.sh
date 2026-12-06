#!/usr/bin/env bash
# Prints the version of every analysis tool the backend will use, and which ones are missing.
root="$(cd "$(dirname "$0")/.." && pwd)"
missing=0
for name in gitleaks trufflehog grype; do
  exe="$root/tools/bin/$name"
  [ -x "$exe" ] || exe="$(command -v "$name" || true)"
  if [ -n "$exe" ]; then
    if [ "$name" = trufflehog ]; then arg=--version; else arg=version; fi
    printf '%-11s %s\n' "$name" "$("$exe" "$arg" 2>&1 | head -2 | tr -s ' \n' ' ')"
  else
    printf '%-11s MISSING - run scripts/install_tools.sh\n' "$name"; missing=$((missing + 1))
  fi
done
exit "$missing"
