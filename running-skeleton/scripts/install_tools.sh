#!/usr/bin/env bash
# Installs the pinned analysis tools (tools/versions.lock) into tools/bin on Linux (x86_64),
# then downloads Grype's CVE database once. No root and no PATH change needed:
# the backend looks in tools/bin before PATH.
#
#   bash scripts/install_tools.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/tools/bin"
mkdir -p "$bin"

version() { awk -v t="$1" '$1 == t { print $2 }' "$root/tools/versions.lock"; }

case "$(uname -m)" in
  x86_64|amd64) gl_arch=x64;   arch=amd64 ;;
  aarch64|arm64) gl_arch=arm64; arch=arm64 ;;
  *) echo "unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() {  # name url
  echo "Downloading $1"
  curl -fsSL "$2" -o "$tmp/$1.tar.gz"
  mkdir -p "$tmp/$1"
  tar -xzf "$tmp/$1.tar.gz" -C "$tmp/$1"
  install -m 0755 "$tmp/$1/$1" "$bin/$1"
}

v=$(version gitleaks);   fetch gitleaks   "https://github.com/gitleaks/gitleaks/releases/download/v$v/gitleaks_${v}_linux_${gl_arch}.tar.gz"
v=$(version trufflehog); fetch trufflehog "https://github.com/trufflesecurity/trufflehog/releases/download/v$v/trufflehog_${v}_linux_${arch}.tar.gz"
v=$(version grype);      fetch grype      "https://github.com/anchore/grype/releases/download/v$v/grype_${v}_linux_${arch}.tar.gz"

echo "Downloading the Grype CVE database (once; analyses run offline)"
"$bin/grype" db update

echo
bash "$root/scripts/check_tools.sh"
