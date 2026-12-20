#!/usr/bin/env sh
# One-line install for Linux:
#   curl -fsSL https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.sh | sh
# Pick a version with SABLEGRIT_VERSION=0.8.0; verifies SHA256SUMS.txt.
set -eu
repo="MyNameIsNikki/sablegrit"
asset="sablegrit-linux-x86_64"
dir="${SABLEGRIT_HOME:-$HOME/.local/bin}"
ver="${SABLEGRIT_VERSION:-}"
ver="${ver#v}"
if [ -n "$ver" ]; then
    api="https://api.github.com/repos/$repo/releases/tags/v$ver"
else
    api="https://api.github.com/repos/$repo/releases/latest"
fi

mkdir -p "$dir"
rel=$(curl -fsSL "$api")
pick() {
    printf '%s' "$rel" | grep -o "\"browser_download_url\": *\"[^\"]*/$1\"" | head -n1 | sed 's/.*"\(https[^"]*\)"/\1/'
}
url=$(pick "$asset")
sums_url=$(pick "SHA256SUMS.txt")
if [ -z "$url" ] || [ -z "$sums_url" ]; then
    echo "no $asset or SHA256SUMS.txt in the selected release" >&2
    exit 1
fi
tmp="$dir/sablegrit.tmp"
sums="$dir/sablegrit-SHA256SUMS.tmp"
curl -fsSL "$url" -o "$tmp"
curl -fsSL "$sums_url" -o "$sums"
want=$(grep "  $asset\$" "$sums" | head -n1 | awk '{print $1}')
if [ -z "$want" ]; then
    rm -f "$tmp" "$sums"
    echo "no checksum entry for $asset" >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp" | awk '{print $1}')
else
    got=$(shasum -a 256 "$tmp" | awk '{print $1}')
fi
rm -f "$sums"
if [ "$got" != "$want" ]; then
    rm -f "$tmp"
    echo "sha256 mismatch for $asset (got $got, want $want)" >&2
    exit 1
fi
chmod +x "$tmp"
mv "$tmp" "$dir/sablegrit"
echo "sablegrit installed to $dir/sablegrit (sha256 verified)"
"$dir/sablegrit" --version
