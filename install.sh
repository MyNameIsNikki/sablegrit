#!/usr/bin/env sh
# One-line install for Linux:
#   curl -fsSL https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.sh | sh
set -eu
repo="MyNameIsNikki/sablegrit"
asset="sablegrit-linux-x86_64"
dir="${SABLEGRIT_HOME:-$HOME/.local/bin}"

mkdir -p "$dir"
url=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
    | grep -o "\"browser_download_url\": *\"[^\"]*${asset}\"" \
    | head -n1 | sed 's/.*"\(https[^"]*\)"/\1/')
if [ -z "$url" ]; then
    echo "no $asset in the latest release" >&2
    exit 1
fi
curl -fsSL "$url" -o "$dir/sablegrit.tmp"
chmod +x "$dir/sablegrit.tmp"
mv "$dir/sablegrit.tmp" "$dir/sablegrit"
echo "sablegrit installed to $dir/sablegrit"
"$dir/sablegrit" --version
