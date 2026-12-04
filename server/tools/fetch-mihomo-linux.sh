#!/bin/sh
set -eu

version='v1.19.34'
url="https://github.com/MetaCubeX/mihomo/releases/download/${version}/mihomo-linux-amd64-v1-${version}.gz"
expected='0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c'
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
bin_dir="$script_dir/../bin"
dest="$bin_dir/mihomo-linux-amd64-v1-v1.19.34.gz"
binary="$bin_dir/mihomo"

mkdir -p "$bin_dir"
/usr/bin/curl -fL --connect-timeout 20 --max-time 180 --retry 3 --retry-delay 2 -o "$dest.tmp" "$url"
if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$expected" "$dest.tmp" | sha256sum -c -
else
  printf '%s  %s\n' "$expected" "$dest.tmp" | /usr/bin/shasum -a 256 -c -
fi
mv "$dest.tmp" "$dest"

# The archive is gzip compressed and every generation step spawns the binary
# directly. Extracting it here keeps the single download source for both the
# residential and the free-pool generators.
gzip -dc "$dest" > "$binary.tmp"
mv "$binary.tmp" "$binary"
chmod +x "$binary"
echo "verified $dest"
echo "installed $binary"
