#!/usr/bin/env bash
# Fetch the pinned upstream MINKIPC / quic-teec / QCBOR sources and verify
# their SHA-256 before building. Network access is required once.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VENDOR=${VENDOR:-"$ROOT/vendor"}
mkdir -p "$VENDOR"

fetch() {
    local name=$1 url=$2 sha=$3
    local tarball="$VENDOR/$name.tar.gz"
    local dir="$VENDOR/$name"
    if [ -f "$VENDOR/.$name.ok" ] && [ -d "$dir" ]; then
        echo "== $name already present"
        return
    fi
    echo "== fetching $name"
    curl -fL --retry 3 --connect-timeout 20 -o "$tarball" "$url"
    echo "$sha  $tarball" | sha256sum -c -
    rm -rf "$dir"
    mkdir -p "$dir"
    tar -xzf "$tarball" --strip-components=1 -C "$dir"
    touch "$VENDOR/.$name.ok"
}

fetch minkipc \
    https://codeload.github.com/qualcomm/minkipc/tar.gz/5e3c6951d13162a262ea65ea8e8351228f092b58 \
    2da103029796465773fa77746cf10799ff1fb43c62ba8dbb1efc51b62e3dd36f

fetch quic-teec \
    https://codeload.github.com/qualcomm/quic-teec/tar.gz/736419e25a2036aac3292a10a93e394a90750ca3 \
    887ace80e98c0dc67163a44fdd280c9a9cf0e46a9671ebf33643def261fc405a

fetch qcbor \
    https://codeload.github.com/laurencelundblade/QCBOR/tar.gz/d80c5c3f6ed0235993b7f4ca6528ee3c0c5d29d5 \
    93fa4b2e56a2fe5af32be5e3c05a95d4563daea4b127023d6f77beb2274bf6ae

if [ ! -f "$VENDOR/.quic-teec-patched" ]; then
    echo "== applying libqcomtee credential-encoding fix"
    patch -p3 -d "$VENDOR/quic-teec" \
        < "$ROOT/patches/0001-qcomtee-refuse-credential-encoding-errors.patch"
    touch "$VENDOR/.quic-teec-patched"
fi
echo "== dependencies ready in $VENDOR"
