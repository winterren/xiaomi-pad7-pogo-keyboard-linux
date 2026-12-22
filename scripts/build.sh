#!/usr/bin/env bash
# Build uke-pogo-auth (and optionally the test_auth diagnostic) from source.
# Usage: scripts/build.sh [--test]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ ! -d "$ROOT/vendor/minkipc" ] || [ ! -d "$ROOT/vendor/quic-teec" ] || [ ! -d "$ROOT/vendor/qcbor" ]; then
    bash "$ROOT/scripts/fetch-deps.sh"
fi

VENDOR="$ROOT/vendor"
BUILD="$ROOT/build"
OBJ="$BUILD/objects"
mkdir -p "$OBJ"

CC=${CC:-gcc}
CXX=${CXX:-g++}
CFLAGS=${CFLAGS:--O2}
CXXFLAGS=${CXXFLAGS:--O2}
PKG_CFLAGS=$(pkg-config --cflags libsystemd)
PKG_LIBS=$(pkg-config --libs libsystemd)

includes=(
    -I"$VENDOR/quic-teec/libqcomtee/include"
    -I"$VENDOR/quic-teec/libqcomtee/src"
    -I"$VENDOR/minkipc/libminkadaptor/include"
    -I"$VENDOR/minkipc/libminkadaptor/src"
    -I"$VENDOR/minkipc/listeners/librpmbservice"
    -I"$VENDOR/qcbor/inc"
    -I"$ROOT/src/third_party/rpmb"
)

sources=(
    "$VENDOR"/qcbor/src/*.c
    "$VENDOR/quic-teec/libqcomtee/src/qcomtee_object.c"
    "$VENDOR/quic-teec/libqcomtee/src/objects/credentials_obj.c"
    "$VENDOR/quic-teec/libqcomtee/src/objects/mem_obj.c"
    "$VENDOR/minkipc/libminkadaptor/src/mink_adaptor.c"
    "$VENDOR/minkipc/libminkadaptor/src/supplicant.c"
    "$VENDOR/minkipc/libminkadaptor/src/syscall.S"
    "$ROOT/src/third_party/rpmb/rpmb.c"
    "$ROOT/src/third_party/rpmb/rpmb_ufs.c"
    "$ROOT/src/third_party/rpmb/rpmb_emmc.c"
    "$ROOT/src/third_party/rpmb/rpmb_logging.c"
)

objects=()
for source in "${sources[@]}"; do
    object="$OBJ/$(printf '%s' "$source" | md5sum | cut -d' ' -f1).o"
    $CC -std=gnu11 -D_GNU_SOURCE -DUSE_QCBOR $CFLAGS -fPIC -pthread \
        "${includes[@]}" -c "$source" -o "$object"
    objects+=("$object")
done

$CXX -std=c++20 $CXXFLAGS -Wall -Wextra -Werror -Wno-misleading-indentation \
    "${includes[@]}" $PKG_CFLAGS \
    "$ROOT/src/uke-pogo-auth/src/main.cpp" "${objects[@]}" \
    -Wl,--no-undefined,-z,noexecstack -pthread -lcrypto -lm $PKG_LIBS \
    -o "$BUILD/uke-pogo-auth"
echo "built $BUILD/uke-pogo-auth"

if [ "${1:-}" = "--test" ]; then
    $CXX -std=c++20 $CXXFLAGS -Wall -Wextra -Wno-misleading-indentation \
        "${includes[@]}" $PKG_CFLAGS \
        "$ROOT/src/uke-pogo-auth/src/test_auth.cpp" "${objects[@]}" \
        -Wl,--no-undefined,-z,noexecstack -pthread -lcrypto -lm $PKG_LIBS \
        -o "$BUILD/test_auth"
    echo "built $BUILD/test_auth"
fi
