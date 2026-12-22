#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Patch the Xiaomi Pad 7 (uke) 7.3.5-47 mainline kernel binary so the DT
fixup programs a 100 kHz I2C clock on the pogo keyboard bus instead of 1 MHz.

The mainline uke_pogo fixup sets "clock-frequency" = 1000000 on the
nanosic@4c bus.  The WN8030 boot ROM NACKs at 1 MHz; stock Android and the
reference ports run this bus at 100 kHz.

This is a version-specific binary patch for the kernel shipped in
senemos-uke-linux-kernel-mainline-7.3.5-47:
  movz w3, #0x4240 ; movk w3, #0xf, lsl #16   -> 1000000
  movz w3, #0x86a0 ; movk w3, #0x1, lsl #16   -> 100000

For a boot_a image it also updates the unsigned AVB hash descriptor digest
(sha256(salt || image[:HASH_LEN])) so the image stays self-consistent.

Examples:
  patch-kernel-100khz.py --boot-in boot_a.orig.img --boot-out boot_a.img \
      --kernel-out vmlinuz
  patch-kernel-100khz.py --kernel-in /usr/lib/modules/7.3.5-47/vmlinuz \
      --kernel-out vmlinuz.patched
"""
import argparse
import hashlib
import struct
import sys

KERNEL_OFF = 0x1000
KERNEL_SIZE = 79329792

# Offsets inside the standalone arm64 Image (vmlinuz) / boot_a kernel payload.
OFF_MOVZ = 0x2152508
OFF_MOVK = 0x2152520
OLD_MOVZ = 0x52884803  # movz w3, #0x4240
OLD_MOVK = 0x72a001e3  # movk w3, #0xf, lsl #16
NEW_MOVZ = 0x5290d403  # movz w3, #0x86a0
NEW_MOVK = 0x72a00023  # movk w3, #0x1, lsl #16

# Android boot v4 image layout used by this kernel release.
VB_OFF = 79335424
AUX_OFF = VB_OFF + 256
SALT_OFF = AUX_OFF + 0x88
DIGEST_OFF = AUX_OFF + 0xA8
HASH_LEN = VB_OFF


def patch_payload(payload: bytearray, label: str) -> bytearray:
    if len(payload) != KERNEL_SIZE:
        raise SystemExit("%s: unexpected kernel size %d (expected %d)" %
                         (label, len(payload), KERNEL_SIZE))
    old_movz = struct.unpack_from("<I", payload, OFF_MOVZ)[0]
    old_movk = struct.unpack_from("<I", payload, OFF_MOVK)[0]
    if old_movz == NEW_MOVZ and old_movk == NEW_MOVK:
        print("%s: already patched (100 kHz)" % label)
        return payload
    if old_movz != OLD_MOVZ or old_movk != OLD_MOVK:
        raise SystemExit("%s: instructions differ from the 7.3.5-47 image "
                         "(movz=0x%08x movk=0x%08x)" %
                         (label, old_movz, old_movk))
    struct.pack_into("<I", payload, OFF_MOVZ, NEW_MOVZ)
    struct.pack_into("<I", payload, OFF_MOVK, NEW_MOVK)
    print("%s: patched pogo I2C clock 1000000 -> 100000 Hz" % label)
    return payload


def patch_kernel_file(path_in: str, path_out: str) -> None:
    data = bytearray(open(path_in, "rb").read())
    patch_payload(data, path_in)
    with open(path_out, "wb") as f:
        f.write(data)
    print("wrote %s (%d bytes)" % (path_out, len(data)))


def patch_boot_file(path_in: str, path_out: str, kernel_out: str | None) -> None:
    data = bytearray(open(path_in, "rb").read())
    if len(data) < KERNEL_OFF + KERNEL_SIZE:
        raise SystemExit("%s: image too small for boot payload" % path_in)
    if data[:8] != b"ANDROID!":
        raise SystemExit("%s: not an Android boot image" % path_in)
    kernel_size = struct.unpack_from("<I", data, 8)[0]
    if kernel_size != KERNEL_SIZE:
        raise SystemExit("%s: kernel size %d does not match 7.3.5-47 (%d)" %
                         (path_in, kernel_size, KERNEL_SIZE))
    payload = bytearray(data[KERNEL_OFF:KERNEL_OFF + KERNEL_SIZE])
    patch_payload(payload, path_in)
    data[KERNEL_OFF:KERNEL_OFF + KERNEL_SIZE] = payload

    if data[VB_OFF:VB_OFF + 4] != b"AVB0":
        raise SystemExit("%s: AVB0 header not found at 0x%x" % (path_in, VB_OFF))
    salt = bytes(data[SALT_OFF:SALT_OFF + 32])
    old_digest = bytes(data[DIGEST_OFF:DIGEST_OFF + 32])
    new_digest = hashlib.sha256(salt + bytes(data[:HASH_LEN])).digest()
    data[DIGEST_OFF:DIGEST_OFF + 32] = new_digest
    if hashlib.sha256(salt + bytes(data[:HASH_LEN])).digest() != new_digest:
        raise SystemExit("AVB digest self-check failed")
    print("AVB salt:   %s" % salt.hex())
    print("AVB digest: %s -> %s" % (old_digest.hex(), new_digest.hex()))
    with open(path_out, "wb") as f:
        f.write(data)
    print("wrote %s (%d bytes, sha256 %s)" %
          (path_out, len(data), hashlib.sha256(data).hexdigest()))
    if kernel_out:
        with open(kernel_out, "wb") as f:
            f.write(payload)
        print("wrote %s (%d bytes, sha256 %s)" %
              (kernel_out, len(payload), hashlib.sha256(payload).hexdigest()))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--boot-in", help="original boot_a image")
    p.add_argument("--boot-out", help="patched boot_a output")
    p.add_argument("--kernel-in", help="standalone vmlinuz/Image input")
    p.add_argument("--kernel-out", help="patched vmlinuz/Image output")
    a = p.parse_args()
    if a.boot_in or a.boot_out:
        if not (a.boot_in and a.boot_out):
            p.error("--boot-in and --boot-out must be used together")
        patch_boot_file(a.boot_in, a.boot_out, a.kernel_out)
    elif a.kernel_in or a.kernel_out:
        if not (a.kernel_in and a.kernel_out):
            p.error("--kernel-in and --kernel-out must be used together")
        patch_kernel_file(a.kernel_in, a.kernel_out)
    else:
        p.error("choose --boot-in/--boot-out or --kernel-in/--kernel-out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
