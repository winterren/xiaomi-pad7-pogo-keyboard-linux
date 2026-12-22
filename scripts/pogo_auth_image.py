#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Reconstruct the exact 147544-byte Uke pogo authentication image from the
# stock modem_a FAT partition (DEVAUTH.MDT + DEVAUTH.B00..B08).
# Mirrors the FAT/ELF rules of components/uke-cdsp-pogo-firmware (auth-image.hpp, fat.hpp).

import hashlib
import os
import struct
import sys

AUTH_BYTES = 147544
# Upstream uke-cdsp-pogo-firmware 3.81.0 expects the stock TA image from an
# earlier modem firmware release.  This tablet's stock modem_a/modem_b contain
# the same TA code segments (B00..B07) with a newer signed MDT/B08 pair, so
# accept the locally measured digest of the device's own stock image as well.
# Both images are still fully structure-validated below and the signature is
# verified by QTEE when loaded.
AUTH_SHAS = (
    "00ac86c1fab57ef36de58816d303d13eb576f2f0a466309cdd73e149ff3d9ef6",  # upstream stock
    "60613d37bd53930c87b65c637c6273d60cb6c6628de70296f8cd663f3c9c8e8c",  # local modem_a/b
)

LONG_NAME_OFFSETS = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]


class FatError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise FatError(msg)


def u16(b, p):
    need(p + 2 <= len(b), "short FAT field")
    return b[p] | (b[p + 1] << 8)


def u32(b, p):
    return u16(b, p) | (u16(b, p + 2) << 16)


def short_name(entry):
    base = bytes(entry[0:8])
    ext = bytes(entry[8:11])
    base = base.rstrip(b" ")
    ext = ext.rstrip(b" ")
    name = base + (b"." + ext if ext else b"")
    return name.upper().decode("latin-1")


class Fat:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDONLY)
        st = os.fstat(self.fd)
        size = st.st_size
        if size == 0:
            # Block device: BLKGETSIZE64
            try:
                import fcntl
                import array
                buf = array.array("Q", [0])
                fcntl.ioctl(self.fd, 0x80081272, buf, True)
                size = buf[0]
            except Exception:
                end = os.lseek(self.fd, 0, os.SEEK_END)
                size = end
        self.limit = size
        boot = self.read(0, 512)
        need(boot[510] == 0x55 and boot[511] == 0xAA, "invalid FAT boot signature")
        self.sector = u16(boot, 11)
        self.spc = boot[13]
        self.reserved = u16(boot, 14)
        self.copies = boot[16]
        self.root_entries = u16(boot, 17)
        self.sectors = u16(boot, 19) or u32(boot, 32)
        self.fat_sectors = u16(boot, 22) or u32(boot, 36)
        need(512 <= self.sector <= 4096 and (self.sector & (self.sector - 1)) == 0, "bad sector size")
        need(self.spc and self.spc <= 128 and (self.spc & (self.spc - 1)) == 0, "bad cluster size")
        need(self.reserved and self.copies == 2 and self.sectors and self.fat_sectors, "bad FAT geometry")
        root_sectors = (self.root_entries * 32 + self.sector - 1) // self.sector
        first = self.reserved + self.copies * self.fat_sectors + root_sectors
        need(first < self.sectors and self.sectors * self.sector <= self.limit, "FAT exceeds volume")
        self.limit = self.sectors * self.sector
        self.clusters = (self.sectors - first) // self.spc
        self.fat32 = (u16(boot, 22) == 0 and self.root_entries == 0)
        need(self.clusters >= 4085, "FAT12 refused")
        need((self.clusters < 65525) if not self.fat32 else True, "inconsistent FAT type")
        need((self.clusters + 2) * (4 if self.fat32 else 2) <= self.fat_sectors * self.sector, "FAT table too short")
        if self.fat32:
            need((u16(boot, 40) & 0x80) == 0 and u16(boot, 42) == 0, "unmirrored/versioned FAT32 refused")
        self.cluster_bytes = self.sector * self.spc
        self.fat = self.reserved * self.sector
        self.mirror = self.fat + self.fat_sectors * self.sector
        self.root_off = self.mirror + self.fat_sectors * self.sector
        self.root_bytes = root_sectors * self.sector
        self.data = first * self.sector
        self.root_cluster = u32(boot, 44) if self.fat32 else 0

    def read(self, offset, size):
        need(offset >= 0 and offset + size <= self.limit, "FAT read beyond volume")
        data = os.pread(self.fd, size, offset)
        need(len(data) == size, "short FAT read")
        return data

    def next_cluster(self, cluster):
        need(2 <= cluster < self.clusters + 2, "FAT cluster outside data area")
        width = 4 if self.fat32 else 2
        pos = self.fat + cluster * width
        a = self.read(pos, width)
        b = self.read(self.mirror + cluster * width, width)
        need(a == b, "FAT allocation mirrors disagree")
        value = (u32(a, 0) & 0x0FFFFFFF) if self.fat32 else u16(a, 0)
        if value >= (0x0FFFFFF8 if self.fat32 else 0xFFF8):
            return 0
        need(2 <= value < self.clusters + 2, "free/reserved/invalid FAT link")
        return value

    def cluster_offset(self, cluster):
        need(2 <= cluster < self.clusters + 2, "invalid FAT cluster")
        return self.data + (cluster - 2) * self.cluster_bytes

    def chain(self, cluster, maximum, exact):
        out = bytearray()
        seen = set()
        while cluster:
            need(cluster not in seen and len(seen) <= 65536, "cyclic or oversized FAT chain")
            seen.add(cluster)
            chunk = self.read(self.cluster_offset(cluster), self.cluster_bytes)
            take = min(maximum - len(out), len(chunk))
            out += chunk[:take]
            following = self.next_cluster(cluster)
            if len(out) == maximum:
                need(not exact or not following, "FAT file owns excess clusters")
                return bytes(out)
            cluster = following
        need(not exact or len(out) == maximum, "FAT file chain is truncated")
        return bytes(out)

    @staticmethod
    def _long_finish(state, entry):
        if not state["active"]:
            return ""
        need(state["remaining"] == 0, "truncated FAT long-name sequence")
        actual = 0
        for i in range(11):
            actual = (((actual & 1) * 0x80) + (actual >> 1) + entry[i]) & 0xFF
        need(actual == state["checksum"], "FAT long-name checksum mismatch")
        name = []
        terminated = False
        ascii_ok = True
        length = 0
        for i in range(state["count"] * 13):
            c = state["text"][i]
            if terminated:
                need(c == 0xFFFF, "invalid FAT long-name padding")
                continue
            if c == 0:
                terminated = True
                continue
            need(c != 0xFFFF and length + 1 <= 255, "invalid FAT long-name length")
            length += 1
            if c < 0x20 or c > 0x7E:
                ascii_ok = False
            else:
                name.append(chr(c).upper())
        state.update(active=False, remaining=0, count=0, checksum=0)
        need(length > 0, "empty FAT long name")
        return "".join(name) if ascii_ok else ""

    @classmethod
    def _long_append(cls, state, entry):
        order = entry[0] & 0x1F
        need((entry[0] & 0xA0) == 0 and 1 <= order <= 20, "invalid FAT long-name slot")
        need(entry[12] == 0 and u16(entry, 26) == 0, "invalid FAT long-name slot")
        if entry[0] & 0x40:
            need(not state["active"], "interrupted FAT long-name sequence")
            state["text"] = [0xFFFF] * 260
            state["remaining"] = order
            state["count"] = order
            state["checksum"] = entry[13]
            state["active"] = True
        need(state["active"] and state["remaining"] == order and state["checksum"] == entry[13],
             "unordered FAT long-name sequence")
        base = (order - 1) * 13
        for i, off in enumerate(LONG_NAME_OFFSETS):
            state["text"][base + i] = u16(entry, off)
        state["remaining"] -= 1

    def iter_dir(self, raw):
        state = {"text": [0xFFFF] * 260, "remaining": 0, "count": 0, "checksum": 0, "active": False}
        for p in range(0, len(raw) - 31, 32):
            e = raw[p:p + 32]
            if e[0] == 0:
                need(not state["active"], "dangling FAT long-name sequence")
                return
            if e[0] == 0xE5:
                state.update(active=False, remaining=0, count=0, checksum=0)
                continue
            if e[11] == 0x0F:
                self._long_append(state, e)
                continue
            long_alias = self._long_finish(state, e)
            if e[11] & 0x08:
                continue
            yield short_name(e), long_alias, e

    def _entry(self, e):
        cluster = u16(e, 26) | ((u16(e, 20) << 16) if self.fat32 else 0)
        return {
            "cluster": cluster,
            "size": u32(e, 28),
            "directory": bool(e[11] & 0x10),
        }

    def _lookup(self, raw, name):
        found = None
        for short, lore, e in self.iter_dir(raw):
            if short == name or lore == name:
                need(found is None, "duplicate FAT file entry: " + name)
                need((e[11] & 0xC0) == 0, "unknown FAT attribute")
                found = self._entry(e)
        need(found is not None, "required fixed stock file is absent: " + name)
        return found

    def _root(self):
        if self.fat32:
            return self.chain(self.root_cluster, 1024 * 1024, False)
        return self.read(self.root_off, self.root_bytes)

    def list_image(self):
        root = self._root()
        image = self._lookup(root, "IMAGE")
        need(image["directory"], "FAT IMAGE is not a directory")
        raw = self.chain(image["cluster"], 1024 * 1024, False)
        return [(s, l, self._entry(e)) for s, l, e in self.iter_dir(raw)]

    def image_file(self, name, maximum=24 * 1024 * 1024):
        need(len(name) <= 12 and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_." for c in name),
             "only fixed CDSP short filenames may be read")
        root = self._root()
        image = self._lookup(root, "IMAGE")
        need(image["directory"], "FAT IMAGE is not a directory")
        directory = self.chain(image["cluster"], 1024 * 1024, False)
        entry = self._lookup(directory, name)
        need(not entry["directory"] and 0 < entry["size"] <= maximum, "FAT file size outside bounds")
        return self.chain(entry["cluster"], entry["size"], True)


def elf_field(b, p, width):
    need(width in (2, 4, 8) and p <= len(b) and width <= len(b) - p, "truncated authentication ELF field")
    return int.from_bytes(b[p:p + width], "little")


def join_auth_parts(mdt, read_part):
    need(64 <= len(mdt) <= 1024 * 1024 and mdt[:4] == b"\x7fELF" and mdt[5] == 1 and mdt[6] == 1
         and elf_field(mdt, 18, 2) == 183,
         "metadata is not the retained little-endian AArch64 ELF")
    elf64 = mdt[4] == 2
    need(elf64 or mdt[4] == 1, "unexpected ELF class")
    header = 64 if elf64 else 52
    phentsize = 56 if elf64 else 32
    phoff = elf_field(mdt, 32 if elf64 else 28, 8 if elf64 else 4)
    phnum = elf_field(mdt, 56 if elf64 else 44, 2)
    need(elf_field(mdt, 52 if elf64 else 40, 2) == header
         and elf_field(mdt, 54 if elf64 else 42, 2) == phentsize
         and phnum == 9 and header <= phoff <= len(mdt) and phnum * phentsize <= len(mdt) - phoff,
         "authentication program table differs from the retained nine-part image")
    out = bytearray(AUTH_BYTES)
    written = bytearray(AUTH_BYTES)
    for i in range(phnum):
        p = phoff + i * phentsize
        at = elf_field(mdt, p + (8 if elf64 else 4), 8 if elf64 else 4)
        size = elf_field(mdt, p + (32 if elf64 else 16), 8 if elf64 else 4)
        need(at <= AUTH_BYTES and size <= AUTH_BYTES - at, "authentication segment exceeds fixed image")
        if not size:
            continue
        name = "DEVAUTH.B%02d" % i
        part = read_part(name)
        need(len(part) == size, "authentication split size differs from metadata: " + name)
        for j in range(size):
            need(written[at + j] == 0 or out[at + j] == part[j], "authentication splits overlap with disagreement")
            out[at + j] = part[j]
            written[at + j] = 1
    return bytes(out)


def main(argv):
    if len(argv) < 2:
        print("usage: %s list DEVICE | extract DEVICE OUTPUT" % argv[0], file=sys.stderr)
        return 2
    mode = argv[1]
    if mode == "list":
        fat = Fat(argv[2])
        print("volume_bytes=%d fat32=%s clusters=%d" % (fat.limit, fat.fat32, fat.clusters))
        for short, long, entry in fat.list_image():
            print("entry short=%s long=%s size=%d dir=%d cluster=%d" %
                  (short, long, entry["size"], entry["directory"], entry["cluster"]))
        return 0
    if mode == "extract" and len(argv) == 4:
        fat = Fat(argv[2])
        mdt = fat.image_file("DEVAUTH.MDT", 1024 * 1024)
        image = join_auth_parts(mdt, lambda name: fat.image_file(name, AUTH_BYTES))
        digest = hashlib.sha256(image).hexdigest()
        need(len(image) == AUTH_BYTES and digest in AUTH_SHAS,
             "reconstructed authentication image hash refused: %s" % digest)
        tmp = argv[3] + ".tmp"
        with open(tmp, "wb") as f:
            f.write(image)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, argv[3])
        print("devauth.mbn bytes=%d sha256=%s" % (len(image), digest))
        return 0
    print("unknown arguments", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (FatError, OSError) as error:
        print("pogo_auth_image: %s" % error, file=sys.stderr)
        sys.exit(1)
