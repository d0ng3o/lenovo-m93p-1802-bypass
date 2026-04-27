"""Find the WiFi whitelist enforcer module in an unpacked UEFITool dump.

The Lenovo M93p enforcer is a PE32 inside a Tiano-compressed FFS section that
contains a tight cluster of `CMP EAX, imm32` instructions whose immediates are
PCI VID:DID pairs of allowed WiFi cards. Despite living in an FFS named
"ErrorMessage", that PE32 is the actual whitelist code path.

This script scans every PE32 image section under a UEFIExtract `<image>.dump/`
tree, looks for tight clusters of CMP-against-WiFi-vendor immediates (Intel
0x8086, Realtek 0x10EC, Broadcom 0x14E4 in the low 16 bits of EAX), and prints
the candidates sorted by cluster density.

Usage:
    # First extract the image:
    tools/UEFIExtract.exe bios_dump/combined_12mb.bin all
    # Then scan:
    python scripts/find_whitelist.py bios_dump/combined_12mb.bin.dump

Recognised low-16 vendor IDs:
    0x8086 = Intel, 0x10EC = Realtek, 0x14E4 = Broadcom, 0x168C = Atheros,
    0x11AB = Marvell, 0x1814 = Ralink/MediaTek
"""
import os
import struct
import sys

VENDORS = {
    (0x86, 0x80): "Intel",
    (0xEC, 0x10): "Realtek",
    (0xE4, 0x14): "Broadcom",
    (0x8C, 0x16): "Atheros",
    (0xAB, 0x11): "Marvell",
    (0x14, 0x18): "Ralink/MediaTek",
}


def scan(data):
    """Yield (offset, vendor, immediate) for each CMP EAX, imm32 against a known
    WiFi vendor immediate (low 16 bits of EAX)."""
    for i in range(len(data) - 5):
        if data[i] != 0x3D:
            continue
        v = (data[i + 1], data[i + 2])
        if v in VENDORS:
            imm = struct.unpack_from("<I", data, i + 1)[0]
            yield i, VENDORS[v], imm


def cluster(hits, max_gap=40):
    cur = []
    for h in hits:
        if cur and h[0] - cur[-1][0] > max_gap:
            yield cur
            cur = []
        cur.append(h)
    if cur:
        yield cur


def find_pe32_files(root):
    for dirpath, _, filenames in os.walk(root):
        if "PE32 image section" in dirpath and "body.bin" in filenames:
            yield os.path.join(dirpath, "body.bin")


def module_name(pe32_path):
    """Walk up to the FFS folder and read the UI section if present."""
    parts = pe32_path.split(os.sep)
    for i in range(len(parts) - 1, -1, -1):
        if "Compressed section" in parts[i] or "PE32" in parts[i]:
            continue
        # parts[i] should now be the FFS folder name (e.g. "256 ErrorMessage")
        # which often already contains the module name.
        return parts[i]
    return os.path.basename(os.path.dirname(pe32_path))


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    root = argv[1]
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        sys.exit(2)

    candidates = []
    for pe in find_pe32_files(root):
        try:
            data = open(pe, "rb").read()
        except OSError:
            continue
        hits = list(scan(data))
        if not hits:
            continue
        clusters = [c for c in cluster(hits) if len(c) >= 4]
        if not clusters:
            continue
        biggest = max(clusters, key=len)
        candidates.append((len(biggest), biggest, pe, data))

    candidates.sort(reverse=True, key=lambda x: x[0])

    print(f"Scanned {root}; {len(candidates)} PE32 module(s) with WiFi-vendor CMP clusters.\n")
    for size, big, pe, data in candidates[:5]:
        rel = os.path.relpath(pe, root)
        print(f"=== {size} comparisons in [0x{big[0][0]:x} - 0x{big[-1][0]:x}] ===")
        print(f"    file: {rel}")
        for off, vendor, imm in big:
            vid = imm & 0xFFFF
            did = (imm >> 16) & 0xFFFF
            print(f"      0x{off:06x}: CMP EAX, 0x{imm:08x}   ({vendor:>14s}  VID:{vid:04X} DID:{did:04X})")
        print()


if __name__ == "__main__":
    main(sys.argv)
