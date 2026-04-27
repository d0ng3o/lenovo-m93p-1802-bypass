"""Verify UEFI Firmware Volume header checksums and a specific FFS file's
header + body 8-bit checksums in a flat BIOS image.

Usage:
    python scripts/verify_checksums.py <image.bin> [<ffs-guid>...]

If no FFS GUIDs are given, only FV-header checksums are verified.

Example:
    python scripts/verify_checksums.py bios_dump/combined_12mb_patched.bin \
        CEC0D748-7232-413B-BDC6-2ED84F5338BC
"""
import struct
import sys
import uuid


def find_fvs(blob):
    out = []
    i = 0
    while i < len(blob) - 0x40:
        if blob[i + 0x28:i + 0x2C] == b"_FVH":
            length = struct.unpack_from("<Q", blob, i + 0x20)[0]
            if 0x40 <= length <= len(blob) - i:
                hdr_len = struct.unpack_from("<H", blob, i + 0x30)[0]
                out.append((i, length, hdr_len))
                i += length
                continue
        i += 1
    return out


def fv_header_ok(blob, off, hdr_len):
    s = 0
    for j in range(0, hdr_len, 2):
        s = (s + struct.unpack_from("<H", blob, off + j)[0]) & 0xFFFF
    stored = struct.unpack_from("<H", blob, off + 0x32)[0]
    return s == 0, stored


def walk_ffs(blob, fv_off, fv_len, hdr_len):
    p = fv_off + hdr_len
    end = fv_off + fv_len
    while p + 24 < end:
        gb = blob[p:p + 16]
        if gb == b"\xFF" * 16:
            return
        attr = blob[p + 0x13]
        if attr & 0x01:
            size = struct.unpack_from("<Q", blob, p + 0x18)[0]
            data_off = 0x20
        else:
            size = struct.unpack_from("<I", blob, p + 0x14)[0] & 0xFFFFFF
            data_off = 0x18
        if size < data_off or p + size > end:
            return
        yield p, size, data_off, uuid.UUID(bytes_le=gb), attr
        p = (p + size + 7) & ~7


def sum8(b):
    return sum(b) & 0xFF


def verify_ffs_checksums(blob, foff, fsize, doff, attr):
    hdr = bytearray(blob[foff:foff + 0x18])
    body = blob[foff + doff:foff + fsize]
    stored_hdr_csum = hdr[16]
    stored_body_csum = hdr[17]

    test_hdr = bytearray(hdr)
    test_hdr[16] = 0
    test_hdr[17] = 0
    test_hdr[23] = 0
    expected_hdr_csum = (0x100 - sum8(test_hdr)) & 0xFF
    hdr_ok = stored_hdr_csum == expected_hdr_csum

    if attr & 0x40:
        expected_body_csum = (0x100 - sum8(body)) & 0xFF
        body_ok = stored_body_csum == expected_body_csum
        body_note = "computed (ATTRIB_CHECKSUM bit set)"
    else:
        expected_body_csum = 0xAA
        body_ok = stored_body_csum == 0xAA
        body_note = "placeholder 0xAA"

    return {
        "hdr": (stored_hdr_csum, expected_hdr_csum, hdr_ok),
        "body": (stored_body_csum, expected_body_csum, body_ok),
        "body_note": body_note,
        "body_size": len(body),
    }


def verify(image_path, target_guids):
    blob = open(image_path, "rb").read()
    print(f"=== {image_path} ({len(blob):,} bytes) ===")
    fvs = find_fvs(blob)

    fv_failures = 0
    for off, ln, hl in fvs:
        ok, stored = fv_header_ok(blob, off, hl)
        if not ok:
            fv_failures += 1
            print(f"  FV @ 0x{off:07X}  hdr_len={hl}  stored=0x{stored:04X}  [BAD]")
    print(f"  All {len(fvs)} FV header checksums: {'OK' if fv_failures == 0 else f'{fv_failures} FAILED'}")

    if not target_guids:
        return fv_failures == 0

    targets = {uuid.UUID(g) for g in target_guids}
    found = set()
    ffs_failures = 0
    for off, ln, hl in fvs:
        for foff, fsize, doff, fguid, attr in walk_ffs(blob, off, ln, hl):
            if fguid in targets:
                found.add(fguid)
                r = verify_ffs_checksums(blob, foff, fsize, doff, attr)
                hdr_s, hdr_e, hdr_ok = r["hdr"]
                body_s, body_e, body_ok = r["body"]
                if not (hdr_ok and body_ok):
                    ffs_failures += 1
                print(f"  --- FFS {fguid} @ 0x{foff:07X} (FV @ 0x{off:07X}) ---")
                print(f"      Attr=0x{attr:02X}  Body={r['body_size']:,} bytes")
                print(f"      Hdr  csum: stored=0x{hdr_s:02X}  expected=0x{hdr_e:02X}  [{'OK' if hdr_ok else 'BAD'}]")
                print(f"      Body csum: stored=0x{body_s:02X}  expected=0x{body_e:02X}  [{'OK' if body_ok else 'BAD'}]  ({r['body_note']})")

    missing = targets - found
    if missing:
        print(f"  WARNING: {len(missing)} target GUID(s) not found in any FV: {missing}")
    return fv_failures == 0 and ffs_failures == 0 and not missing


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    image = argv[1]
    guids = argv[2:]
    ok = verify(image, guids)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main(sys.argv)
