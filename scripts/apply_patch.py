"""End-to-end pipeline: combine 8 MB + 4 MB SPI dumps, apply patches.txt, verify
checksums, split back into chip-sized files.

Usage:
    python scripts/apply_patch.py \
        --in8 bios_dump/8mb.bin \
        --in4 bios_dump/4mb.bin \
        --out-dir bios_dump

Outputs (in --out-dir):
    combined_12mb.bin                 (8 MB || 4 MB)
    combined_12mb_patched.bin         (post-UEFIPatch)
    8mb_patched.bin                   (must match input 8 MB; the patched FFS lives in 4 MB)
    4mb_patched.bin                   (this is what you flash to the 4 MB chip via CH341A)

Optional flags:
    --patches PATH                    default: patches.txt
    --uefipatch PATH                  default: tools/UEFIPatch.exe
    --verify-guid GUID                FFS GUID to verify body checksum on; can repeat
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys

import verify_checksums


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--in8", required=True, help="8 MB chip dump (descriptor + GbE + ME + lower BIOS)")
    p.add_argument("--in4", required=True, help="4 MB chip dump (upper BIOS region)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--patches", default=os.path.join(REPO, "patches.txt"))
    p.add_argument("--uefipatch", default=os.path.join(REPO, "tools", "UEFIPatch.exe"))
    p.add_argument("--verify-guid", action="append", default=["CEC0D748-7232-413B-BDC6-2ED84F5338BC"])
    args = p.parse_args(argv[1:])

    in8 = open(args.in8, "rb").read()
    in4 = open(args.in4, "rb").read()
    if len(in8) != 8 * 1024 * 1024:
        sys.exit(f"--in8 must be 8 MB, got {len(in8)}")
    if len(in4) != 4 * 1024 * 1024:
        sys.exit(f"--in4 must be 4 MB, got {len(in4)}")

    os.makedirs(args.out_dir, exist_ok=True)
    combined = os.path.join(args.out_dir, "combined_12mb.bin")
    patched = os.path.join(args.out_dir, "combined_12mb_patched.bin")
    out8 = os.path.join(args.out_dir, "8mb_patched.bin")
    out4 = os.path.join(args.out_dir, "4mb_patched.bin")

    print(f"-> writing {combined}")
    with open(combined, "wb") as f:
        f.write(in8 + in4)

    print(f"-> copying to {patched} (UEFIPatch edits in place)")
    shutil.copyfile(combined, patched)

    print(f"-> running UEFIPatch")
    rc = subprocess.call([args.uefipatch, patched, args.patches])
    if rc != 0:
        sys.exit(f"UEFIPatch failed with exit {rc}")
    # UEFIPatch writes to <input>.patched
    out_patched = patched + ".patched"
    if not os.path.exists(out_patched):
        sys.exit(f"UEFIPatch produced no output at {out_patched}")
    os.replace(out_patched, patched)

    print(f"-> verifying FV + FFS checksums on {patched}")
    if not verify_checksums.verify(patched, args.verify_guid):
        sys.exit("Checksum verification FAILED")

    print(f"-> splitting into 8 MB + 4 MB chip files")
    p_blob = open(patched, "rb").read()
    with open(out8, "wb") as f:
        f.write(p_blob[:0x800000])
    with open(out4, "wb") as f:
        f.write(p_blob[0x800000:])

    print()
    print("Done.")
    print(f"  {args.in8}                sha256={sha256(args.in8)}")
    print(f"  {out8}                    sha256={sha256(out8)}")
    s_in8 = sha256(args.in8)
    s_out8 = sha256(out8)
    if s_in8 != s_out8:
        print(f"  WARNING: 8 MB chip differs from input — patches.txt should not touch the lower BIOS region.")
    else:
        print(f"  OK: 8 MB chip is unchanged; do NOT need to re-flash it.")
    print(f"  {args.in4}                sha256={sha256(args.in4)}")
    print(f"  {out4}                    sha256={sha256(out4)}")
    print()
    print(f"Flash {out4} to the 4 MB SPI chip via CH341A.")


if __name__ == "__main__":
    main(sys.argv)
