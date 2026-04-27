# CLAUDE.md

Orientation for Claude Code (or any AI agent) working in this repo.

## What this folder is

A single-purpose BIOS-modding workspace: removing the WiFi-card whitelist
(Error 1802) on a Lenovo ThinkCentre M93p (machine type 10AA), BIOS revision
FBKTE0A.

**Read [`README.md`](README.md) for the user-facing summary and
[`PROJECT_NOTES.md`](PROJECT_NOTES.md) for the full analysis, decision log,
and re-derivation recipe.** Everything below is just orientation.

## Current state

- The patch is `patches.txt`. It is a single 2-byte change inside the PE32 of
  FFS `CEC0D748-7232-413B-BDC6-2ED84F5338BC` ("ErrorMessage" — misleadingly
  named; it is the actual whitelist enforcer).
- It has been applied and flashed via CH341A on the author's machine; POST
  succeeds without 1802 with a non-whitelisted Intel AC 7260HMW.
- `bios_dump/` is gitignored. Users provide their own CH341A SPI dumps named
  `8mb.bin` and `4mb.bin` (originals — keep them; they are the rollback path).

## Common operations

- **Apply the patch end-to-end** (combine → UEFIPatch → verify → split):
  ```bash
  python scripts/apply_patch.py --in8 bios_dump/8mb.bin --in4 bios_dump/4mb.bin --out-dir bios_dump
  ```
- **Verify any image's FV+FFS checksums**:
  ```bash
  python scripts/verify_checksums.py bios_dump/combined_12mb_patched.bin CEC0D748-7232-413B-BDC6-2ED84F5338BC
  ```
- **Re-derive the patch on a new BIOS revision** — first extract, then scan:
  ```bash
  tools/UEFIExtract.exe bios_dump/combined_12mb.bin all
  python scripts/find_whitelist.py bios_dump/combined_12mb.bin.dump
  ```
  See PROJECT_NOTES.md § "Re-deriving the patch" for what to do with the output.

## Architectural facts that don't fit anywhere else

- The WiFi whitelist enforcer is in **`CEC0D748`** ("ErrorMessage"), *not* in
  the suggestively-named `NetworkOffLineLocker` /
  `NetworkOfflineLockerSmi`. Those two implement Lenovo's "Network Off-Line
  Lock" corporate policy (related to `NOLServer` NVRAM variable) and have
  nothing to do with the Error 1802 path. NOPing their entry points produces a
  bootable BIOS that still rejects unwhitelisted cards — confirmed empirically.
- Inside `CEC0D748`'s PE32, the 31 hardcoded `CMP EAX, imm32` instructions
  against PCI WiFi VID:DID pairs are arranged in two scan blocks (long-form
  near-JE and short-form rel8 JE). Both converge on a single `JNE` at PE
  offset `0x450F` that decides success vs unauthorized.
- The 1802 string itself lives in the same FFS as the enforcer, in a separate
  Tiano-compressed UTF-16LE catalog section. We do not modify the catalog;
  with the trigger gone, the message is never rendered.
- `OEMSSID` (PEI module, `79F99835-865D-4B79-A5B7-62BCD50F21E2`) looks
  suspicious because it contains many `0x17AA` (Lenovo subvendor) sequences,
  but it's the chipset SVID/SDID *programming* table for onboard devices, not
  a whitelist. Don't waste time on it.

## Tooling notes

- UEFITool ships in two flavors. **NE** (new engine, A74 here) is read-only
  but better at parsing modern volumes — used by `tools/UEFIExtract.exe` for
  structural extraction. **0.28.0** (old engine) has the `UEFIPatch` /
  `UEFIReplace` CLI write tools — used to apply `patches.txt`.
- Section type `10` in `patches.txt` = `PE32 image`. UEFIPatch transparently
  decompresses Tiano-compressed sections, applies the byte change,
  recompresses, and recomputes the FFS file size + header + body 8-bit
  checksums. Verified working in this project.
- UEFIPatch has a known side effect: when any patch shrinks an FFS body,
  UEFIPatch repacks the trailing pad-file area of FV5 (the boot-block FV at
  SPI `0xB20000-0xC00000`) and the raw file `D1E59F50-…` moves from SPI
  `0xBFEFE8` to `0xBEAFE8` (80 KB earlier). This is benign and the same
  movement is observed in any patched build of this BIOS. The SEC core / Volume
  Top File at `0xBFF5A0` (which holds the reset vector) does not move.

## Don't do

- **Don't software-flash the patched BIOS**. AMI Secure Flash rejects it
  (`wflash2` returns "Secure Flash Rom Verify fail", code 24). Bypassing with
  `afuwinx64 /RECOVERY` bricked the original attempt — the only recovery was
  buying a CH341A and re-flashing the original dump physically. The patch
  exists *because* CH341A bypasses Secure Flash entirely; software flashing
  defeats the whole approach.
- **Don't modify the 8 MB chip**. The whitelist enforcer FFS lives at SPI
  `0x8714A0`, entirely within the 4 MB chip. The 8 MB chip contains the Intel
  Flash Descriptor, GbE region (your MAC), Intel ME firmware, and the lower
  BIOS region — none of which need to change. After running `apply_patch.py`,
  the produced `8mb_patched.bin` should be byte-identical to the input
  `8mb.bin`; the script prints an OK or warning to confirm this.
- **Don't NOP the enforcer's PE32 entry point**. The earlier "stub the entry
  point and return EFI_SUCCESS" approach produced a bootable BIOS that still
  rejected the card (because that approach was applied to the wrong modules).
  Even if applied to `CEC0D748`'s entry point, the surrounding scan loop is
  invoked from elsewhere and may participate in other behavior; surgically
  NOPing the verdict-producing JNE is cleaner and known-good.
