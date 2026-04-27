# Lenovo ThinkCentre M93p — WiFi whitelist (Error 1802) bypass

Removes the BIOS-level WiFi-card whitelist on a Lenovo ThinkCentre M93p
(machine type **10AA**) so that any Mini-PCIe / M.2 WiFi card can be installed
without `Error 1802: Unauthorized network card is plugged in - Power off and
remove the network card.`

> ⚠️ **This requires a CH341A SPI programmer.** Software-based BIOS flashing
> is rejected by AMI Secure Flash on this machine, and bypassing that check
> bricked at least one M93p (mine) before this approach was found. The
> hardware-flash route is the only one that's been shown to work.

---

## Who this is for

You have:

- A Lenovo ThinkCentre M93p (10AA), or one of its close siblings (e.g. M93z AIO)
  whose BIOS image contains the same `CEC0D748-7232-413B-BDC6-2ED84F5338BC`
  enforcer module.
- BIOS revision **FBKTE0A** (Dec 2021, the last Lenovo-released firmware), or
  willingness to re-derive the patch pattern for whatever revision you have
  (see [PROJECT_NOTES.md § Re-deriving the patch](PROJECT_NOTES.md#re-deriving-the-patch-for-a-different-bios-revision)).
- A CH341A USB SPI programmer with a SOIC-8 clip or a way to access the two
  SPI chips on the motherboard.
- Comfort opening the case, identifying the 4 MB and 8 MB SPI flash chips,
  and reading/writing them with software like NeoProgrammer or AsProgrammer.
- Acceptance that you can brick the machine and that recovery means re-flashing
  the original dump back to the chip.

If you don't have all of the above, **don't do this**. Buy a card that's
already on the M93p whitelist instead (the Intel 7260 in `8086:08B2` is among
the supported parts).

---

## What the patch does

In two short steps:

1. The whitelist enforcer is a PE32 image inside an FFS named `ErrorMessage`
   (file GUID `CEC0D748-7232-413B-BDC6-2ED84F5338BC`). It contains a tight
   block of `CMP EAX, imm32` instructions checking PCI VID:DID against a list
   of allowed cards, ending in a single `JNE` to the unauthorized-return path.
2. We change that one `JNE` (`75 17`) to two `NOP`s (`90 90`), so when no
   match is found, control falls through to the success handler. Every PCI
   ID is now accepted.

It's a 2-byte change inside one Tiano-compressed PE32 inside one FFS file
inside one Firmware Volume on the 4 MB SPI chip. The 8 MB chip (Intel
descriptor + GbE region with your MAC + ME firmware + lower BIOS region)
is **not modified**.

See [PROJECT_NOTES.md](PROJECT_NOTES.md) for the full hunting story, the
modules that *looked* like the answer but weren't, and the failed first
attempts.

---

## Quick start

You need:

- A 4 MB SPI dump (`4mb.bin`) and an 8 MB SPI dump (`8mb.bin`) of your machine,
  read with the CH341A. Verify each read twice and keep the originals safe —
  they're your rollback path.
- This repo cloned somewhere with Python 3 available.
- The two binaries from `tools/` (UEFIPatch and UEFIExtract from
  [LongSoft/UEFITool](https://github.com/LongSoft/UEFITool/releases)).

Run:

```bash
python scripts/apply_patch.py \
    --in8 path/to/your/8mb.bin \
    --in4 path/to/your/4mb.bin \
    --out-dir bios_dump
```

This reassembles the 12 MB image, runs UEFIPatch with `patches.txt`, verifies
all FV header and FFS body checksums, splits the result back into chip-sized
files, and tells you what to flash.

If the script ends with

```
OK: 8 MB chip is unchanged; do NOT need to re-flash it.
```

then flash only `bios_dump/4mb_patched.bin` to the 4 MB SPI chip. Verify the
write. **Reassemble first with the *original* whitelisted card installed** —
if that POSTs to Windows, the patch loaded successfully. Then power off, swap
to the new card, and the 1802 error should not appear.

If anything is off, write the original `4mb.bin` back to the chip. You're
fully reverted.

---

## What if my BIOS revision isn't FBKTE0A?

The patch directives in [`patches.txt`](patches.txt) match a specific 12-byte
context window inside the enforcer. If Lenovo recompiled the module (different
rev), the surrounding bytes can shift. To re-derive:

1. Extract your image: `tools/UEFIExtract.exe bios_dump/combined_12mb.bin all`
2. Find the enforcer module by its hardcoded WiFi VID:DID immediates:
   `python scripts/find_whitelist.py bios_dump/combined_12mb.bin.dump`
3. The script will print the cluster of `CMP EAX, imm32` instructions; find
   the single `JNE` (`75 xx`) right after the last comparison and convert
   that to `90 90`. Update `patches.txt` with the new pattern.

Detailed walkthrough in [PROJECT_NOTES.md](PROJECT_NOTES.md).

---

## Repo layout

```
README.md            ← you are here
PROJECT_NOTES.md     full analysis: what the modules do, what didn't work, decision log
CLAUDE.md            short orientation for Claude Code (or any AI agent) working in here
LICENSE              MIT
patches.txt          UEFIPatch directives — the actual 2-byte patch
scripts/
  apply_patch.py     end-to-end: combine → patch → verify → split
  find_whitelist.py  scan a UEFIExtract dump for the WiFi-vendor CMP cluster
  verify_checksums.py FV header + FFS body checksum verifier
tools/
  UEFIPatch.exe      from UEFITool 0.28.0 (old engine, has CLI write tools)
  UEFIExtract.exe    from UEFITool NE A74 (new engine, read-only structural extraction)
  UEFIReplace.exe    from UEFITool 0.28.0 (kept as backup; not used by patches.txt)
bios_dump/           gitignored; you put your CH341A dumps here
FBJYE0USA/           gitignored; the Lenovo BIOS update package (download from Lenovo)
```

---

## Credits

This was figured out through a lot of trial and error, including one
self-inflicted brick. The decision log in `PROJECT_NOTES.md` documents the
dead ends so the next person can skip them.

Built and verified on a single M93p (10AA) running BIOS FBKTE0A with an
otherwise-non-whitelisted Intel AC 7260HMW; after patching, the machine POSTs
without 1802 and connects to 5 GHz WiFi normally.
