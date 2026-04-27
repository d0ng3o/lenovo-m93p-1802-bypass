# Lenovo ThinkCentre M93p — BIOS WiFi Whitelist (Error 1802) Bypass

Full analysis, decision log, and reproduction recipe for neutralizing the WiFi
card whitelist on a Lenovo ThinkCentre M93p (machine type **10AA**) running
BIOS revision **FBKTE0A** (Dec 2021, the last Lenovo-released revision).

The behavior being removed: when a non-whitelisted PCIe / M.2 WiFi card is
installed, POST halts with

> Error 1802: Unauthorized network card is plugged in - Power off and remove
> the network card.

This document covers what the patch does, *why* the obvious-looking modules
weren't the right target, and how to re-derive the patch on a different BIOS
revision.

For the user-facing quick-start, see [README.md](README.md). For an AI agent
opening this repo, see [CLAUDE.md](CLAUDE.md).

---

## Hardware / firmware context

| | |
|---|---|
| Machine | Lenovo ThinkCentre M93p (10AA tower) — same enforcer logic appears in M93z AIO |
| Chipset | Intel Q87 (Lynx Point), Haswell |
| SPI flash | Two chips: 8 MB + 4 MB, mapped contiguously by the PCH descriptor |
| EC firmware | Separate 3rd chip; not touched by this project |
| BIOS rev | FBKTE0A, file `IMAGEFB.ROM` in Lenovo's `FBJYE0USA` update package, dated 2021-12-23 |
| Vendor stack | AMI Aptio core + Lenovo customizations |
| Programmer | CH341A (with NeoProgrammer or AsProgrammer) |

### SPI image layout (12 MB combined, descriptor-mapped)

| SPI offset | Region | On chip |
|---|---|---|
| `0x000000–0x000FFF` | Intel Flash Descriptor | 8 MB |
| `0x001000–0x002FFF` | GbE (NIC firmware + MAC) | 8 MB |
| `0x003000–0x57FFFF` | Intel ME firmware | 8 MB |
| `0x580000–0x7FFFFF` | BIOS region (lower 2.5 MB: NVRAM + small FVs) | 8 MB |
| `0x800000–0xBFFFFF` | BIOS region (upper 4 MB: main DXE FV + boot block) | **4 MB** |

The Lenovo BIOS update file `IMAGEFB.ROM` is exactly the BIOS region
(`0x580000–0xBFFFFF`, 6.5 MB). When Lenovo's `wflash2` tool flashes a BIOS
update, it only writes that region; descriptor / GbE / ME stay as they were.

The whitelist enforcer lives at SPI `0x8714A0`, entirely within the 4 MB chip,
which is why **only the 4 MB chip needs to be re-flashed** for this patch.

---

## What the patch does

### The actual enforcer

The whitelist check is implemented as a single function inside the PE32 of an
FFS file with the misleading name **`ErrorMessage`** and GUID
**`CEC0D748-7232-413B-BDC6-2ED84F5338BC`**. The function contains 31 hardcoded
`CMP EAX, imm32` instructions checking PCI VID:DID against an allow-list:

| Vendor | Devices |
|---|---|
| Intel (8086) | 153A (I217-LM, the onboard NIC), 0085, 0888, 088E, 088F, 0893, 0895, 08B2 |
| Broadcom (14E4) | 4358, 4359, 4365, 4727, 43B1 |
| Realtek (10EC) | 8179, 818B, B723 |

These are arranged in two scan blocks of 16 entries each (one block uses
near-form `JE rel32`, the other short-form `JE rel8`). Both blocks converge on
a single `JNE rel8` at PE-relative offset `0x450F`, which decides between the
success path (`ADD RBX, RDI`) and the unauthorized-return path
(`MOV AL, DIL`).

### The change

Two bytes inside the PE32, at offset `0x450F`:

```
75 17    JNE +0x17       →    90 90    NOP NOP
```

That's the entire patch. With the JNE neutralized, both scan blocks fall
through to the success path regardless of whether anything matched — every PCI
ID is now accepted.

Surrounding context (PE-relative `0x4508–0x4513`):

```
74 07           JE  +0x07          (last short JE in scan block 2)
3D EC 10 8B 81  CMP EAX, 0x818B10EC (Realtek RTL8723BE — last whitelist entry)
75 17 → 90 90   JNE → NOP NOP
48 03 DF        ADD RBX, RDI       (success handler)
```

### What the patch leaves intact

- The **PE32 entry point** of the enforcer is untouched. The driver still
  loads, registers protocols normally, and its scan loop still runs end-to-end.
  Only the comparison verdict changes.
- The **error-message catalog** (the localized "Error 1802: ..." strings) is
  untouched. The string is in the same FFS but in a different section (Tiano-
  compressed UTF-16LE catalog at body offset `0x0F25`); since the trigger is
  dead, the message is never displayed.
- The **8 MB chip** is structurally unchanged after re-splitting the 12 MB
  image; you do not need to flash it.
- A small **side effect**: UEFIPatch repacks the trailing pad-file area of FV5
  (the boot-block FV at `0xB20000–0xC00000`) when any patch shrinks an FFS in
  the volume. The raw file `D1E59F50-E8C3-4545-BF61-11F002233C97` moves from
  SPI `0xBFEFE8` to `0xBEAFE8` (80 KB earlier). This is benign — the file is
  found by GUID, not by offset, and the SEC core / Volume Top File at
  `0xBFF5A0` (which holds the reset vector) does not move.

---

## Re-deriving the patch for a different BIOS revision

If Lenovo releases a new BIOS revision and you re-flash to it, the byte
offsets and surrounding context will almost certainly shift (the module gets
recompiled). The FFS GUID `CEC0D748-7232-413B-BDC6-2ED84F5338BC` is stable
across revisions — only the byte pattern changes. To regenerate
`patches.txt`:

1. **Re-dump** both chips with the CH341A; replace `bios_dump/8mb.bin` and
   `bios_dump/4mb.bin`.

2. **Reassemble + extract**:
   ```bash
   cat bios_dump/8mb.bin bios_dump/4mb.bin > bios_dump/combined_12mb.bin
   tools/UEFIExtract.exe bios_dump/combined_12mb.bin all
   ```

3. **Find the enforcer**:
   ```bash
   python scripts/find_whitelist.py bios_dump/combined_12mb.bin.dump
   ```
   This scans every PE32 image in the dump tree and prints PE32s that contain
   tight clusters of `CMP EAX, imm32` against known WiFi vendor IDs. The
   enforcer is the one with the most hits — there should be ~30, all in the
   `CEC0D748` module.

4. **Locate the JNE to neutralize**: open the printed PE32 in a hex editor.
   Find the *last* short `CMP EAX, 10 EC ?? ??` (Realtek pattern) in the second
   scan block. Immediately after the 5-byte `CMP` instruction there will be a
   `75 ??` (JNE rel8). That's the byte pair to replace with `90 90`.

5. **Build a unique pattern**: take 8–12 bytes ending at the JNE and 2–4 bytes
   after, e.g. `74 07 3D EC 10 8B 81 75 17 48 03 DF` for FBKTE0A. Confirm
   the pattern occurs exactly once in the PE32 before writing it to
   `patches.txt`.

6. **Write a `patches.txt` directive** (replace the hex spans with what you
   found):
   ```
   CEC0D748-7232-413B-BDC6-2ED84F5338BC 10 P:<find-hex>:<replace-hex>
   ```

7. **Apply and verify**:
   ```bash
   python scripts/apply_patch.py --in8 bios_dump/8mb.bin --in4 bios_dump/4mb.bin --out-dir bios_dump
   ```

8. **Spot-check**: re-extract the patched image and confirm bytes at the
   patched offset are `... 90 90 ...`:
   ```bash
   tools/UEFIExtract.exe bios_dump/combined_12mb_patched.bin all
   xxd -s 0x4500 -l 32 'bios_dump/combined_12mb_patched.bin.dump/.../256 ErrorMessage/.../0 PE32 image section/body.bin'
   ```

If you confirm the patched PE32 has `90 90` where the JNE was, you're ready to
flash.

---

## Decision log: what didn't work, and why those are dead ends

These notes save time if anyone tries to redo or extend this analysis.

### "The suggestively-named `NetworkOffLineLocker` / `NetworkOfflineLockerSmi` modules must be the enforcer"

This is the first hypothesis a previous AI-assisted analysis pursued, and it's
wrong. Both modules:

- Reference the NVRAM variable `NOLServer` (Network Off-Line Server)
- Use `gEfiPciIoProtocolGuid` to enumerate PCI devices
- Have suggestive names

…but a byte-level scan for PCI VID:DID immediates inside their PE32s returns
**zero hits** for Intel / Broadcom / Realtek. They implement an unrelated
Lenovo policy ("Network Off-Line Lock", a corporate feature that holds the
machine until it joins a configured network), not the WiFi card whitelist.

NOPing the entry points of these two modules has no effect on the 1802
behavior. (Confirmed by flashing such a build and watching 1802 still trigger.)

**Lesson**: don't trust suggestive module names. Verify by searching for the
actual values relevant to the feature you're looking at.

### "The whitelist must be a `0x17AA` table — search for `\xAA\x17` clusters"

The only `\xAA\x17` clusters in the BIOS turned out to be inside the `OEMSSID`
PEI module (GUID `79F99835-865D-4B79-A5B7-62BCD50F21E2`), which is the
chipset's PCI subsystem-ID *programming* table for onboard devices (SDID
`0x3097` for the M93p tower, `0x309F` for the M93z AIO). Onboard VGA, ME,
I217 LAN, audio, USB, PCIe root ports, LPC. Unrelated to WiFi enforcement.

The actual whitelist values are embedded as `imm32` immediates inside the
`CMP EAX, ...` instructions, not as a separate data table. They live in the
`.text` section of the enforcer PE32, not in `.data` / `.rdata`.

### "The `1802` error code must appear in the code that triggers it"

The catalog string contains the literal text `Error 1802: …`, but the *code*
that triggers it doesn't reference `0x1802` or `0x70A` or the literal
substring `1802` as immediates. The only ASCII matches for `1802` elsewhere in
the BIOS were inside an unrelated embedded Lenovo USB filter Windows kernel
driver and inside ASN.1 timestamps in PE certificates — both red herrings.

### "Score every FFS by how many GUIDs it shares with the ErrorMessage PE32"

An early heuristic counted 16-byte sequences in `.data` / `.rdata` of the
ErrorMessage PE32 and looked for those sequences in other modules, hoping to
find a "consumer" of the message. Two problems:

1. Most "16-byte sequences" in a UEFI PE32 turn out to be MS x64 stack-spill
   code (`c6 44 24 XX YY` = `mov byte [rsp+XX], YY`), not GUIDs. This produced
   massive noise.
2. The premise was wrong anyway — the *trigger* code is in the same PE32 as
   the catalog, not in a separate consumer.

### "Patch the entry point of the enforcer to return EFI_SUCCESS immediately"

Tried on the wrong modules (`NetworkOff*Locker`); the resulting BIOS was
flashed via CH341A and POSTed normally but did not bypass 1802 (because those
modules aren't enforcers). The right approach for *the actual* enforcer is
*not* to NOP the entry point — the enforcer's surrounding code path
(scanning all PCI devices and producing a result) is invoked from elsewhere
and may participate in other behavior. Surgically NOPing the verdict-producing
JNE is cleaner.

### "Software-flash the patched BIOS via Lenovo's `wflash2` or AMI's `afuwinx64`"

`wflash2` rejects with `Secure Flash Rom Verify fail` (return code 24) — AMI
Aptio's signature check refuses any modification.

`afuwinx64 /RECOVERY` (or `/CAPSULE`) bypasses the signature check, **and
that's what bricked the first attempt.** The board ends up in a state where it
won't POST and won't recover from the flashing tool. The only way back was
buying a CH341A and physically reading + writing the SPI chip. Don't try this.

CH341A direct hardware writes bypass Secure Flash entirely (no signature
verification happens until next power-on, and even then it's not enforced as
"refuse to boot").

---

## Files in this repo

| Path | Purpose |
|---|---|
| `README.md` | User-facing quick-start |
| `PROJECT_NOTES.md` | This document |
| `CLAUDE.md` | Short orientation for AI agents |
| `LICENSE` | MIT |
| `patches.txt` | The single patch directive consumed by `tools/UEFIPatch.exe` |
| `tools/UEFIPatch.exe` | UEFITool 0.28.0 — applies `patches.txt` |
| `tools/UEFIExtract.exe` | UEFITool NE A74 — read-only structural extraction |
| `tools/UEFIReplace.exe` | UEFITool 0.28.0 — backup; not used here |
| `scripts/apply_patch.py` | End-to-end: combine 8 MB + 4 MB → patch → verify → split |
| `scripts/find_whitelist.py` | Scans an extracted dump for WiFi-vendor `CMP` clusters |
| `scripts/verify_checksums.py` | Verifies FV header + targeted FFS body checksums |
| `bios_dump/` | Gitignored; user's CH341A dumps go here |
| `FBJYE0USA/` | Gitignored; Lenovo's BIOS update package (FBKTE0A) for reference |

---

## Reference card (one-page)

```
Project          : Lenovo M93p (10AA) BIOS WiFi 1802 whitelist removal
BIOS rev         : FBKTE0A (latest as of 2021-12-23)
Stack            : AMI Aptio + Lenovo customizations
SPI layout       : 8 MB chip (SPI 0x000000–0x7FFFFF) + 4 MB chip (SPI 0x800000–0xBFFFFF)
                   Descriptor / GbE / ME on 8 MB; BIOS region spans both at 0x580000

Patched module   : ErrorMessage (despite the name — actually the WiFi enforcer)
                   FFS GUID: CEC0D748-7232-413B-BDC6-2ED84F5338BC
                   Located in main DXE FV (8C8CE578-…) at SPI 0x8714A0

Patch (1 site, 2 bytes):
  Inside the PE32 image section, at PE-relative offset 0x450F:
    75 17  (JNE +0x17 → MOV AL,DIL = unauthorized return)
  becomes
    90 90  (NOP NOP, fall through to success handler)

Tooling          : UEFIExtract NE A74 (read), UEFIPatch 0.28.0 (write)
Output to flash  : 4mb_patched.bin → 4 MB SPI chip (CH341A)
Rollback         : flash original 4mb.bin
```
