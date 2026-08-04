# Manba One V2 controller — firmware/CFW research package

A self-contained, English summary of everything I have found on the **Manba One V2**
game controller, plus the read-only tools and the firmware image, so people on
r/hardwarehacking can sanity-check my conclusions and (hopefully) help with the hardware
side. **Everything here is read-only. Nothing writes to the controller.**

- **Goal:** custom firmware (or at least custom display assets) on the Manba One V2.
- **Where I'm stuck:** the firmware update payload is encrypted with what looks like a
  strong, hardware-ID-bound stream cipher. Pure-software analysis of the single image is
  exhausted. I need either a second same-hardware-ID image or a hardware dump.
- **What I'm asking for:** (1) identify the two QFN chips from the teardown photos,
  (2) confirm/deny the SWD/JTAG test-point mapping, (3) a reality check on the crypto,
  (4) advice on the non-destructive protocol-fuzzing angle.

## What the device is

Manba One V2 — a "pro" wireless controller with a small color OLED/IPS display, Hall
sticks, back paddles (M1–M4), and 2.4 GHz + Bluetooth + USB-C. Firmware version **v2.21**.

Two USB personalities:

| Mode | How to enter | USB ID | Enumerates as |
|---|---|---|---|
| Normal | just plug in | `045E:028E` | Xbox 360 Controller for Windows (XInput, driverless) |
| DFU / update | hold **L3** while plugging in | `8087:1024` | USB Mass Storage, SCSI Inquiry `Gamepad` / `Updater` / `1.00` |

Exit DFU: unplug and replug without L3. The device is **not bricked** and returns to a
normal Xbox 360 pad every time. The `8087` VID is Intel's — used here only as a bootloader
placeholder.

## The update protocol (reconstructed + verified read-only)

The official updater (`ManbaOne_V2.21.exe`, MFC/x86, template "UsbUpdateAppX") loads an
embedded `DeviceUsb.dll` (a thin SCSI pass-through wrapper) and drives the device in DFU
mode with **three vendor SCSI opcodes** via `IOCTL_SCSI_PASS_THROUGH_DIRECT`:

| Opcode | Dir | Length | Purpose |
|---|---|---|---|
| `F0` | OUT | 512 | write one firmware block (sequential from 0; **no address in the CDB**) |
| `F1` | IN | 20 | read device info: 16-byte hardware ID + 16-bit version |
| `F2` | IN | 20 | read status (`0` = OK) |

Update flow: read `F1`, compare hardware ID + version against the update header, then loop
826 × (`F0` write 512 B → `F2` check status), then a final `F2`. The host sends the image
**byte-for-byte unmodified**; all decryption happens in the on-device bootloader.

Things I verified on the real device and that **do not** work as a dump path:
- `F1` at 32/64/128/256/512-byte lengths returns only zeros after byte 19 → no hidden
  metadata block.
- `F2` returns only zeros beyond the status byte.
- Standard `READ(10)` on LBA 0 → Sense `Not Ready / Medium Not Present`. The mass-storage
  class is just a transport shell for the vendor CDBs; there is no readable volume.
- `dfu-util` does not see the device (it is not a USB-DFU class device). No FAT/UF2
  drag-and-drop bootloader.

There is **no read-flash command** in the protocol. A dump of the running firmware is not
possible over USB; it would need SWD/JTAG on the chip.

## The firmware container ("FOT")

`firmware/manba_one_v2.21_fw.bin`, 422912 bytes,
SHA256 `a2f6a5a8c71b861921c652abe8c5376c7cc229a85514cfe1ee01d43c71fae714`.

Header, section directory, device config and Bluetooth profile names are **plaintext**.
Section names are obfuscated with `XOR 0x80` only (not encryption). The two payload
sections are encrypted:

| Region | Offset | Size | Entropy | Contents |
|---|---|---|---|---|
| header + directory | `0x000000` | 512 | 2.04 | `FOT` magic, section table (plaintext) |
| **XCOD** | `0x000200` | 337408 | **7.9994** | code, encrypted |
| **XRES** | `0x052800` | 80384 | **7.9976** | resources/display assets, encrypted |
| directory copy | `0x066200` | 512 | 2.04 | byte-identical to the start |
| config | `0x066400` | 1024 | ~0.5–4.8 | plaintext config + BT names (`BT-BOX`, `LE-Remoter`, …) |
| tail | `0x066800` | 3072 | 7.93 | encrypted remainder |

The `KEY` section is only **8 bytes** (`00 00 00 01 ea e3 2e 09`) and is identical across
all sibling images — too small for an RSA/ECDSA signature, so it is likely a key-id / nonce
/ checksum rather than a signature. **Important caveat (corrected after review):** this does
**not** prove there is no integrity check — it could be a 64-bit MAC/CRC, or the check could
be implicit inside the decrypted image. That must be tested empirically, not inferred.

## Encryption analysis — what I measured

Chip marking on the updater points to a **`ZXD2055`** (likely ZhiXu Technology / 智旭科技,
a Chinese integrated gamepad ASIC with internal flash and USB update; no public datasheet,
ISA, or SDK found). CPU architecture (ARM?) is therefore **unconfirmed**.

1. **Max entropy, no ECB.** XCOD+XRES entropy 7.99951; chi-square 283.5 (255 dof) =
   indistinguishable from random; zero repeated 16-byte blocks → not ECB with a static key.

2. **It is an XOR stream construction.** Comparing two versions of a *sibling* product with
   the **same** hardware ID (EasySMX X20, see corpus below), an isolated 16-byte change
   appears as `00…0028690000…00` with the following block unchanged. A block cipher in
   ECB/CBC would diffuse that across the whole block/chain. So per-hardware-ID it behaves as
   `C = P XOR K` with a reused keystream.

3. **The keystream is hardware-ID-specific.** Same hardware ID reuses a section-relative
   keystream (X20 v1.18→v1.21: XCOD 99.5 %, XRES 100 % byte-identical). Different hardware
   IDs (Manba `…2055`, X20 `…2091`, Fantech `…2020`) give unrelated streams (~0.4 % equal =
   random). A different model's image cannot decrypt Manba.

4. **No keystream periodicity up to 256 KB.** I measured the index of coincidence
   `P(C[i]==C[i+s])` over shifts up to 262144 on the full sections. Expected 1/256; max
   deviation **+4.3 σ** over ~10k shifts (= the pure-noise maximum), **zero** shifts above
   6 σ, no harmonics, no multiples of 512. Consistent with AES-CTR/OFB or a strong stream
   cipher. (An earlier note flagged "0.0063 vs 0.0039" as a signal; that was on a 4 KB
   window ≈ 2.5 σ, i.e. noise — the wide-shift measurement is clean.)

5. **The encrypted assets are compressed.** `C1 XOR C2 = P1 XOR P2` in the changed XRES
   regions between X20 versions is **full entropy** (255 distinct byte values, uniform).
   A flat 2-color logo would show only a few values. So the display assets are compressed
   before encryption. **Consequence:** photographing the OLED boot logo cannot serve as a
   known-plaintext crib — the stored bytes are compressed, not raw pixels.

6. **Direct key derivations fail.** 546 deterministic candidates (repeating XOR, RC4,
   AES-128/192/256 CTR/OFB) keyed from the hardware ID, reversed/`XOR 0x80` hardware ID,
   `KEY`, and MD5/SHA-256 derivations, with IVs zero/hardware-ID/etc., all leave XCOD/XRES
   at ≥7.996 bits/byte with no Cortex-M vector table. The key is not in the image.

7. **binwalk finds nothing.** Validated scan (binwalk 3.x) of the firmware = 0 results;
   even `-a` = 0. A naive magic scan only turns up statistical false positives inside the
   ciphertext (a 2-byte magic hits ~6–7× by chance in 420 KB of random data). Encryption
   removes the signatures binwalk relies on.

8. **One image per updater.** Each updater EXE embeds exactly one FOT image; the apparent
   "second" FOT magic is that image's internal directory copy (same hardware ID/version).
   No hidden second image.

## Conclusion (reviewed by four independent LLMs; corrections folded in)

- A **ciphertext-only attack on the single v2.21 image is computationally infeasible.**
  (Precise wording: computational, not information-theoretic — AES-CTR has a finite key.)
- The one real weakness is **keystream reuse across versions of the same hardware ID.**
  But a second same-ID image only yields `P1 XOR P2` (the plaintext *difference*). A known
  crib recovers keystream **only at those offsets** (CTR blocks are independent). A full
  decrypt needs a largely-known plaintext version to bootstrap from — it is a process, not
  a one-click break.
- No public firmware older than v2.21 seems to exist for the Manba (it looks like the first
  public build). The most promising non-invasive event is a future **v2.22+** with the same
  hardware ID.
- Everything else needs **hardware**: an SWD/JTAG dump of the `ZXD2055` (readout protection
  likely enabled), or a fault-injection/glitch to bypass it.

## What's still open (non-invasive, but needs a sacrificial unit)

A third attack class targets the **bootloader/protocol**, not the cipher:
- Fuzz undocumented vendor opcodes `F3`–`FF` and malformed CBWs → maybe a read/leak.
- Use `F2` status / boot behavior as a decrypt/validity **oracle** for targeted bit-flips.
- **Malleability:** if there is no integrity check, `C' = C XOR (P XOR P')` edits any
  known-plaintext region without the key. The empirical test for "is there a check?" is to
  flip one ciphertext bit and watch `F2`/boot on a spare device.

## What I'm asking r/hardwarehacking

1. **Chip ID:** can you identify the two QFN ICs in `photos/` (main board `KM008_Main_V2.0`
   near the antenna, and screen board `KM008_Screen_V2.1` `U1`)? Is `ZXD2055` an ARM
   Cortex-M, an 8051, or something else? Guesses seen so far: Geehy APM32, Nationstech N32,
   WCH CH32F/V — can anyone confirm from the package/markings?
2. **Debug pins:** the back of the main board has labeled test points incl. `RST`, `GND`,
   `VCC_33`, `RX1`, plus a 6-pin production pad field near the right stick. Which are most
   likely SWD (SWCLK/SWDIO) vs UART? (`VCC_33` implies 3.3 V logic — I will not feed 5 V.)
3. **Crypto reality check:** is the "wait for a second same-ID image, then XOR" plan sound,
   or am I missing a single-image angle?
4. **Glitching:** for cheap Chinese Cortex-M clones with RDP, is VCC/VCORE voltage glitching
   during boot a realistic RDP bypass here, and what rig would you use?

## Files in this package

```
README.md            this document
REDDIT_POST.md       the post text, ready to paste
CORPUS.md            provenance + SHA256 of the comparison samples (X20, Fantech)
firmware/            the FOT image, update header, protocol DLL, SHA256SUMS.txt
tools/               read-only Python analysis tools (see below)
photos/              teardown photos of the PCB and the OLED boot logo
```

### Tools (read-only; `pip install -r tools/requirements.txt`)

```
# container layout, entropy, strings, cross-version compare
python tools/fottool.py info    firmware/manba_one_v2.21_fw.bin
python tools/fottool.py entropy firmware/manba_one_v2.21_fw.bin

# keystream periodicity (needs numpy), asset-compression test, binwalk-style scan, FOT count
python tools/keystream_analysis.py ioc      firmware/manba_one_v2.21_fw.bin --section XCOD
python tools/keystream_analysis.py sigscan  firmware/manba_one_v2.21_fw.bin
python tools/keystream_analysis.py multifot firmware/manba_one_v2.21_fw.bin

# rule out direct key/IV derivations
python tools/crypto_probe.py firmware/manba_one_v2.21_fw.bin --section XCOD

# query only F1/F2 metadata from a controller already in DFU mode (read-only)
python tools/manba_probe.py
```

`fottool.py compare/xor-export/crib` operate on two same-hardware-ID images and are ready
for the moment a second `…2055` image appears.
