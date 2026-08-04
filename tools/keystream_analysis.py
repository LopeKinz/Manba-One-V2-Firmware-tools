#!/usr/bin/env python3
"""Statistical keystream and container-surface analysis for FOT firmware.

Read-only. Never writes firmware or touches a device. Reproduces the
measurements documented in KRYPTOANALYSE.md:

  ioc        byte-coincidence (index of coincidence) over a wide shift range,
             to detect any keystream periodicity/correlation
  assetdiff  histogram and entropy of C1 XOR C2 for two same-hardware versions,
             to test whether the encrypted assets are flat bitmaps or compressed
  sigscan    naive magic-signature and rolling-entropy scan (what binwalk does),
             to show that hits inside ciphertext are statistical false positives
  multifot   count FOT magics per file and parse hardware ID / version, to prove
             each updater embeds exactly one image (header + directory copy)

`ioc` requires numpy; the other commands are pure Python.
"""

from __future__ import annotations

import argparse
import math
import struct
import sys
from collections import Counter
from pathlib import Path

from fottool import FOTImage, region_payload, shannon_entropy, xor_bytes


# --------------------------------------------------------------------------- ioc

def build_shifts(max_shift: int) -> list[int]:
    shifts: set[int] = set(range(1, min(max_shift, 8192) + 1))
    for step in (256, 512, 1024, 2048):
        shifts.update(range(step, max_shift + 1, step))
    for k in range(3, 20):
        if (1 << k) <= max_shift:
            shifts.add(1 << k)
    return sorted(s for s in shifts if 0 < s <= max_shift)


def command_ioc(args: argparse.Namespace) -> int:
    import numpy as np

    image = FOTImage.load(args.file)
    _, payload = region_payload(image, args.section)
    data = np.frombuffer(payload, dtype=np.uint8)
    n_total = len(data)
    expected = 1 / 256
    results: list[tuple[int, float, float]] = []
    for shift in build_shifts(args.max_shift):
        if shift >= n_total:
            break
        pairs = n_total - shift
        matches = int(np.count_nonzero(data[:pairs] == data[shift:]))
        ioc = matches / pairs
        std = (expected * (1 - expected) / pairs) ** 0.5
        results.append((shift, ioc, (ioc - expected) / std))
    results.sort(key=lambda row: row[2], reverse=True)
    print(f"file:        {image.path}")
    print(f"section:     {args.section}  (payload {n_total} bytes)")
    print(f"expected IoC:{expected:.6f}   shifts tested: {len(results)}")
    print(f"top {args.show} shifts by sigma:")
    for shift, ioc, sigma in results[:args.show]:
        print(f"  shift={shift:7d}  IoC={ioc:.6f}  sigma={sigma:+7.1f}")
    over = sum(1 for _, _, sigma in results if sigma > 6)
    noise_max = math.sqrt(2 * math.log(max(len(results), 2)))
    print(f"shifts with sigma>6: {over}   (Gumbel noise max over "
          f"{len(results)} trials ~= {noise_max:+.1f} sigma)")
    print("verdict:     " + ("PERIODICITY DETECTED" if over else
                             "no exploitable periodicity -- keystream is structureless"))
    return 0


# ----------------------------------------------------------------------- assetdiff

def command_assetdiff(args: argparse.Namespace) -> int:
    left = FOTImage.load(args.left)
    right = FOTImage.load(args.right)
    if left.hardware_id != right.hardware_id:
        raise ValueError("hardware IDs differ; keystream is hardware-ID-specific")
    _, a = region_payload(left, args.section)
    _, b = region_payload(right, args.section)
    n = min(len(a), len(b))
    delta = xor_bytes(a[:n], b[:n])
    nonzero = [x for x in delta if x]
    distinct_nz = Counter(nonzero)
    print(f"left:        {left.path} (version {left.version})")
    print(f"right:       {right.path} (version {right.version})")
    print(f"section:     {args.section}  hardware {left.hardware_id.hex()[-4:]}")
    print(f"compared:    {n} bytes")
    print(f"changed:     {len(nonzero)} bytes ({100 * len(nonzero) / n:.2f}%)")
    print(f"XOR entropy: {shannon_entropy(delta):.4f} bits/byte (includes zero run)")
    if nonzero:
        print(f"changed-region entropy: {shannon_entropy(bytes(nonzero)):.4f} bits/byte")
    print(f"distinct non-zero diff byte values: {len(distinct_nz)} / 255")
    print("interpretation: few distinct values => flat 2-colour bitmap; "
          "~255 uniform => compressed/high-colour")
    return 0


# ------------------------------------------------------------------------- sigscan

SIGNATURES = [
    ("gzip", b"\x1f\x8b\x08"), ("zlib-def", b"\x78\x9c"), ("zlib-best", b"\x78\xda"),
    ("xz", b"\xfd7zXZ\x00"), ("lzma", b"\x5d\x00\x00"), ("bzip2", b"BZh"),
    ("lz4", b"\x04\x22\x4d\x18"), ("zstd", b"\x28\xb5\x2f\xfd"),
    ("PNG", b"\x89PNG\r\n\x1a\n"), ("JPEG", b"\xff\xd8\xff"), ("BMP", b"BM"),
    ("ZIP", b"PK\x03\x04"), ("ELF", b"\x7fELF"), ("PE/MZ", b"MZ"),
    ("squashfs", b"hsqs"), ("cramfs", b"\x45\x3d\xcd\x28"), ("jffs2", b"\x85\x19"),
    ("uboot", b"\x27\x05\x19\x56"), ("x509-DER", b"\x30\x82"), ("PEM", b"-----BEGIN"),
    ("FOT", b"FOT\x00"), ("EPIC", b"EPIC"),
]


def command_sigscan(args: argparse.Namespace) -> int:
    for path in args.files:
        data = Path(path).read_bytes()
        print(f"\n#### {path}  ({len(data)} bytes)")
        hits = []
        for name, magic in SIGNATURES:
            offsets, start = [], 0
            while True:
                idx = data.find(magic, start)
                if idx < 0:
                    break
                offsets.append(idx)
                start = idx + 1
                if len(offsets) > 4096:
                    break
            if offsets:
                hits.append((name, offsets))
        print("  magic hits (naive; NOT validated -- false positives expected in ciphertext):")
        for name, offsets in sorted(hits, key=lambda item: -len(item[1])):
            preview = ", ".join(f"0x{o:x}" for o in offsets[:5])
            more = " ..." if len(offsets) > 5 else ""
            print(f"    {name:10} x{len(offsets):<5} @ {preview}{more}")
        window, prev = 1024, None
        print("  rolling entropy transitions (1KB windows, HI>7.5 / LO<4.0):")
        for off in range(0, len(data) - window + 1, window):
            value = shannon_entropy(data[off:off + window])
            klass = "HI" if value > 7.5 else "LO" if value < 4.0 else "MID"
            if prev is not None and klass != prev:
                print(f"    0x{off:06x}  {prev}->{klass}  (H={value:.3f})")
            prev = klass
    return 0


# ------------------------------------------------------------------------- multifot

def command_multifot(args: argparse.Namespace) -> int:
    for path in args.files:
        data = Path(path).read_bytes()
        offsets, start = [], 0
        while True:
            idx = data.find(b"FOT\x00", start)
            if idx < 0:
                break
            offsets.append(idx)
            start = idx + 1
        print(f"\n{path}: {len(offsets)} FOT magic(s)")
        for idx in offsets:
            try:
                payload_len = struct.unpack_from("<I", data, idx + 4)[0]
                hwid = data[idx + 0x70:idx + 0x80].hex()
                version = struct.unpack_from("<I", data, idx + 0x80)[0]
                print(f"   @0x{idx:x}  payload_len={payload_len}  hwid={hwid}  ver={version}")
            except struct.error as error:
                print(f"   @0x{idx:x}  (parse error: {error})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    ioc = sub.add_parser("ioc", help="keystream coincidence over a shift sweep")
    ioc.add_argument("file", type=Path)
    ioc.add_argument("--section", choices=("XCOD", "XRES"), default="XCOD")
    ioc.add_argument("--max-shift", type=lambda v: int(v, 0), default=262144)
    ioc.add_argument("--show", type=int, default=12)
    ioc.set_defaults(func=command_ioc)

    diff = sub.add_parser("assetdiff", help="entropy/histogram of C1 XOR C2 for two versions")
    diff.add_argument("left", type=Path)
    diff.add_argument("right", type=Path)
    diff.add_argument("--section", choices=("XCOD", "XRES"), default="XRES")
    diff.set_defaults(func=command_assetdiff)

    sig = sub.add_parser("sigscan", help="naive magic + rolling entropy scan")
    sig.add_argument("files", nargs="+", type=Path)
    sig.set_defaults(func=command_sigscan)

    multi = sub.add_parser("multifot", help="count FOT containers per file")
    multi.add_argument("files", nargs="+", type=Path)
    multi.set_defaults(func=command_multifot)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
