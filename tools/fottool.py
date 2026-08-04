#!/usr/bin/env python3
"""Read-only inspection tools for ZXD/EPIC FOT firmware containers."""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator


MAGIC = b"FOT\0"
BLOCK_SIZE = 512
KNOWN_TAGS = ("INFO", "DEV", "KEY", "DATA", "XCOD", "XRES", "DOWN")


def parse_int(value: str) -> int:
    return int(value, 0)


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    size = len(data)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


def chi_square_uniform(data: bytes) -> float:
    if not data:
        return 0.0
    expected = len(data) / 256
    counts = Counter(data)
    return sum((counts.get(value, 0) - expected) ** 2 / expected for value in range(256))


def xor80(value: bytes) -> bytes:
    return bytes(byte ^ 0x80 for byte in value)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR equally sized byte strings."""
    if len(left) != len(right):
        raise ValueError("XOR operands must have identical lengths")
    return bytes(a ^ b for a, b in zip(left, right))


def decoded_tag(value: bytes) -> str | None:
    if len(value) != 4:
        return None
    decoded = xor80(value).rstrip(b"\0")
    if decoded and all(0x20 <= byte <= 0x7E for byte in decoded):
        return decoded.decode("ascii")
    return None


@dataclass(frozen=True)
class Region:
    name: str
    start: int
    end: int

    @property
    def size(self) -> int:
        return max(0, self.end - self.start)


@dataclass
class FOTImage:
    path: Path
    container_offset: int
    data: bytes
    logical_size: int

    @classmethod
    def load(cls, path: Path) -> "FOTImage":
        source = path.read_bytes()
        candidates: list[tuple[int, int, int]] = []
        start = 0
        while True:
            offset = source.find(MAGIC, start)
            if offset < 0:
                break
            start = offset + 1
            if offset + 8 > len(source):
                continue
            logical_size = struct.unpack_from("<I", source, offset + 4)[0] + 8
            stored_size = align_up(logical_size, BLOCK_SIZE)
            if logical_size >= 0x200 and offset + stored_size <= len(source):
                candidates.append((offset, logical_size, stored_size))
        if not candidates:
            raise ValueError("no complete FOT container found")
        offset, logical_size, stored_size = candidates[0]
        return cls(path=path, container_offset=offset,
                   data=source[offset:offset + stored_size], logical_size=logical_size)

    def u16(self, offset: int) -> int:
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        return struct.unpack_from("<I", self.data, offset)[0]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def hardware_id(self) -> bytes:
        return self.data[0x70:0x80] if len(self.data) >= 0x80 else b""

    @property
    def version(self) -> int | None:
        return self.u32(0x80) if len(self.data) >= 0x84 else None

    @property
    def data_start(self) -> int | None:
        return self.u32(0xB8) if len(self.data) >= 0xBC else None

    @property
    def data_length(self) -> int | None:
        return self.u32(0xBC) if len(self.data) >= 0xC0 else None

    @property
    def directory_copy(self) -> int | None:
        return self.u32(0xC0) if len(self.data) >= 0xC4 else None

    @property
    def config_start(self) -> int | None:
        return self.u32(0xC4) if len(self.data) >= 0xC8 else None

    def find_tag(self, name: str) -> list[int]:
        encoded = xor80(name.encode("ascii"))
        positions: list[int] = []
        start = 0
        while True:
            offset = self.data.find(encoded, start)
            if offset < 0:
                return positions
            positions.append(offset)
            start = offset + 1

    def tag_positions(self) -> dict[str, list[int]]:
        return {name: self.find_tag(name) for name in KNOWN_TAGS}

    def regions(self) -> list[Region]:
        size = len(self.data)
        xcod = next(iter(self.find_tag("XCOD")), None)
        xres = next(iter(self.find_tag("XRES")), None)
        directory = self.directory_copy
        config = self.config_start
        regions: list[Region] = []
        if xcod is not None:
            regions.append(Region("header", 0, xcod))
            regions.append(Region("XCOD", xcod, xres if xres is not None else size))
        if xres is not None:
            regions.append(Region("XRES", xres, directory if directory is not None else size))
        if directory is not None and 0 <= directory < size:
            regions.append(Region("directory-copy", directory,
                                  config if config is not None else min(size, directory + 0x200)))
        if config is not None and 0 <= config < size:
            config_end = min(size, config + 0x400)
            regions.append(Region("config", config, config_end))
            if config_end < size:
                regions.append(Region("tail", config_end, size))
        return [region for region in regions if region.size]

    def region_at(self, offset: int) -> str:
        for region in self.regions():
            if region.start <= offset < region.end:
                return region.name
        return "unknown"


def format_stats(name: str, data: bytes, offset: int = 0) -> str:
    zero_percent = 100 * data.count(0) / len(data) if data else 0
    return (
        f"{name:18} off=0x{offset:06x} len={len(data):7d} "
        f"H={shannon_entropy(data):.6f} chi2={chi_square_uniform(data):9.2f} "
        f"zero={zero_percent:6.3f}%"
    )


def print_info(image: FOTImage) -> None:
    print(f"file:             {image.path}")
    print(f"container offset: 0x{image.container_offset:x}")
    print(f"stored size:      {len(image.data)} bytes ({len(image.data) // BLOCK_SIZE} blocks)")
    print(f"logical size:     {image.logical_size} bytes")
    print(f"sha256:           {image.sha256}")
    print(f"hardware ID:      {image.hardware_id.hex()}")
    print(f"version:          {image.version}")
    print(f"data start:       {optional_hex(image.data_start)}")
    print(f"data length:      {optional_hex(image.data_length)}")
    print(f"directory copy:   {optional_hex(image.directory_copy)}")
    print(f"config start:     {optional_hex(image.config_start)}")
    print("tags:")
    for name, positions in image.tag_positions().items():
        if positions:
            print(f"  {name:5} " + ", ".join(f"0x{position:06x}" for position in positions))
    print("regions:")
    for region in image.regions():
        print(f"  {region.name:14} 0x{region.start:06x}-0x{region.end:06x} ({region.size} bytes)")


def optional_hex(value: int | None) -> str:
    return "-" if value is None else f"0x{value:x}"


def ascii_runs(data: bytes, minimum: int) -> Iterator[tuple[int, str]]:
    pattern = re.compile(rb"[\x20-\x7e]{" + str(minimum).encode("ascii") + rb",}")
    for match in pattern.finditer(data):
        yield match.start(), match.group().decode("ascii")


def utf16_runs(data: bytes, minimum: int, endian: str) -> Iterator[tuple[int, str]]:
    if endian == "le":
        pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(minimum).encode("ascii") + rb",}")
        encoding = "utf-16le"
    else:
        pattern = re.compile(rb"(?:\x00[\x20-\x7e]){" + str(minimum).encode("ascii") + rb",}")
        encoding = "utf-16be"
    for match in pattern.finditer(data):
        yield match.start(), match.group().decode(encoding)


def command_info(args: argparse.Namespace) -> int:
    for index, path in enumerate(args.files):
        if index:
            print()
        try:
            print_info(FOTImage.load(path))
        except (OSError, ValueError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 1
    return 0


def command_entropy(args: argparse.Namespace) -> int:
    image = FOTImage.load(args.file)
    print(format_stats("full image", image.data))
    for region in image.regions():
        print(format_stats(region.name, image.data[region.start:region.end], region.start))
    if args.window:
        windows = []
        for offset in range(0, len(image.data) - args.window + 1, args.window):
            value = shannon_entropy(image.data[offset:offset + args.window])
            windows.append((value, offset))
        print(f"rolling windows: {len(windows)} x {args.window} bytes")
        for label, selection in (
            ("lowest", sorted(windows)[:args.show]),
            ("highest", sorted(windows, reverse=True)[:args.show]),
        ):
            print(f"  {label}:")
            for value, offset in selection:
                print(f"    0x{offset:06x} H={value:.6f} region={image.region_at(offset)}")
    return 0


def command_strings(args: argparse.Namespace) -> int:
    image = FOTImage.load(args.file)
    candidates: list[tuple[int, str, str]] = []
    for offset, value in ascii_runs(image.data, args.minimum):
        candidates.append((offset, "ascii", value))
    for endian in ("le", "be"):
        for offset, value in utf16_runs(image.data, args.minimum, endian):
            candidates.append((offset, f"utf16{endian}", value))
    if args.xor80:
        for offset, value in ascii_runs(xor80(image.data), args.minimum):
            candidates.append((offset, "xor80", value))
    shown = 0
    for offset, encoding, value in sorted(candidates):
        region = image.region_at(offset)
        encrypted = region in {"XCOD", "XRES", "tail"}
        if encrypted and not args.include_ciphertext:
            continue
        print(f"0x{offset:06x} {region:14} {encoding:8} len={len(value):3} {value}")
        shown += 1
    print(f"shown={shown}, total candidates={len(candidates)}")
    return 0


def equal_runs(left: bytes, right: bytes, minimum: int) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    start: int | None = None
    for index, (a, b) in enumerate(zip(left, right)):
        if a == b and start is None:
            start = index
        elif a != b and start is not None:
            if index - start >= minimum:
                runs.append((start, index))
            start = None
    end = min(len(left), len(right))
    if start is not None and end - start >= minimum:
        runs.append((start, end))
    return runs


def region_payload(image: FOTImage, name: str) -> tuple[int, bytes]:
    try:
        region = next(region for region in image.regions() if region.name == name)
    except StopIteration as error:
        raise ValueError(f"region {name!r} not found in {image.path}") from error
    skip = 16 if name in {"XCOD", "XRES"} else 0
    start = region.start + skip
    return start, image.data[start:region.end]


def payload_slice(image: FOTImage, section: str, offset: int,
                  length: int | None = None) -> tuple[int, bytes]:
    if offset < 0:
        raise ValueError("offset must not be negative")
    start, payload = region_payload(image, section)
    if offset > len(payload):
        raise ValueError(f"offset 0x{offset:x} lies beyond {section} payload")
    end = len(payload) if length is None else offset + length
    if length is not None and length < 0:
        raise ValueError("length must not be negative")
    if end > len(payload):
        raise ValueError(
            f"requested range 0x{offset:x}-0x{end:x} exceeds {section} payload"
        )
    return start + offset, payload[offset:end]


def require_same_hardware(left: FOTImage, right: FOTImage) -> None:
    if left.hardware_id != right.hardware_id:
        raise ValueError(
            "hardware IDs differ; the observed keystream is hardware-ID-specific"
        )


def comparison_metrics(left: bytes, right: bytes, block_size: int = 16) -> dict[str, float | int]:
    size = min(len(left), len(right))
    left = left[:size]
    right = right[:size]
    delta = bytes(a ^ b for a, b in zip(left, right))
    equal = sum(a == b for a, b in zip(left, right))
    blocks = size // block_size
    equal_blocks = sum(
        left[offset:offset + block_size] == right[offset:offset + block_size]
        for offset in range(0, blocks * block_size, block_size)
    )
    longest = max((end - start for start, end in equal_runs(left, right, 1)), default=0)
    return {
        "size": size,
        "xor_entropy": shannon_entropy(delta),
        "xor_chi_square": chi_square_uniform(delta),
        "equal": equal,
        "equal_percent": 100 * equal / size if size else 0.0,
        "blocks": blocks,
        "equal_blocks": equal_blocks,
        "longest": longest,
    }


def command_compare(args: argparse.Namespace) -> int:
    left = FOTImage.load(args.left)
    right = FOTImage.load(args.right)
    if args.section:
        left_start, a = region_payload(left, args.section)
        right_start, b = region_payload(right, args.section)
    else:
        end = min(len(left.data), len(right.data))
        if args.start >= end:
            raise ValueError("comparison start lies beyond the shorter image")
        left_start = right_start = args.start
        a = left.data[args.start:end]
        b = right.data[args.start:end]
    size = min(len(a), len(b))
    a = a[:size]
    b = b[:size]
    delta = bytes(x ^ y for x, y in zip(a, b))
    metrics = comparison_metrics(a, b, args.block_size)
    runs = equal_runs(a, b, args.min_run)
    print(f"left:             {left.path}")
    print(f"right:            {right.path}")
    print(f"hardware IDs:     {left.hardware_id.hex()} / {right.hardware_id.hex()}")
    print(f"versions:         {left.version} / {right.version}")
    print(f"section:          {args.section or '-'}")
    print(f"left range:       0x{left_start:x}-0x{left_start + size:x}")
    print(f"right range:      0x{right_start:x}-0x{right_start + size:x}")
    print(f"compared:         {size} bytes")
    print(f"XOR entropy:      {metrics['xor_entropy']:.6f}")
    print(f"XOR chi-square:   {metrics['xor_chi_square']:.2f}")
    print(f"equal bytes:      {metrics['equal']} ({metrics['equal_percent']:.4f}%; random 0.3906%)")
    print(f"longest run:      {metrics['longest']} bytes")
    print(f"equal blocks:     {metrics['equal_blocks']}/{metrics['blocks']} "
          f"({args.block_size}-byte aligned)")
    print(f"runs >= {args.min_run} bytes: {len(runs)}")
    for start, end_ in sorted(runs, key=lambda run: run[1] - run[0], reverse=True)[:args.show]:
        print(f"  left 0x{left_start + start:06x}-0x{left_start + end_:06x}; "
              f"right 0x{right_start + start:06x}-0x{right_start + end_:06x} "
              f"({end_ - start} bytes)")
    return 0


def write_output(path: Path, data: bytes, force: bool) -> None:
    if path.exists() and not force:
        raise FileExistsError(f"refusing to overwrite {path}; pass --force")
    path.write_bytes(data)


def command_xor_export(args: argparse.Namespace) -> int:
    left = FOTImage.load(args.left)
    right = FOTImage.load(args.right)
    require_same_hardware(left, right)
    left_start, a = payload_slice(left, args.section, args.offset, args.length)
    right_start, b = payload_slice(right, args.section, args.offset, args.length)
    size = min(len(a), len(b))
    if not size:
        raise ValueError("selected ranges are empty")
    delta = xor_bytes(a[:size], b[:size])
    write_output(args.output, delta, args.force)
    print(f"hardware ID: {left.hardware_id.hex()}")
    print(f"versions:    {left.version} / {right.version}")
    print(f"section:     {args.section}")
    print(f"left range:  0x{left_start:x}-0x{left_start + size:x}")
    print(f"right range: 0x{right_start:x}-0x{right_start + size:x}")
    print(f"wrote:       {len(delta)} bytes to {args.output}")
    print(f"sha256:      {hashlib.sha256(delta).hexdigest()}")
    return 0


def read_crib(args: argparse.Namespace) -> bytes:
    if args.plaintext_file is not None:
        return args.plaintext_file.read_bytes()
    if args.plaintext_hex is not None:
        compact = re.sub(r"[\s_:,-]", "", args.plaintext_hex)
        try:
            return bytes.fromhex(compact)
        except ValueError as error:
            raise ValueError(f"invalid plaintext hex: {error}") from error
    if args.plaintext_text is not None:
        return args.plaintext_text.encode(args.encoding)
    raise ValueError("a plaintext crib is required")


def printable_preview(data: bytes) -> str:
    return "".join(chr(byte) if 0x20 <= byte <= 0x7e else "." for byte in data)


def command_crib(args: argparse.Namespace) -> int:
    source = FOTImage.load(args.image)
    plaintext = read_crib(args)
    if not plaintext:
        raise ValueError("plaintext crib must not be empty")
    source_start, ciphertext = payload_slice(
        source, args.section, args.offset, len(plaintext)
    )
    keystream = xor_bytes(ciphertext, plaintext)
    print(f"source:       {source.path} (version {source.version})")
    print(f"hardware ID:  {source.hardware_id.hex()}")
    print(f"section:      {args.section}")
    print(f"source range: 0x{source_start:x}-0x{source_start + len(plaintext):x}")
    print(f"crib length:  {len(plaintext)}")
    print(f"keystream:    {keystream.hex()}")

    if args.apply is None:
        return 0
    target = FOTImage.load(args.apply)
    require_same_hardware(source, target)
    target_start, target_ciphertext = payload_slice(
        target, args.section, args.offset, len(keystream)
    )
    recovered = xor_bytes(target_ciphertext, keystream)
    print(f"target:       {target.path} (version {target.version})")
    print(f"target range: 0x{target_start:x}-0x{target_start + len(recovered):x}")
    print(f"recovered:    {recovered.hex()}")
    print(f"ASCII:        {printable_preview(recovered)}")
    if args.output is not None:
        write_output(args.output, recovered, args.force)
        print(f"wrote:        {len(recovered)} bytes to {args.output}")
    return 0


def command_extract(args: argparse.Namespace) -> int:
    image = FOTImage.load(args.input)
    write_output(args.output, image.data, args.force)
    print(f"wrote {len(image.data)} bytes to {args.output}")
    print(f"sha256 {image.sha256}")
    return 0


def iter_scan_paths(paths: Iterable[Path], recursive: bool) -> Iterator[Path]:
    for path in paths:
        if path.is_dir():
            iterator = path.rglob("*") if recursive else path.glob("*")
            yield from (entry for entry in iterator if entry.is_file())
        else:
            yield path


def command_scan(args: argparse.Namespace) -> int:
    print("path\toffset\tsize\tversion\thardware_id\tsha256")
    found = 0
    for path in iter_scan_paths(args.paths, args.recursive):
        try:
            image = FOTImage.load(path)
        except (OSError, ValueError):
            continue
        print(f"{path}\t0x{image.container_offset:x}\t{len(image.data)}\t{image.version}\t"
              f"{image.hardware_id.hex()}\t{image.sha256}")
        found += 1
    print(f"found={found}", file=sys.stderr)
    return 0 if found else 1


def command_corpus(args: argparse.Namespace) -> int:
    loaded: list[FOTImage] = []
    sources_by_hash: dict[str, list[Path]] = {}
    for path in iter_scan_paths(args.paths, args.recursive):
        try:
            image = FOTImage.load(path)
        except (OSError, ValueError):
            continue
        sources_by_hash.setdefault(image.sha256, []).append(path)
        if image.sha256 not in {existing.sha256 for existing in loaded}:
            loaded.append(image)
    if not loaded:
        raise ValueError("no FOT containers found")

    print("IMAGES")
    print("version  size    hardware_id                       XCOD     XRES     sha256            source")
    for image in sorted(loaded, key=lambda item: (item.hardware_id, item.version or -1)):
        tags = image.tag_positions()
        xcod = tags["XCOD"][0] if tags["XCOD"] else -1
        xres = tags["XRES"][0] if tags["XRES"] else -1
        print(f"{str(image.version):>7} {len(image.data):7} {image.hardware_id.hex():32} "
              f"0x{xcod:06x} 0x{xres:06x} {image.sha256[:16]} {image.path}")
        duplicates = sources_by_hash[image.sha256]
        if len(duplicates) > 1:
            print("        exact duplicate sources: " + ", ".join(str(path) for path in duplicates))

    groups: dict[bytes, list[FOTImage]] = {}
    for image in loaded:
        groups.setdefault(image.hardware_id, []).append(image)
    print("\nADJACENT VERSION COMPARISONS (section-relative, 16-byte section header skipped)")
    print("hardware_id                       pair       section bytes    xor_H    equal% longest equal16")
    for hardware_id, images in sorted(groups.items()):
        images.sort(key=lambda item: item.version or -1)
        for left, right in zip(images, images[1:]):
            for section in ("XCOD", "XRES"):
                try:
                    _, a = region_payload(left, section)
                    _, b = region_payload(right, section)
                except ValueError:
                    continue
                metrics = comparison_metrics(a, b, 16)
                pair = f"{left.version}->{right.version}"
                print(f"{hardware_id.hex():32} {pair:10} {section:5} "
                      f"{metrics['size']:7} {metrics['xor_entropy']:8.6f} "
                      f"{metrics['equal_percent']:7.3f} {metrics['longest']:7} "
                      f"{metrics['equal_blocks']:7}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    info = subparsers.add_parser("info", help="show container metadata")
    info.add_argument("files", nargs="+", type=Path)
    info.set_defaults(func=command_info)

    entropy = subparsers.add_parser("entropy", help="measure full, regional and rolling entropy")
    entropy.add_argument("file", type=Path)
    entropy.add_argument("--window", type=parse_int, default=4096)
    entropy.add_argument("--show", type=int, default=5)
    entropy.set_defaults(func=command_entropy)

    strings = subparsers.add_parser("strings", help="scan ASCII, UTF-16 and optional XOR-0x80 strings")
    strings.add_argument("file", type=Path)
    strings.add_argument("--min", dest="minimum", type=int, default=4)
    strings.add_argument("--xor80", action="store_true")
    strings.add_argument("--include-ciphertext", action="store_true")
    strings.set_defaults(func=command_strings)

    compare = subparsers.add_parser("compare", help="compare two containers at identical offsets")
    compare.add_argument("left", type=Path)
    compare.add_argument("right", type=Path)
    compare.add_argument("--start", type=parse_int, default=0x210)
    compare.add_argument("--section", choices=("XCOD", "XRES", "config", "tail"),
                         help="align and compare this region instead of absolute offsets")
    compare.add_argument("--block-size", type=parse_int, default=16)
    compare.add_argument("--min-run", type=parse_int, default=64)
    compare.add_argument("--show", type=int, default=10)
    compare.set_defaults(func=command_compare)

    xor_export = subparsers.add_parser(
        "xor-export", help="export C1 XOR C2 for two same-hardware firmware versions"
    )
    xor_export.add_argument("left", type=Path)
    xor_export.add_argument("right", type=Path)
    xor_export.add_argument("output", type=Path)
    xor_export.add_argument("--section", choices=("XCOD", "XRES"), default="XCOD")
    xor_export.add_argument("--offset", type=parse_int, default=0,
                            help="section-payload-relative offset")
    xor_export.add_argument("--length", type=parse_int)
    xor_export.add_argument("--force", action="store_true")
    xor_export.set_defaults(func=command_xor_export)

    crib = subparsers.add_parser(
        "crib", help="derive a local XOR keystream from known plaintext"
    )
    crib.add_argument("image", type=Path, help="firmware containing the known plaintext")
    crib.add_argument("--section", choices=("XCOD", "XRES"), default="XCOD")
    crib.add_argument("--offset", type=parse_int, required=True,
                      help="section-payload-relative crib offset")
    plaintext = crib.add_mutually_exclusive_group(required=True)
    plaintext.add_argument("--hex", dest="plaintext_hex")
    plaintext.add_argument("--text", dest="plaintext_text")
    plaintext.add_argument("--file", dest="plaintext_file", type=Path)
    crib.add_argument("--encoding", default="utf-8", help="encoding used by --text")
    crib.add_argument("--apply", type=Path,
                      help="decrypt the same range in another same-hardware version")
    crib.add_argument("--output", type=Path, help="write the recovered target slice")
    crib.add_argument("--force", action="store_true")
    crib.set_defaults(func=command_crib)

    extract = subparsers.add_parser("extract", help="extract the first complete FOT image")
    extract.add_argument("input", type=Path)
    extract.add_argument("output", type=Path)
    extract.add_argument("--force", action="store_true")
    extract.set_defaults(func=command_extract)

    scan = subparsers.add_parser("scan", help="find FOT containers in files or directories")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("--recursive", action="store_true")
    scan.set_defaults(func=command_scan)

    corpus = subparsers.add_parser("corpus", help="summarize and compare a firmware collection")
    corpus.add_argument("paths", nargs="+", type=Path)
    corpus.add_argument("--recursive", action="store_true")
    corpus.set_defaults(func=command_corpus)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except (OSError, ValueError) as error:
        parser.error(str(error))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
