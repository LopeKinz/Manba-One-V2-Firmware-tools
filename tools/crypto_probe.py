#!/usr/bin/env python3
"""Probe common FOT stream-cipher constructions without modifying firmware.

This is a hypothesis eliminator, not a general decryptor. It derives candidate
keys and IVs from public container metadata, decrypts a prefix of one encrypted
section and ranks results by lightweight plaintext indicators.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from fottool import FOTImage, payload_slice, shannon_entropy, xor80


DEFAULT_WORDS = (
    b"USB", b"HID", b"Gamepad", b"Bluetooth", b"EPIC", b"Version",
)


def repeat_to(data: bytes, size: int) -> bytes:
    if not data:
        raise ValueError("cannot extend an empty value")
    return (data * math.ceil(size / len(data)))[:size]


def rc4_crypt(key: bytes, data: bytes) -> bytes:
    """Small RC4 implementation used only to test a legacy-cipher hypothesis."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    output = bytearray()
    i = j = 0
    for value in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        output.append(value ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(output)


def aes_stream(key: bytes, iv: bytes, data: bytes, mode_name: str) -> bytes:
    mode = modes.CTR(iv) if mode_name == "ctr" else modes.OFB(iv)
    decryptor = Cipher(algorithms.AES(key), mode).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def key_section_payload(image: FOTImage) -> bytes:
    positions = image.find_tag("KEY")
    if not positions:
        raise ValueError("KEY section not found")
    start = positions[0]
    if start + 8 > len(image.data):
        raise ValueError("truncated KEY section")
    size = image.u32(start + 4)
    end = start + 8 + size
    if size == 0 or end > len(image.data):
        raise ValueError("invalid KEY section length")
    return image.data[start + 8:end]


def candidate_materials(image: FOTImage) -> dict[str, bytes]:
    hardware = image.hardware_id
    key_info = key_section_payload(image)
    seeds = {
        "hwid": hardware,
        "hwid-rev": hardware[::-1],
        "hwid-xor80": xor80(hardware),
        "key-info": key_info,
        "key-info-rev": key_info[::-1],
        "hwid+key-info": hardware + key_info,
        "key-info+hwid": key_info + hardware,
    }
    result: dict[str, bytes] = {}
    for name, seed in seeds.items():
        result[f"{name}/raw"] = seed
        result[f"{name}/md5"] = hashlib.md5(seed).digest()
        result[f"{name}/sha256"] = hashlib.sha256(seed).digest()
    return result


def arm_vector_offsets(data: bytes, search: int = 0x4000) -> list[int]:
    """Find plausible Cortex-M tables, not isolated random pointer pairs."""
    def code_pointer(value: int) -> bool:
        address = value & ~1
        return bool(value & 1) and (
            address < 0x01000000 or 0x08000000 <= address < 0x09000000
        )

    hits: list[int] = []
    # Eight words cover SP, Reset, NMI, HardFault and four following vectors.
    # Real tables normally contain several code pointers; demanding three of
    # the seven handler slots suppresses chance pairs in random ciphertext.
    for offset in range(0, min(len(data) - 31, search), 4):
        stack = int.from_bytes(data[offset:offset + 4], "little")
        handlers = [
            int.from_bytes(data[offset + index:offset + index + 4], "little")
            for index in range(4, 32, 4)
        ]
        stack_ok = 0x20000000 <= stack < 0x20100000 and stack % 4 == 0
        if stack_ok and code_pointer(handlers[0]) and sum(map(code_pointer, handlers)) >= 3:
            hits.append(offset)
    return hits


@dataclass(frozen=True)
class Result:
    name: str
    entropy: float
    zero_percent: float
    printable_percent: float
    vector_offsets: tuple[int, ...]
    words: tuple[str, ...]

    @property
    def score(self) -> float:
        return 100 * len(self.vector_offsets) + 20 * len(self.words) + 10 * max(0.0, 7.7 - self.entropy)


def assess(name: str, plaintext: bytes, words: tuple[bytes, ...]) -> Result:
    lowered = plaintext.lower()
    found = tuple(word.decode("ascii") for word in words if word.lower() in lowered)
    size = len(plaintext)
    return Result(
        name=name,
        entropy=shannon_entropy(plaintext),
        zero_percent=100 * plaintext.count(0) / size,
        printable_percent=100 * sum(0x20 <= byte <= 0x7E for byte in plaintext) / size,
        vector_offsets=tuple(arm_vector_offsets(plaintext)),
        words=found,
    )


def run_candidates(image: FOTImage, ciphertext: bytes, words: tuple[bytes, ...]) -> list[Result]:
    materials = candidate_materials(image)
    ivs = {
        "zero": bytes(16),
        "hwid": image.hardware_id,
        "hwid-rev": image.hardware_id[::-1],
        "key-info-repeat": repeat_to(key_section_payload(image), 16),
    }
    results: list[Result] = []
    for material_name, material in materials.items():
        results.append(assess(f"rc4/{material_name}", rc4_crypt(material, ciphertext), words))
        results.append(assess(
            f"xor-repeat/{material_name}",
            bytes(value ^ material[i % len(material)] for i, value in enumerate(ciphertext)),
            words,
        ))
        for key_size in (16, 24, 32):
            key = repeat_to(material, key_size)
            for iv_name, iv in ivs.items():
                for mode_name in ("ctr", "ofb"):
                    name = f"aes{key_size * 8}-{mode_name}/{material_name}/iv-{iv_name}"
                    results.append(assess(name, aes_stream(key, iv, ciphertext, mode_name), words))
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--section", choices=("XCOD", "XRES"), default="XCOD")
    parser.add_argument("--offset", type=lambda value: int(value, 0), default=0)
    parser.add_argument("--length", type=lambda value: int(value, 0), default=0x10000)
    parser.add_argument("--top", type=int, default=12)
    parser.add_argument("--word", action="append", default=[], help="additional ASCII marker")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        image = FOTImage.load(args.image)
        absolute, ciphertext = payload_slice(image, args.section, args.offset, args.length)
        extra = tuple(word.encode("ascii") for word in args.word)
        results = run_candidates(image, ciphertext, DEFAULT_WORDS + extra)
    except (OSError, ValueError, UnicodeEncodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    ranked = sorted(results, key=lambda item: (-item.score, item.entropy, item.name))
    print(f"image:       {image.path}")
    print(f"hardware ID: {image.hardware_id.hex()}")
    print(f"KEY info:    {key_section_payload(image).hex()}")
    print(f"range:       {args.section}+0x{args.offset:x} / absolute 0x{absolute:x}, {len(ciphertext)} bytes")
    print(f"candidates:  {len(results)}")
    print("rank score entropy zero% print% vectors words candidate")
    for rank, result in enumerate(ranked[:args.top], 1):
        vectors = ",".join(f"0x{x:x}" for x in result.vector_offsets) or "-"
        words = ",".join(result.words) or "-"
        print(f"{rank:4} {result.score:5.1f} {result.entropy:7.4f} "
              f"{result.zero_percent:5.2f} {result.printable_percent:6.2f} "
              f"{vectors:8} {words:12} {result.name}")
    signal = [item for item in results if item.vector_offsets or item.words]
    print(f"indicator hits: {len(signal)} (random string/vector hits require manual review)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
