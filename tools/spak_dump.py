#!/usr/bin/env python3
"""Parse and unpack SPAK v1 containers.

Header layout (little-endian, 16 bytes):
  0x00 magic "SPAK" | 0x04 version u8 | 0x05 flags u8
  0x06 header_size u16 | 0x08 uncompressed_size u32 | 0x0c compressed_size u32
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"SPAK"
HEADER_STRUCT = struct.Struct("<4sBBHII")
HEADER_SIZE = HEADER_STRUCT.size
VERSION = 1
MIN_MATCH = 3
MAX_MATCH = 18
WINDOW = 4095


class SpakError(Exception):
    """Raised when a SPAK header or token stream is malformed."""


def parse_header(data: bytes, offset: int = 0) -> dict:
    if offset < 0 or offset + HEADER_SIZE > len(data):
        raise SpakError("truncated SPAK header at offset 0x%x" % offset)
    magic, version, flags, header_size, raw_size, comp_size = HEADER_STRUCT.unpack_from(data, offset)
    if magic != MAGIC:
        raise SpakError("bad magic at offset 0x%x: %r" % (offset, magic))
    if version != VERSION:
        raise SpakError("unsupported version %d (expected %d)" % (version, VERSION))
    if flags != 0:
        raise SpakError("unsupported flags 0x%x (reserved)" % flags)
    if header_size != HEADER_SIZE:
        raise SpakError("unexpected header size %d (expected %d)" % (header_size, HEADER_SIZE))
    payload_start = offset + header_size
    payload_end = payload_start + comp_size
    if payload_end > len(data):
        raise SpakError(
            "compressed payload runs past end of file: 0x%x + 0x%x > 0x%x"
            % (payload_start, comp_size, len(data))
        )
    return {
        "offset": offset,
        "version": version,
        "flags": flags,
        "header_size": header_size,
        "uncompressed_size": raw_size,
        "compressed_size": comp_size,
        "payload_start": payload_start,
        "payload_end": payload_end,
    }


def decompress(payload: bytes, expected_size: int) -> bytes:
    out = bytearray()
    pos = 0
    n = len(payload)
    while len(out) < expected_size:
        if pos >= n:
            raise SpakError("token stream ended early at output offset 0x%x" % len(out))
        ctrl = payload[pos]
        pos += 1
        for bit in range(8):
            if len(out) >= expected_size:
                break
            if ctrl & (1 << bit):
                if pos >= n:
                    raise SpakError("truncated literal at output offset 0x%x" % len(out))
                out.append(payload[pos])
                pos += 1
            else:
                if pos + 1 >= n:
                    raise SpakError("truncated match token at output offset 0x%x" % len(out))
                low = payload[pos]
                high = payload[pos + 1]
                pos += 2
                distance = low | ((high & 0x0f) << 8)
                length = (high >> 4) + MIN_MATCH
                if distance == 0 or distance > len(out):
                    raise SpakError(
                        "bad match distance %d at output offset 0x%x" % (distance, len(out))
                    )
                if length > MAX_MATCH:
                    raise SpakError("bad match length %d" % length)
                if len(out) + length > expected_size:
                    raise SpakError(
                        "match overruns declared size at output offset 0x%x" % len(out)
                    )
                start = len(out) - distance
                for i in range(length):
                    out.append(out[start + i])
    return bytes(out)


def hexdump(data: bytes, limit: int = 64) -> str:
    shown = data[:limit]
    lines = []
    for off in range(0, len(shown), 16):
        chunk = shown[off : off + 16]
        hexpart = " ".join("%02x" % b for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("%08x  %-47s  |%s|" % (off, hexpart, asciipart))
    if len(data) > limit:
        lines.append("... %d more bytes" % (len(data) - limit))
    return "\n".join(lines)


def unpack(data: bytes, offset: int = 0) -> tuple[dict, bytes]:
    header = parse_header(data, offset)
    payload = data[header["payload_start"] : header["payload_end"]]
    raw = decompress(payload, header["uncompressed_size"])
    return header, raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse and unpack a SPAK v1 file.")
    parser.add_argument("input", type=Path, help="path to a SPAK container")
    parser.add_argument("-o", "--output", type=Path, help="write unpacked bytes here")
    parser.add_argument("--hexdump", type=int, default=64, metavar="N",
                        help="show at most N unpacked bytes as hex (default: 64)")
    parser.add_argument("--json", action="store_true", help="emit a JSON summary")
    args = parser.parse_args(argv)

    try:
        data = args.input.read_bytes()
        header, raw = unpack(data)
    except (OSError, SpakError) as exc:
        print("spak_dump: %s" % exc, file=sys.stderr)
        return 1

    if args.output:
        args.output.write_bytes(raw)

    if args.json:
        import json

        print(json.dumps({**header, "unpacked_size": len(raw)}, sort_keys=True))
    else:
        print("magic     SPAK")
        print("version   %d" % header["version"])
        print("flags     0x%x" % header["flags"])
        print("header    %d bytes at 0x%x" % (header["header_size"], header["offset"]))
        print("packed    %d bytes at 0x%x" % (header["compressed_size"], header["payload_start"]))
        print("unpacked  %d bytes" % header["uncompressed_size"])
        if args.hexdump > 0:
            print()
            print(hexdump(raw, args.hexdump))
    return 0


if __name__ == "__main__":
    sys.exit(main())
