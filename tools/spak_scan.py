#!/usr/bin/env python3
"""Scan raw files or memory dumps for embedded SPAK v1 containers."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from spak_dump import MAGIC, SpakError, decompress, parse_header

BANNER = "offset      packed   unpacked  ratio   payload    status"


def scan(data: bytes, verify: bool = False) -> list[dict]:
    hits: list[dict] = []
    search = 0
    while True:
        idx = data.find(MAGIC, search)
        if idx < 0:
            break
        search = idx + 1
        try:
            header = parse_header(data, idx)
        except SpakError:
            continue
        entry = {
            "offset": idx,
            "compressed_size": header["compressed_size"],
            "uncompressed_size": header["uncompressed_size"],
            "payload_start": header["payload_start"],
            "status": "header-only",
        }
        if verify:
            try:
                payload = data[header["payload_start"] : header["payload_end"]]
                raw = decompress(payload, header["uncompressed_size"])
                entry["status"] = "verified (%d bytes)" % len(raw)
            except SpakError as exc:
                entry["status"] = "invalid: %s" % exc
        hits.append(entry)
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find embedded SPAK v1 containers in a file.")
    parser.add_argument("input", type=Path, help="raw file or memory dump to scan")
    parser.add_argument("--verify", action="store_true",
                        help="decompress every candidate to confirm the token stream")
    args = parser.parse_args(argv)

    try:
        data = args.input.read_bytes()
    except OSError as exc:
        print("spak_scan: %s" % exc, file=sys.stderr)
        return 1

    hits = scan(data, verify=args.verify)
    if not hits:
        print("spak_scan: no valid SPAK headers found")
        return 1

    print(BANNER)
    for hit in hits:
        packed = hit["compressed_size"]
        unpacked = hit["uncompressed_size"]
        ratio = (packed / unpacked) if unpacked else 0.0
        print("%-10s %8d %9d  %5.2f   0x%-8x %s" % (
            "0x%x" % hit["offset"],
            packed,
            unpacked,
            ratio,
            hit["payload_start"],
            hit["status"],
        ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
