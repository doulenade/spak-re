# Ghidra script: scan loaded memory blocks for SPAK v1 payloads and unpack them.
# @category: Reverse Engineering
# @runtime Jython
#
# Usage: run from the Script Manager with an output directory, or headless:
#   analyzeHeadless <proj> <name> -import <file> -postScript spak_unpack.py <outdir>

import os
import struct

from ghidra.program.model.address import Address

MAGIC = b"SPAK"
HEADER = struct.Struct("<4sBBHII")
HEADER_SIZE = HEADER.size
MIN_MATCH = 3
MAX_MATCH = 18
MAX_OUTPUT = 64 * 1024 * 1024
CHUNK = 1024 * 1024


def decompress(payload, expected_size):
    out = bytearray()
    pos = 0
    n = len(payload)
    while len(out) < expected_size:
        if pos >= n:
            raise ValueError("token stream ended early at 0x%x" % len(out))
        ctrl = payload[pos]
        pos += 1
        for bit in range(8):
            if len(out) >= expected_size:
                break
            if ctrl & (1 << bit):
                if pos >= n:
                    raise ValueError("truncated literal at 0x%x" % len(out))
                out.append(payload[pos])
                pos += 1
            else:
                if pos + 1 >= n:
                    raise ValueError("truncated match at 0x%x" % len(out))
                low = payload[pos]
                high = payload[pos + 1]
                pos += 2
                distance = low | ((high & 0x0f) << 8)
                length = (high >> 4) + MIN_MATCH
                if distance == 0 or distance > len(out):
                    raise ValueError("bad match distance %d at 0x%x" % (distance, len(out)))
                if length > MAX_MATCH or len(out) + length > expected_size:
                    raise ValueError("bad match length %d at 0x%x" % (length, len(out)))
                start = len(out) - distance
                for _ in range(length):
                    out.append(out[start])
                    start += 1
    return bytes(out)


def try_unpack(buf, off):
    if off + HEADER_SIZE > len(buf):
        return None
    magic, version, flags, header_size, raw_size, comp_size = HEADER.unpack_from(buf, off)
    if magic != MAGIC or version != 1 or flags != 0 or header_size != HEADER_SIZE:
        return None
    if raw_size > MAX_OUTPUT:
        return None
    payload_start = off + header_size
    payload_end = payload_start + comp_size
    if payload_end > len(buf):
        return None
    try:
        return decompress(bytes(buf[payload_start:payload_end]), raw_size), raw_size, comp_size
    except (ValueError, IndexError):
        return None


def scan_block(block, out_dir):
    start = block.getStart()
    size = block.getSize()
    found = 0
    offset = 0
    tail = b""
    while offset < size:
        want = min(CHUNK, size - offset)
        try:
            chunk = bytes(block.getBytes(start.add(offset), want))
        except Exception:
            break
        buf = tail + chunk
        base_addr = start.add(offset - len(tail))
        search = 0
        while True:
            idx = buf.find(MAGIC, search)
            if idx < 0:
                break
            result = try_unpack(buf, idx)
            if result is not None:
                raw, raw_size, comp_size = result
                hit = base_addr.add(idx)
                name = "spak_%s.bin" % hit.toString().replace(":", "_").replace("0x", "")
                out_path = os.path.join(out_dir, name)
                with open(out_path, "wb") as fh:
                    fh.write(raw)
                println("SPAK at %s: packed=%d unpacked=%d -> %s"
                        % (hit, comp_size, raw_size, out_path))
                found += 1
                search = idx + HEADER_SIZE
            else:
                search = idx + 1
        tail = buf[-HEADER_SIZE:]
        offset += want
    return found


def main():
    args = getScriptArgs()
    if len(args) < 1:
        out_dir = askDirectory("SPAK output directory", "Choose")
        if out_dir is None:
            println("spak_unpack: no output directory selected")
            return
        out_dir = out_dir.getAbsolutePath()
    else:
        out_dir = args[0]
    if not os.path.isdir(out_dir):
        println("spak_unpack: output directory does not exist: %s" % out_dir)
        return

    blocks = currentProgram.getMemory().getBlocks()
    total = 0
    for block in blocks:
        if block.isInitialized():
            total += scan_block(block, out_dir)
    println("spak_unpack: %d payload(s) unpacked" % total)


if __name__ == "__main__":
    main()
