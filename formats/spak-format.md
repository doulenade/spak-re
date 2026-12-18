# SPAK v1 container format

SPAK is a little-endian container with a fixed 16-byte header followed by an
LZSS token stream. Fields are contiguous; there is no alignment padding and no
footer or checksum.

## Header

```text
00000000  53 50 41 4b 01 00 10 00  40 00 00 00 33 00 00 00  |SPAK........@...3...|
           ^^^^^^^^^^^ ^^ ^^ ^^^^^  ^^^^^^^^^^^ ^^^^^^^^^^^
           magic       |  |  hdr_sz raw_size    comp_size
                       |  flags (reserved, 0)
                       version (1)
```

| Offset | Size | Type | Meaning |
| --- | --- | --- | --- |
| `0x00` | 4 | bytes | Magic `53 50 41 4b` (`SPAK`) |
| `0x04` | 1 | u8 | Version, currently `1` |
| `0x05` | 1 | u8 | Flags, reserved and must be `0` |
| `0x06` | 2 | u16 | Header size, always `0x10` |
| `0x08` | 4 | u32 | Uncompressed size in bytes |
| `0x0c` | 4 | u32 | Compressed payload size in bytes |
| `0x10` | n | bytes | Token stream of length `compressed_size` |

A decoder must reject files whose magic, version, flags, or header size do not
match the table above. The payload must fit inside the file:
`0x10 + compressed_size <= file_size`.

## Token stream

The stream is a sequence of groups. Each group starts with a control byte
whose bits are consumed **LSB-first** (`bit 0` through `bit 7`). For each bit
set in the control byte, one literal byte follows in the stream. For each bit
clear, a two-byte match follows. Decoding stops as soon as the output reaches
`uncompressed_size`; unused bits in the final control byte are ignored.

### Literal

```text
bit = 1  ->  next stream byte is copied verbatim to the output
```

### Match

```text
bit = 0  ->  low   = next byte
             high  = next byte
             distance = low | ((high & 0x0f) << 8)   # 1..4095
             length   = (high >> 4) + 3              # 3..18
```

Copy `length` bytes from `output[len(output) - distance]`, one byte at a time
so overlapping matches behave like LZ77 (repeating a short pattern). A match
with `distance == 0`, `distance > len(output)`, or one that would push the
output past `uncompressed_size` is malformed.

```text
00000010  05 48 65 6c 6c 6f 03 00  05 00 ...   ->  "HelloHello..." literals + match
```

## Reference implementation notes

- `c/spak_pack.c` builds greedy matches of length 3..18 using a 3-byte hash
  chain capped at 256 candidates within the 4095-byte window.
- `tools/spak_dump.py` performs strict validation and raises on truncation or
  out-of-range back-references.
- `ghidra/spak_unpack.py` scans each initialized memory block in 1 MiB chunks
  with a 16-byte overlap so a header split across a chunk boundary is still
  found.
