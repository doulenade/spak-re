# spak-re

Ghidra scripts and reference tooling for reversing **SPAK**, a small LZSS-based
packer used by a handful of Windows droppers. I kept re-deriving the header
layout on every new sample, so this repository collects the format notes, a
standalone dumper, a reference packer for building test blobs, and a Ghidra
script that scans memory for packed payloads and unpacks them.

## Format at a glance

SPAK files start with a 16-byte little-endian header, immediately followed by
an LZSS token stream:

```text
00000000  53 50 41 4b 01 00 10 00  40 00 00 00 33 00 00 00  |SPAK........@...3...|
00000010  01 aa 5c 02 01 0f ...                              |..\.....|
```

| Offset | Size | Field |
| --- | --- | --- |
| `0x00` | 4 | Magic `SPAK` |
| `0x04` | 1 | Version (`1`) |
| `0x05` | 1 | Flags (reserved, must be `0`) |
| `0x06` | 2 | Header size (`16`) |
| `0x08` | 4 | Uncompressed size |
| `0x0c` | 4 | Compressed payload size |
| `0x10` | n | LZSS payload |

The token stream is read LSB-first from a control byte: a `1` bit is followed
by one literal byte, a `0` bit by a two-byte match (`offset` = low 8 bits plus
low nibble of the second byte, `length = (second byte >> 4) + 3`, distance back
from the current output position). Full details, including edge cases, are in
[`formats/spak-format.md`](formats/spak-format.md).

## Install

Python 3.8+ is required for the command-line tools. Nothing outside the
standard library is needed.

```bash
git clone https://github.com/doulenade/spak-re.git
cd spak-re
python3 tools/spak_dump.py --help
```

The reference packer is optional and is only used to generate test blobs:

```bash
cc -O2 -Wall -Wextra -o build/spak_pack c/spak_pack.c
```

For Ghidra, copy `ghidra/spak_unpack.py` into your scripts directory (or add
this repo's `ghidra/` folder to the script manager paths) and run
`spak_unpack.py` from the Script Manager with an output directory argument, or
headless:

```bash
analyzeHeadless /tmp/proj SampleProj -import sample.exe \
  -postScript spak_unpack.py /tmp/unpacked -scriptPath ./ghidra
```

## Usage

Pack a file with the reference packer, then inspect it:

```bash
mkdir -p build
cc -O2 -Wall -Wextra -o build/spak_pack c/spak_pack.c
./build/spak_pack input.bin input.spak
python3 tools/spak_dump.py input.spak --hexdump 64
python3 tools/spak_scan.py suspicious.exe --verify
```

`spak_dump.py` validates the header and payload bounds, decompresses the
stream, prints the header fields and a hexdump of the first bytes, and can
write the unpacked data with `-o`.

`spak_scan.py` walks a raw file or memory dump looking for valid `SPAK`
headers and reports their offsets, sizes, and compression ratio.

Inside Ghidra, `spak_unpack.py` scans loaded memory blocks for the `SPAK`
magic, decodes every plausible candidate, and writes results to the output
directory as `spak_<address>.bin`. It never modifies the program database.

## Layout

```text
c/spak_pack.c          reference packer (SPAK v1, LZSS)
ghidra/spak_unpack.py  GhidraScript that scans memory and unpacks payloads
tools/spak_dump.py     standalone header parser, decoder, and hexdump
tools/spak_scan.py     find SPAK streams in raw files or memory dumps
formats/spak-format.md format specification with offsets and token layout
```

## Limitations

- SPAK v1 only; version 2 headers are rejected rather than guessed at.
- `spak_pack.c` caps the input at 64 MiB because it buffers the whole file.
- LZSS matches never cross the start of the output buffer, so malformed
  streams with out-of-range distances are rejected.

## License

MIT, see [LICENSE](LICENSE).
