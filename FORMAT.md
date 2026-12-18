# IMP Archive Format

This document describes the IMP 1.12 archive layout as implemented and consumed
by this reconstruction. All multi-byte integer fields are little-endian. Bit
streams are packed least-significant bit first inside each byte (the first field
occupies the low bits of the first byte).

## 1. Archive Header

An archive normally begins at offset 0 with a 42-byte header. An optional
executable/self-extracting prefix may precede it; the parser scans the first
32768 bytes for the signature `49 4D 50 0A` (`"IMP\n"`). Offsets inside the
header are relative to the start of the IMP header (the "archive base").

| Offset | Size | Field | Description |
|-------:|-----:|-------|-------------|
| 0  | 4 | `sig` | `0x0A504D49` (`"IMP\n"`) |
| 4  | 4 | `diroffset` | Offset of the first directory block |
| 8  | 4 | `direntries` | Number of directory entries |
| 12 | 4 | `ecoffset` | Offset of error-recovery data, or 0 |
| 16 | 4 | `cmoffset` | Offset of archive comment record, or 0 |
| 20 | 4 | `length` | Total archive length (or stored length field) |
| 24 | 4 | `csize` | Size of the compressed data area before the directory |
| 28 | 2 | `mvsig` | Multi-volume signature/timestamp value |
| 30 | 2 | `disk` | Disk/volume number |
| 32 | 2 | `dirdisk` | Directory volume number |
| 34 | 2 | `cmdisk` | Comment volume number |
| 36 | 2 | `ecdisk` | Error-recovery volume number |
| 38 | 2 | `flags` | `1` multi-volume, `2` last volume, `4` Blowfish |
| 40 | 2 | `crc` | Low 16 bits of CRC-32 of the header with this field zero |

### Checksums

IMP uses the standard ZIP CRC-32 polynomial `0xEDB88320`, initial value
`0xFFFFFFFF`, final XOR `0xFFFFFFFF`.

IMP's stored 16-bit checksums ("CRC16") are simply the low 16 bits of that
CRC-32 computation with the checksum field zeroed.

- Header CRC: CRC16 over the 42-byte header with bytes 40 and 41 set to zero.
- Directory entry CRC: CRC16 over the full directory entry (38-byte header with
  its `entcrc` field zeroed, followed by name, comment, and extra bytes).
- Local header CRC: CRC16 over the 11-byte local header (with `entcrc` zeroed)
  followed by the stored file name.

## 2. Archive Comment

When `cmoffset` is nonzero, the record at `archive_base + cmoffset` is:

| Size | Field |
|-----:|-------|
| 2 | Comment length `n` |
| 2 | CRC16 of the `n` comment bytes |
| `n` | Comment text (typically CR/LF-terminated lines) |

## 3. Data Area and Solid Units

Immediately after the 42-byte header, compressed file data is organized into
one or more solid units. Each unit starts at a directory entry's `fpos` with a
6-byte tag:

```text
"IMPLH\0"   (49 4D 50 4C 48 00)
```

A unit contains one or more compressed blocks, each covering a contiguous chunk
of the unit's uncompressed byte stream. Within a unit, `fpos` points to the
`IMPLH\0` tag; the first block header begins immediately after the tag, and each
subsequent block header begins at the previous block header + that block's
`csize`.

### Uncompressed Unit Stream

The expanded unit is a concatenation of file records. A directory entry's
`unitpos` is the byte offset of its record within the expanded unit. Each record
is:

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 4 | `esize` - uncompressed file size |
| 4 | 2 | `namelen` - stored file name length |
| 6 | 2 | `ver` - file/OS version word (typically `0x205A`) |
| 8 | 2 | `entcrc` - CRC16 of local header + name |
| 10 | 1 | `flags` - `1` directory, `2` E8 short, `4` E8 long |
| 11 | `namelen` | File name bytes (no NUL) |
| ... | `esize` | File data (possibly E8-filtered) |
| ... | 4 | File CRC-32 (little-endian) |

The directory's `esize` and `crc` fields also describe the file's original size
and CRC-32.

## 4. Block Format

Every compressed block begins with a bit-packed header at the beginning of the
block bytes:

| Bits | Field |
|-----:|-------|
| 4 | `method`: 0 store, 1 LZ77, 2 BWT, 3 LZ77/multimedia |
| 1 | `last`: 1 for the final block of the unit |
| 20 | `bsize`: uncompressed block size |
| 20 | `csize`: total block size in bytes, including the header bytes and payload |
| 5 | Method-specific extra bits (methods 1 and 3 only) |

For methods 1 and 3 the extra 5 bits are `level` (2 bits, 0-2) followed by an
`overlap` index (3 bits). On the first block of a unit the decoder skips these
bits; on later blocks they select how much history from the previous block is
made available to the LZ decoder:

- Normal overlaps: 32768, 65536, 73728, 98304, 122880, 147456, 172032, 196608
- Best overlaps (`level == 2`): 32768, 131072, 196608, 262144, 327680, 393216, 458752, 524288

Payload start bit positions:

- Method 0 (store): payload begins at the next byte boundary after the header
  (bit 48, i.e. offset 6); it consists of `bsize` raw bytes.
- Methods 1 and 3 (LZ77): payload begins at bit 50 from the block start.
- Method 2 (BWT): payload begins at bit 45 from the block start.

`csize` covers the 6-byte header/payload prefix through the end of the compressed
payload. The next block starts at `block_start + csize`.

## 5. Method 0 - Store

The block payload is simply `bsize` uncompressed bytes. No compression metadata
is present.

## 6. Methods 1 and 3 - LZ77

The bitstream begins with:

- 2 bits: `num_dist_trees` (1-3; 0 is invalid; >2 enables a split tree for
  length-3 matches)
- 6 bits: `numtrees` (0 selects the fixed Huffman tables; otherwise the number
  of dynamic literal/length + distance tree sets)

### Dynamic Huffman Header

When `numtrees != 0`, each tree set contains code lengths for:

- 288 literal/length codes (`NLLCODES`)
- distance codes: 42 normally, or 42 + 14 + 28 when distance trees are split
- for each distance tree: 42 (`NDCODES`), 14 (`ND2CODES`), and optionally 28
  (`ND3CODES`) codes

The code-length-code lengths themselves are encoded with a 21-entry header in
5-bit slots. Values 0/1 encode runs of skipped zero lengths (shortening the
header); values 2-17 encode code length `value - 1`. The following code-length
stream uses symbols 0-16 as delta lengths (mod 17), 17/18 as zero runs, and
19/20 as delta-zero/repeat runs.

When `numtrees == 0`, fixed lengths are used:

- Literal/length: 0-243 length 8; 244-255 and 257-260 length 9;
  256 length 0 (not transmitted for fixed single-tree blocks); 261-265
  length 10; 266-287 length 11.
- Distance tree 0 (block size <= 8192): codes 0-3 length 4, 4-27 length 5,
  remaining codes unused. For block size > 8192: codes 0-21 length 5,
  22-41 length 6.
- Distance tree 1 (length-2 matches): codes 0-1 length 3, codes 2-13 length 4.

### Token Stream

Literal/length codes:

- `0..255`: literal byte
- `256`: end of tree set / block
- `257..265`: match lengths 2..10
- `266..285`: extended lengths using 5 extra-bit slots and the length base/mask
  tables (lengths 11..258)
- `286` (`LONGMATCHCODE`): length 259..33026 using 15 extra bits
- `287` (`MMCODE`): multimedia filter marker followed by 3 extra bits

Distance codes:

- `0`: reuse previous distance
- `1`: reuse/swap the two previous distances
- `2..5`: distances 1..4
- `6..41`: extended distance base/mask tables with extra bits

Length-2 matches use distance tree 1; longer matches use distance tree 0 (or the
split tree for length 3 when enabled). After decoding, matches copy
byte-by-byte so overlapping copies work.

### E8 Executable Filter

Directory/local entry flags can request inverse x86 `E8` call-target
translation for the file data:

- Flag 2 (`DFLAG_E8SHORT`): 16-bit operands after `0xE8` bytes
- Flag 4 (`DFLAG_E8LONG`): 32-bit operands after `0xE8` bytes

The filter is applied while extracting; the last 2 (short) or 4 (long) bytes of
a file are left unchanged.

Method 3 is the same compressed stream as method 1 plus placement of `MMCODE`
markers and the multimedia delta filter.

## 7. Method 2 - BWT

The bitstream begins with:

- 8 bits: additive byte `rc`
- 3 bits: `numtrees` (1..6)
- one Huffman header per tree covering 258 symbols, using the same dynamic
  Huffman code-length format described above

After the tree headers the stream is aligned to the next absolute byte boundary.
The symbol stream is grouped into windows of 50 symbols; before each window a
unary-coded tree selector chooses one of the trees and moves it to the front of
the tree MTF list. Symbols are decoded with MTF + run-length coding:

- Symbols 0 and 1 encode runs of the current MTF front byte, with a doubling run
  base.
- Symbols 2..256 encode MTF indices 1..255.
- Symbol 257 records the start/primary position of the BWT rotation table.

Decoding produces `exsize + 1` bytes including the BWT start marker. An inverse
BWT reconstruction using occurrence counters builds the original `exsize` bytes
by walking the LF links and adding `rc` to each output byte.

## 8. Directory Blocks

The directory starts at `archive_base + diroffset`. It is a sequence of one or
more directory blocks, each of the form:

```text
"IMPDE\0"   (49 4D 50 44 45 00)
```

followed by the same bit-packed block header layout:

- 4 bits method (`0` store or `1` LZ77)
- 1 bit flag (1)
- 20 bits `exsize` (expanded directory bytes, <= 8192)
- 20 bits `csize` (bytes after the `IMPDE\0` tag, including the 6-byte header)
- methods 1: 5 extra bits, then LZ payload at bit 50 from the header start
- method 0: raw payload starting at the next byte after the 6-byte header

`csize` counts from the end of the 6-byte `IMPDE\0` tag. The next directory block
starts at `block_start + 6 + csize`. Directory blocks are concatenated to form
the directory entry stream.

## 9. Directory Entry Layout

Each directory entry is 38 bytes followed by variable data:

| Offset | Size | Field |
|-------:|-----:|-------|
| 0  | 2 | `ver` - low 12 bits version (max `0x10A`), high nibble OS (`0` DOS, `1` Win16, `2` Win32) |
| 2  | 2 | `disk` |
| 4  | 4 | `fpos` - offset of the solid unit's `IMPLH\0` tag |
| 8  | 2 | `attrib` - DOS attributes |
| 10 | 1 | `commlen` - file comment length (0..78) |
| 11 | 1 | `flags` - `1` directory, `2` E8 short, `4` E8 long |
| 12 | 4 | `unitpos` - offset within the expanded solid unit |
| 16 | 4 | `esize` - uncompressed file size |
| 20 | 4 | `crc` - CRC-32 of original file data |
| 24 | 2 | `extra` - extra field length |
| 26 | 2 | `namelen` - stored name length |
| 28 | 2 | `ctime` - DOS creation time |
| 30 | 2 | `cdate` - DOS creation date |
| 32 | 2 | `mtime` - DOS modification time |
| 34 | 2 | `mdate` - DOS modification date |
| 36 | 2 | `entcrc` - CRC16 of the whole entry with this field zeroed |
| 38 | `namelen` | File name bytes |
| ... | `commlen` | File comment bytes |
| ... | `extra` | Extra field bytes |

DOS date/time words use the standard FAT layout:

- Date: bits 9-15 year - 1980, bits 5-8 month, bits 0-4 day
- Time: bits 11-15 hour, bits 5-10 minute, bits 0-4 second / 2

Directory entries with flag bit 1 are directory markers; they have no data
record in a unit.

## 10. Error-Recovery Area

When `ecoffset` is nonzero, error-recovery data follows the archive data area
at `archive_base + ecoffset`. The field stores the original archive length (the
length before recovery data was appended).

The recovery record layout is:

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 6 | Signature `"IMPEC\0"` |
| 6 | 2 | Reserved (0) |
| 8 | 4 | `groupSectors` - sectors per parity group |
| 12 | 4 | `numSectors` - number of 512-byte archive sectors |
| 16 | `groupSectors * 512` | XOR parity block |
| ... | `numSectors * 2` | CRC16 per archive sector |

The parity block size (`blockSize = groupSectors * 512`) is chosen from the old
archive size: for sizes below about 60 KB a 512-byte block is used; larger
archives select powers of two from 2048 up to 65536 based on `oldSize / 80`,
always rounded to an integer number of 512-byte sectors.

Parity is computed over the archive base bytes (with the archive header already
updated to include `ecoffset` and the new total length):

```text
parity[i % blockSize] ^= archiveByte[i]
```

Each sector is the 512-byte range `[s*512, min((s+1)*512, oldLength))`; its
stored CRC16 is the low 16 bits of the standard CRC-32 over the actual bytes in
that sector.

Repair verifies every sector against its stored CRC16. A damaged sector in a
residue class `sector % groupSectors` can be reconstructed by XORing the parity
bytes with all other good sectors in the same residue class. Sectors in the
same residue class can only be repaired if at most one of them is damaged.
Repair writes the corrected archive to `recover.<extension>` by default.

This reconstruction implements adding, removing, validating, and repairing this
recovery data, including recovery when the 42-byte archive header itself is
damaged.

## 12. Multi-Volume Archives

When the `-v` volume size option is used and the resulting archive exceeds that
size, IMP splits the archive into multiple volume files. The last volume keeps
the normal archive name (for example `a.imp`); earlier volumes use suffixes:

```text
a.i01, a.i02, ... a.i99, a.100, ...
```

The last volume contains the archive header, the tail of the compressed data,
and the directory (and comment/recovery tail if present). Its header has:

- `flags` with `HFLAG_MULTIVOL | HFLAG_LASTVOL` (3)
- `disk` and `dirdisk` set to the last volume index (zero-based)
- `length` equal to the last volume file size
- `csize` equal to the total compressed data size across all volumes
- `diroffset` relative to the start of the last volume file
- a shared nonzero `mvsig` value

Each earlier volume file is:

```text
42-byte IMP volume header + data chunk
```

Its header has the IMP signature, the shared `mvsig`, `disk` equal to its
zero-based volume index, `flags = HFLAG_MULTIVOL` (1), zero directory/length
fields, and a valid header CRC. Its data chunk is up to `volumeSize - 42`
bytes.

The logical single-file archive is reconstructed by concatenating the last
volume header, the data chunks from volumes 0 through N-2 with their 42-byte
headers removed, and the last volume's data bytes from offset 42 through
`diroffset`, followed by the tail from `diroffset` to end of file. Directory
`fpos` values are offsets in this logical archive.

The `j` (join) command reconstructs this logical archive and writes it as a
single-file archive with the same base name in the current directory, clearing
`mvsig`, `disk`, `dirdisk`, and the multi-volume flags and recomputing the
header CRC.

## 13. ZIP Support

For extraction of `.zip` files, IMP also accepts standard PKZIP archives rather
than treating them as IMP. The reconstruction reads the end-of-central-
directory record, central directory entries, and local headers, and supports:

- Method 0 (stored)
- Method 8 (deflate, fixed and dynamic Huffman blocks)
- CRC-32 verification and DOS timestamps
- Entry include/exclude/path/output handling compatible with IMP extraction
- Error reporting for encrypted entries, unsupported methods, and PKZIP
  versions above 2.0

## 14. Blowfish Encryption

Header flag bit 4 (`HFLAG_BLOWFISH`) marks an enciphered archive. The 42-byte
archive header itself remains plaintext so that offsets and flags can be read
before a key is available.

In archives written by this reconstruction, the bytes after the header are
encrypted as one stream using standard Blowfish (16 rounds, 56-byte / 448-bit
maximum key) in CBC mode with an all-zero IV and big-endian 32-bit halves.
The plaintext tail is zero-padded to the next 8-byte boundary; the padding is
stored after the logical end of the archive. The header `length` field keeps the
logical archive length (without padding), while `diroffset`, `csize`,
`cmoffset`, and `ecoffset` remain plaintext offsets into the decrypted stream.
The directory, archive comments, and any error-recovery record are encrypted
along with the compressed data.

For reading, the decryptor also tries ECB and little-endian block variants. If
the directory at `diroffset` is already plaintext (`"IMPDE\0"`), it treats the
archive as using data-only encryption covering bytes 42 through `diroffset`.
After decryption the directory signature (or the archive comment CRC when there
is no directory) is used to verify the key.

Multi-volume archives are encrypted as the logical single-file archive before
splitting, so the volume concatenation described in section 12 still produces
the encrypted stream. Joining preserves the encryption flag and requires the
key; `k -d` clears the flag and writes the decrypted archive.

Command-line operations:

- `-k<key>` supplies a cipher key (up to 56 bytes); bare `-k` prompts for one.
- `a` with `-k` creates an enciphered archive; updating an enciphered archive
  requires its key and re-encrypts the result. Supplying `-k` for an existing
  unenciphered archive prints the ignored-switch notice.
- `l`, `v`, `e`, `t`, `d`, `b`, `c`, and `j` prompt for a key when opening an
  enciphered archive if `-k` was not supplied.
- `k -k<key> archive` enciphers a plain archive.
- `k -d -k<key> archive` deciphers an enciphered archive.
