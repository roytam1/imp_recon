# IMP 1.12 Archiver Reconstruction

A C89 reconstruction of the IMP 1.12 command-line archiver (Technelysium Pty Ltd).
The implementation is contained in a single source file, `imp.c`, and builds with
both GCC/MinGW and Microsoft Visual C++ 6.

## Files

- `imp.c` - complete archiver implementation
- `Makefile` - MinGW/GCC build
- `build_msvc6.bat` - MSVC 6 build helper
- `FORMAT.md` - description of the IMP archive and compression formats
- `orig/` - original binaries, disassembly, decompiled source, and `unimp` extractor source

## Building

### GCC / MinGW

Add `C:\msys64\mingw64\bin` to `PATH`, then:

```sh
mingw32-make
```

or directly:

```sh
gcc -std=c89 -O2 -o imp.exe imp.c
```

### Visual C++ 6

```bat
build_msvc6.bat
```

or from a VC98 environment:

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT"
cl /nologo /TC /W3 /Feimp.exe imp.c
```

The source compiles as C89 (ANSI C) with the Microsoft C runtime and MinGW CRT.

## Usage

```text
imp [command] [-<switches>] <archive name> [@listfile] <files...>
```

Commands:

| Command | Action |
|---------|--------|
| `a` | Add files |
| `b` | Rebuild archive |
| `c` | Comment archive and/or files |
| `d` | Delete files |
| `e` | Extract files |
| `f` | Freshen files (update existing, do not add new) |
| `j` | Join multi-volume archive |
| `k` | Encipher/decipher archive (`-d` to decipher) |
| `l` | List archive contents |
| `r` | Error recovery data commands |
| `t` | Test archive |
| `u` | Update archive (add new and replace newer existing files) |
| `v` | List archive contents verbosely |

Common switches include:

```text
-0                 Store without compression
-1                 LZ77 algorithm (default)
-2                 BWT algorithm
-m1 / -m2 / -m3    Compression level (LZ77)
-mm                Multimedia filter (method 3)
-pl / -pf / -p-    Store relative / full / no paths
-pt<path>          Truncate a path prefix
-r / -rw           Recurse subdirectories / for wildcards only
-y                 Answer Yes to prompts
-n                 New files only
-q                 Query on each file
-g                 No progress output
-o<path>           Output path for extraction
-x<pattern>        Exclude pattern (or -x@<listfile>)
-i<file>           Archive comment from file
-idelete           Delete archive comment
-ts                Set archive timestamp to newest file
-t[YYMMDDHHMMSS]   Include files on or after date/time
-tb[YYMMDDHHMMSS]  Include files before date/time
-u<size>           Compression block size in KB
-s[size]           Solid unit size for add/update
-s[n/e/d/s][r]     Sort list by name/extension/date/size (r reverses)
-l<file>           Write matching file names to a list file
-w<dir> / -wu      Working directory options
-c[u/a]            Comment new / updated / all files
-d                 Delete source files after adding; decipher archive (with k); delete recovery data
-e                 Add error recovery information
-f                 Freshen existing files on extraction
-b<0/1>            Clear or set archive bit on extracted files
-k<key>            Cipher key (up to 56 bytes; bare -k prompts)
-k-                Clear cipher key
```

### Examples

```sh
imp a -y -pl archive.imp file1.txt file2.bin
imp a -y -2 -s1 archive.imp *.txt
imp l -y archive.imp
imp v -y archive.imp
imp e -y -ooutput\ archive.imp
imp t -y archive.imp
imp d -y archive.imp oldfile.txt
imp u -y archive.imp changed.txt newfile.txt
imp c -y -icomment.txt archive.imp
imp a -y -ksecret archive.imp file1.txt file2.bin
imp k -y -knewkey archive.imp
imp k -y -d -ksecret archive.imp
imp e -y -ksecret -ooutput\ archive.imp
```

## Compatibility

Unencrypted archives created by this program are readable, testable, and
extractable by the original IMP 1.12 program and by the supplied `unimp`
extractor. Archives created by the original program can be listed, tested, and
extracted by this program, including:

- Method 0 (store), method 1 (LZ77), method 2 (BWT), and method 3 (LZ77 with
  multimedia marker support)
- Solid units, multiple blocks per unit, and multiple units per archive
- Multi-volume archives (creation, listing, extraction, testing) and `j` join
- E8 executable filter detection, encoding, and decoding
- Archive and per-file comments
- CRC verification and damaged-archive error handling
- Error recovery data: adding, removing, parity checks, and damaged-sector/header repair
- ZIP extraction (store and deflate compression methods)
- Blowfish encryption and decryption: `-k<key>` on new archives, `k` to
  encipher or `k -d` to decipher, transparent key prompting/decryption for
  listing, testing, and extraction, plus enciphered multi-volume joins

Limitations of this reconstruction:

- Enciphered archives are rejected by the original IMP 1.12 binary with Error
  #55 (cipher support was removed after IMP 1.0). This reconstruction writes and
  reads Blowfish-enciphered archives and can decipher them back to plain
  archives accepted by the original program.
- Error-recovery operations (`r`) cannot be applied directly to an enciphered
  archive; decipher it first. Recovery data can be added while creating an
  encrypted archive with `a -e -k<key>`.
- Compression is performed with valid interoperable encoders (LZ77 fixed-Huffman
  and a simple BWT/MTF/Huffman encoder), so output is not guaranteed to be
  byte-for-byte identical to the original compressor.
- The progress display (`-g` is accepted, but progress output is not drawn) is
  simplified.

See `FORMAT.md` for the archive layout and bitstream formats.
