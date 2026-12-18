# Security and robustness

`peview` and `pdbview` are designed to parse arbitrary, possibly malicious
files and byte buffers without memory-safety violations, crashes, hangs, or
unbounded allocation caused by declared sizes.

## Threat model

Assume the input bytes, path string (for PDB file APIs), and any file metadata
are attacker-controlled. The caller-facing contract is:

- Invalid input never causes undefined behavior, an out-of-bounds read, or an
  exception from parsing logic. `peview` returns invalid/empty/`nullptr`
  values (`valid() == false`); `pdbview` returns an `Error` value.
- Valid-looking but inconsistent sizes/counts are rejected or capped before
  any out-of-bounds read.
- Recursive structures (PDB field lists and type-name chains, enum underlying
  types) are depth-bounded and/or cycle-checked.
- No raw pointer aliasing or unaligned typed loads over input bytes. Typed
  pointers returned by `peview` require full range and alignment checks over
  model-owned storage.

Not in scope for v0.1: authenticode/signature verification, side-channel
hardening, or defending against another thread mutating `pdbview`'s non-owning
parse buffers. `peview` copies input bytes into its immutable model at
construction, so caller buffers may be freed immediately; `PdbView::parse`
borrows the caller's buffer, which must stay alive and immutable while the
view is used (or use owning `PdbFile`/`Pe::PeView` views).

## Implemented defenses

### Common

- `ByteReader` performs all multi-byte reads byte-by-byte, so there are no
  alignment assumptions or casts from `std::byte*` to wider integer types.
- `contains(offset, length)` avoids addition overflow:
  `offset <= size && length <= size - offset`.
- PDB file reading checks path status/existence/directory and uses
  `std::error_code` overloads instead of throwing filesystem calls. It rejects
  non-regular or unreadable inputs and size-overflow conditions.

### PE (`peview`)

- **Model ownership:** construction copies the input into a model-owned
  `std::vector` and catches allocation failures, returning an invalid view.
  Accessors only return pointers with range and `alignof(T)` validated over
  that storage; `void` accesses require one mapped byte and alignment 1.
- **Header validation:** DOS magic, non-negative `e_lfanew`, `PE\0\0`
  signature, optional-header minimum standard size (96 bytes PE32 / 112 bytes
  PE32+) and file containment, optional-header magic match for the requested
  architecture, and section table containment (64-bit count product).
- **RVA mapping:** all additions are performed in 64-bit; header and section
  ranges are checked against both section raw size and image size; ranges
  never cross section raw data. `VirtualSize` is enforced when non-zero.
  Module views map RVA directly to image offsets with bounds checks.
- **Directory descriptors:** `directory<DirType>()` validates non-zero
  address/size, full `sizeof(Type)` mapping, alignment, and caps the reported
  descriptor size to bytes available in the mapped region.
- **String reads:** all C-string and import-by-name scans require a NUL
  terminator within at most 4096 bytes of the mapped region.
- **Exports:** function/name/ordinal tables are validated against mapped bytes
  and element widths; declared counts are capped at 1,048,576 and table
  mapping checks overflow/alignment; name-to-function mapping catches
  allocation failure and marks the view invalid; lookup requires a valid
  NUL-terminated name and guards ordinal underflow/bounds; forwarders require
  the function RVA to lie inside the declared export directory.
- **Imports / delayed imports:** descriptor iteration is capped at 4096
  descriptors and the mapped directory size. Thunk tables are bounded to
  65,536 entries, use the correct 4/8-byte width per architecture, and stop at
  zero/unreadable entries. Import names/hints are validated as a contiguous
  aligned `ImageImportByName` with a bounded path to a NUL terminator.
  Delayed-import VA fields are converted with image-base bounds checks.
- **Bound imports:** directory range is the mapped directory bytes; forwarder
  counts are capped at 4096 and available bytes; descriptor advancement and
  name offsets are checked for overflow and containment; name scans are capped
  at 4096 bytes; `empty()` no longer recurses or indexes past the table.
- **Relocations:** block headers and entries are checked for alignment,
  minimum size (8 bytes), even entry count, `SizeOfBlock` multiple of 4,
  non-zero page, and containment within the directory; entry access is
  bounded by the block's count.
- **Exceptions:** runtime-function entries are bounded by the mapped
  exception directory size and iteration stops at a zero `BeginAddress`.
- **TLS:** directory bytes must cover the 24-byte PE32 / 40-byte PE32+ layout;
  callback array pointer is converted from VA with overflow checks; callback
  slots use 4-byte (PE32) or 8-byte (PE32+) reads, are capped at 1024, and
  stop at zero or unmapped slots.
- **Debug / CodeView:** debug entries require the 28-byte directory layout and
  are capped at 65,536 entries; CodeView payload location and `SizeOfData` are
  bounds-checked, the `RSDS`/`NB10` fixed layouts and NUL-terminated name are
  validated, and the record is copied into model-owned storage before being
  returned as a typed pointer.

### PDB (`pdbview`)

- MSF pre-validation before `RawFile` construction: magic, block size
  (power of two from 512 to 65536), valid free block map index (1 or 2), directory size
  limit `block_size * (block_size / 4)`, block map address/file containment,
  block count vs. file size, directory size vs. file size, entire block map
  containment, directory block indices, directory truncation, stream count,
  stream size table truncation, stream sizes vs. file size, stream block list
  containment, and every block index vs. block count.
- `PDB::ValidateFile` is also run on the `RawFile`.
- Info/DBI/TPI/module/symbol streams are decoded with `ByteReader` and
  bounds-checked at every step; all substream offsets/sizes are checked with
  overflow-safe comparisons. Hash tables require valid signature/version and
  record-size alignment.
- TPI header checks version, header size, index range, and that the number of
  parsed records exactly matches `last_index - first_index`.
- Symbol records: lengths, names, and minimum payload sizes are validated;
  padding is bounded; module symbols must advance and stay within the declared
  `symbol_size`.
- Type records: aggregate/field-list/enum layouts are checked field by field;
  field-list continuation uses a visited-set cycle check and recursion depth
  limit; type-name and enum-underlying recursion are depth-limited to 16.
  Numeric leaves validate kind width, variable-length fields, and bounds.
- Fast-link PDBs are rejected early (`fast_link_unsupported`), avoiding
  unsupported stream access.

## Resource-use limits

| Context | Limit |
| --- | --- |
| String scan (`peview`) | 4096 bytes |
| PE import / delay-import descriptors | 4096 descriptors (also bounded by mapped directory size) |
| PE import / delay-import thunk table | 65,536 entries per module table |
| PE bound-import forwarders | 4096 per module (also bounded by mapped directory size) |
| PE export functions / names | 1,048,576 each |
| PE debug directory entries | 65,536 |
| PE TLS callbacks | 1024 |
| PE exception runtime functions | bounded by mapped directory size (12 bytes each) |
| PDB type-name / enum-underlying recursion | depth 16 |
| Fuzzer input caps | PE: 1 MiB, PDB: 8 MiB |

These limits are intentionally generous for real binaries; hitting one causes
safe truncation/invalid sentinel results rather than memory unsafety (see
`api.md` for exact view semantics).

## Fuzzing

`fuzz/fuzz_pe.cpp` and `fuzz/fuzz_pdb.cpp` parse arbitrary input and call
every public accessor. `fuzz_pe` exercises PE32/PE32+ file and module views,
native aliases, headers/classification, every directory family, and search
helpers with per-loop safety caps so malformed inputs cannot slow the fuzzer
indefinitely. Fuzzers are built with Clang libFuzzer + ASan + UBSan when
`PEPDB_BUILD_FUZZERS=ON`:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DPEPDB_BUILD_TESTS=OFF -DPEPDB_BUILD_FUZZERS=ON
cmake --build build-fuzz
./build-fuzz/bin/fuzz_pe  -max_total_time=60
./build-fuzz/bin/fuzz_pdb -max_total_time=60
```

CI runs a short fuzzing smoke job. For longer campaigns, pass a corpus
directory containing real PE/PDB samples.

## Reporting

If you find a crash, hang, or memory-safety issue on a crafted file, please
report it privately to the project maintainers (or open a security advisory)
with the input sample and a short description. Do not include confidential
binary data you are not permitted to share.
