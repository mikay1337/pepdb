# Design notes

## Goals

1. **Two independent libraries.** `peview` and `pdbview` share only small
   internal helpers under `src/common/`. Consumer targets are
   `peview::peview` and `pdbview::pdbview`; linking one does not pull in the
   other.
2. **Safe parsing of untrusted bytes.** All input is treated as hostile:
   file offsets, section tables, directory sizes, stream counts, record
   lengths, and type indices are validated before access. The parsers never
   rely on unaligned typed loads/casts over caller bytes, signed overflow, or
   out-of-bounds spans.
3. **No exceptions for expected failures.** `peview` uses sentinel results
   (`valid()`, `nullptr`, empty iteration) and `noexcept` constructors and
   accessors; allocation failures during PE model construction are caught and
   produce an invalid view. `pdbview` uses `std::expected<T, Error>` values.
4. **Clean public headers.** `<peview/pe.hpp>` (and its forwarding header
   `<peview/peview.hpp>`) and `<pdbview/pdbview.hpp>` include only standard
   library headers. They expose no platform headers, no vendored `raw_pdb`
   types, and no global macros beyond the per-library export macros
   (`PEVIEW_API`, `PDBVIEW_API`). The export macros only have effect when a
   shared build defines the corresponding `*_SHARED`/`*_BUILDING` target
   definitions.

## Module layout

```text
include/peview/pe.hpp          public peview API (Pe namespace)
include/peview/peview.hpp      forwarding header for pe.hpp
include/pdbview/pdbview.hpp    public pdbview API
src/common/byte_reader.hpp     bounds-checked little-endian reader
src/common/file_io.{hpp,cpp}   filesystem-safe file reading (pdbview)
src/peview/peview.cpp          PE model, mapping, and detail helpers
src/pdbview/pdbview.cpp        PDB parser implementation
third_party/raw_pdb/           pinned BSD-2-Clause raw_pdb sources
tests/                         dependency-free unit tests
fuzz/                          libFuzzer targets
examples/basic/                installed-package consumer example
```

`file_io.cpp` is compiled privately into `pdbview`, while both libraries use
the header-only `ByteReader`.

## Ownership and pimpl

### `peview`

The public API provides `Pe::PeView<arch, itype>` /
`Pe::PeHeaders<arch>`, and each object holds a
`std::shared_ptr<const detail::Model>`. The model is defined only in
`src/peview/peview.cpp`; callers of the public header instantiate templates
that call exported `Pe::detail::*` functions. Copies of a view are cheap,
immutable, and share the model. The model stores:

- an owned copy of the input image bytes;
- resolved architecture, template image type, and validation state;
- copied DOS/COFF/optional headers and section table;
- parsed TLS callback array/RVAs and a copied CodeView debug record blob.

Because the model owns the image copy, the caller's input buffer can be
released immediately after constructing the view. Returned pointers/strings
point into model storage and remain valid while the view or any copy sharing
the model is alive.

`PeHeaders<arch>` owns its own model when constructed from bytes, and `PeView`
shares its model with the `PeHeaders` returned by `headers()`. The model is not
exposed in the public header; only forward declarations and internal detail
function declarations appear.

### `pdbview`

`PdbView` holds `std::shared_ptr<const Impl>`, where `Impl` wraps `raw_pdb`
privately. `PdbFile` keeps a `std::shared_ptr<const std::vector<std::byte>>`
plus a view borrowing that storage. `open(path)` reads the file once into
owned storage; `from_bytes(span)` copies caller bytes. Copying an owning file
shares both storage and view safely; the view's `Impl::data` span points into
the shared vector's buffer, which is stable because the vector is `const` and
never modified after construction.

## PE parser

`detail::createModel` copies the input and validates the DOS header, NT
signature, COFF header, optional header, and section table. Accepted layouts
are PE32 (`0x10B`) with an X32 view and PE32+ (`0x20B`) with an X64 view; a
mismatch yields an invalid view. Invalid `e_lfanew`, truncated headers,
unknown/mismatched optional-header magic, and section tables outside the image
are rejected up front. Optional-header data directories are read up to the
minimum of `NumberOfRvaAndSizes`, 16, and the entries actually present in the
optional header; absent entries are zero.

Mapping is centralized in two checked operations:

- **File views:** RVAs below `SizeOfHeaders` map directly to image offsets
  bounded by both `SizeOfHeaders` and image size. Otherwise the first section
  whose virtual span contains the RVA is selected (`VirtualSize` when non-zero
  is enforced), the offset must lie inside `SizeOfRawData` and the image, and
  the mapped range may not cross section raw data.
- **Module views:** an RVA is an offset directly into the copied image.

`mapRva`/`mapOffset` also check `alignof(T)` before returning a typed pointer;
`byRva<void>`/`byOffset<void>` use size 1/alignment 1. RVA arithmetic is done
in 64-bit before narrowing. String scans are capped at 4096 bytes and require
a NUL terminator.

Directory views are value classes holding references to their parent
`PeView`. They decode descriptors and tables lazily but never dereference
unvalidated storage:

- **Imports / delayed imports** iterate descriptors bounded by the mapped
  directory size; an all-zero/invalid descriptor terminates iteration.
  Thunks use the architecture's 4-byte (PE32) or 8-byte (PE32+) width, are
  capped at 65,536 entries, and stop at a zero/invalid entry. Delayed import
  fields are interpreted as RVAs when `Attributes & 1` is set, otherwise VAs
  are converted through `ImageBase` with overflow checks.
- **Bound imports** bound the directory by mapped bytes, compute the next
  descriptor after each module's forwarder references with overflow-safe
  checks, cap forwarder counts at 4096 and available bytes, and resolve names
  as offsets within the directory.
- **Exports** validate address/name/ordinal tables against mapped bytes,
  cap table counts at 1,048,576, map names to function indices once (catching
  allocation failure and marking the view invalid), classify forwarders by
  checking whether the function RVA lies inside the declared export directory,
  and perform bounded binary search for name lookup.
- **Relocations** validate each block's alignment, minimum header size,
  `SizeOfBlock` multiple of 4, non-zero page, and containment within the
  directory, and iterate entries strictly inside the block.
- **Exceptions** decode `RuntimeFunction` entries of the directory bounded by
  mapped size; iteration stops at a zero/invalid `BeginAddress`.
- **TLS** parses the 24-byte PE32 or 40-byte PE32+ directory up front, reads
  callback slot VAs with the matching 4/8-byte width (up to 1024, terminating
  at zero/unmapped), converts them to RVAs via `ImageBase`, and stores
  model-owned callback arrays with a trailing null.
- **Debug** validates 28-byte directory entries and scans CodeView entries for
  `RSDS`/`NB10` payloads (file pointer for file views with RVA fallback;
  `AddressOfRawData` for module views), requiring a NUL terminator inside the
  declared payload size, and copies the first recognized record into the
  model.

The adapted API also fixes several reference-code hazards: `entryPoint()`
returns the RVA instead of a host pointer; `directory<DirType>()` validates
alignment, bounds, and caps the reported size; typed directory mapping and
`byRva`/`byOffset` require alignment; `BoundImports::empty()` no longer
recurses or indexes out of bounds; `DelayedImports` handles RVA vs VA fields;
`Exports::find` guards underflow/bounds and malformed names; relocation type
mapping is corrected; and TLS callback slot widths match PE32 vs PE32+.

## PDB parser

### raw_pdb isolation

`pdbview.cpp` includes `raw_pdb` headers privately and compiles the pinned
`raw_pdb` `.cpp` files directly into the `pdbview` target with warnings
suppressed. `RawFile` is created from the caller's bytes only after `pdbview` has
validated the MSF 7.00 superblock, block size, block count, block map,
directory block list, directory size, stream count, stream size table, and
stream block lists itself. `RawFile` is used only privately to validate the
container and copy stream data (`CoalescedMSFStream`) and is never exposed.

Streams are copied through `CoalescedMSFStream` into owned `std::vector<std::byte>`
before parsing, avoiding lifetime hazards with raw_pdb's contiguous
zero-copy fast path.

### Eager container parsing

`PdbView::parse` (`Impl::initialize`) validates and loads:

- MSF container metadata (our own strict walk, then `PDB::ValidateFile`).
- Info stream: version, signature, age, GUID, named-stream map, feature codes
  (with bounds-checked skipping of hash tables/bitvectors). Fast-link PDBs
  are rejected immediately.
- DBI stream: header/version, substream bounds, module info stream, image
  section contributions, and the TPI stream (header validation, record table
  with exact type-index count verification).
- Module list loaded from the DBI module info substream.

TPI records are indexed once as `(offset, kind, size)` tuples. Aggregate,
field-list, enum, and symbol decoding are performed by `structs()`, `enums()`,
`public_symbols()`, `global_symbols()`, and `module_symbols()` on each call;
results are values returned to the caller rather than mutable caches.

### Symbol and type decoding

- Hash tables (public/global streams) are validated for signature, version,
  record-size multiple, and bounds before offsets are followed. Record offsets
  are one-based (`offset - 1`) into the symbol record stream.
- Records are bounded by their declared length; names are NUL-terminated
  within the record. Supported module records emit functions, thunks,
  trampolines, data, and UDT symbols; other CodeView records are skipped
  gracefully.
- TPI aggregates (`LF_CLASS`, `LF_STRUCTURE`, `LF_UNION`, plus newer `2` leaf
  variants) parse the property flags, field-list index, numeric size leaf,
  and name. Forward declarations (`fwdref` bit `0x80`) are skipped in
  `structs()`.
- Field lists (`LF_FIELDLIST`) are walked with a `visited` set of field-list
  type indices to prevent cycles and a depth bound for `LF_INDEX`
  continuations. Members, static members, bitfields, base classes
  (`LF_BCLASS`, `LF_VBCLASS`, `LF_IVBCLASS`), methods, and nested/other leaves
  are consumed with their exact layouts so the walk stays aligned.
- Type names for field display handle modifiers, pointers, arrays,
  procedures, argument lists, function types, aliases, and aggregate/enum
  references; recursion is depth-limited (16). Numeric leaves support the
  full CodeView set needed for sizes and enumerator values, including
  negative short values.
- Enums resolve their underlying type (following aliases) and enumerator
  lists; signed and unsigned 64-bit interpretations are both stored.

## Testing and build

Tests are a single dependency-free executable (`tests/pepdb_tests`) built with
warnings enabled. Synthetic PE32/PE32+ fixtures cover both file and module
views, headers/classification, every directory family, PE32/PE32+ pointer
widths, CodeView RSDS/NB10, pointer lifetimes, truncation sweeps, and
malformed tables/strings/alignment. A synthetic MSF/PDB covers PDB headers,
directory parsing, symbols, structs, enums, error paths, and truncation
sweeps. `fuzz_pe` exercises X32/X64 file/module views, native aliases, and all
accessors; `fuzz_pdb` covers the PDB parser.

CMake installs each library, its public headers, and a package config
(`peviewConfig.cmake`, `pdbviewConfig.cmake`) exporting `peview::peview` and
`pdbview::pdbview`. Shared builds define `PEVIEW_SHARED`/`PDBVIEW_SHARED` as
public target definitions and `PEVIEW_BUILDING`/`PDBVIEW_BUILDING` privately.
