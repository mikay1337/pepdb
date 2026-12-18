# API reference

Both libraries live in their own namespace and public header:

- `#include <peview/pe.hpp>` (or its forwarding header
  `#include <peview/peview.hpp>`) → `namespace Pe`
- `#include <pdbview/pdbview.hpp>` → `namespace pdbview`

Error/failure conventions:

- **`peview`** has a sentinel-based value API with no error channel. Every
  constructor and accessor is `noexcept`. Invalid input makes `valid()` return
  `false`; dependent accessors return `nullptr`, empty spans, empty iteration
  ranges, `ExportType::Unknown`, or zero values. No exception is thrown for
  malformed input.
- **`pdbview`** returns `Result<T> = std::expected<T, Error>` or
  `Status = std::expected<void, Error>`. `Error` has an `ErrorCode code` and a
  human-readable `std::string message`. No exception is thrown for malformed
  input or I/O failure.

Ownership conventions:

- `Pe::PeView` and `Pe::PeHeaders` own an immutable parsed model containing a
  copy of the input bytes. They are cheap-to-copy handles around a shared
  `const` model. Pointers, strings, spans, and iterators returned by accessors
  reference model-owned storage and remain valid while the view (or a copy of
  it sharing that model) is alive. The caller may release the original input
  buffer after construction.
- `Pe::PeView<arch, itype>` and its accessor views (`Imports`, `Exports`,
  etc.) hold references to the parent `PeView`; accessor views must not outlive
  the `PeView` they were obtained from.
- `PdbView` is an immutable, cheap-to-copy handle around a shared `const`
  implementation. `pdbview` non-owning `*View::parse` APIs borrow the caller's
  buffer; `PdbFile` owns a copy of the bytes and `view()` borrows that storage
  for as long as the file object (or a copy of it) is alive. A
  default-constructed `PdbView` is empty and operations that need state return
  `ErrorCode::unsupported`.

## `peview`

`peview` implements the `Pe::PeView<arch, itype>` template API, split into a
safe public header and compiled implementation.
Supported template architecture arguments are `Arch::X32`, `Arch::X64`,
`Arch::Native` (resolved for the host), and `Arch::Inverse`. `Types<Arch>`
has specializations only for the resolved `X32`/`X64` values, so
`Arch::Unknown` (or an out-of-range enumerator) is not a valid template
argument for `PeView` or `PeHeaders`.

### Types and constants

- `Rva = std::uint32_t`, `Ordinal = std::uint16_t`.
- `Arch`: `Unknown`, `X32`, `X64`, `Native`, `Inverse` (`Native`/`Inverse`
  resolve at compile time from `sizeof(void*)`).
- `ImgType`: `File` (on-disk image: RVAs map through headers/sections),
  `Module` (loaded image: RVAs map directly as offsets).
- `ImportType`: `Unknown`, `Name`, `Ordinal`.
- `ExportType`: `Unknown`, `Exact`, `Forwarder`.
- `RelocType`: `Unknown`, `Absolute`, `High`, `Low`, `Highlow`, `Highadj`,
  `Dir64`.
- `CodeView::CodeViewMagic`: `pdb70` (`0x53445352`, `RSDS`) and `pdb20`
  (`0x3031424E`, `NB10`).
- Data-directory index constants
  `K_IMAGE_DIRECTORY_ENTRY_{EXPORT,IMPORT,RESOURCE,EXCEPTION,SECURITY,BASERELOC,DEBUG,TLS,LOAD_CONFIG,BOUND_IMPORT,DELAY_IMPORT}`,
  `K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16`, relocation type constants
  `K_IMAGE_REL_BASED_*`, debug type `K_IMAGE_DEBUG_TYPE_CODEVIEW = 2`, and
  `ImageDirtectoryEntry` (spelling preserved from the reference API).
- On-disk structures: `ImageDosHeader`, `ImageFileHeader`,
  `ImageDataDirectory`, `ImageOptionalHeader32`, `ImageOptionalHeader64`,
  `ImageNtHeaders32`, `ImageNtHeaders64`, `ImageSectionHeader`,
  `ImageImportDescriptor`, `ImageImportByName`, `ImageThunkData32`,
  `ImageThunkData64`, `ImageDelayloadDescriptor`,
  `ImageBoundImportDescriptor`, `ImageBoundForwarderRef`,
  `ImageExportDirectory`, `ImageBaseRelocation`, `Reloc`,
  `ImageTlsDirectory32`, `ImageTlsDirectory64`,
  `ImageLoadConfigDirectory32`, `ImageLoadConfigDirectory64`,
  `ImageDebugDirectory`, `PeGuid`, and the `CodeView::DebugInfo*` records.
  Structures are model copies with native layout; `static_assert`s check key
  sizes.
- `Types<Arch::X32>` and `Types<Arch::X64>` expose architecture-specific type
  aliases (`DosHeader`, `NtHeaders`, `OptHeader`, `ImportAddressTableEntry`,
  `ImportLookupTableEntry`, `TlsDir`, `ConfigDir`, `k_magic`, etc.).
- `GenericTypes` holds shared aliases (`SecHeader`, `ImgDataDir`,
  `ImgImportByName`, `BoundForwarderRef`, `RuntimeFunction`,
  `ExportAddressTableEntry`, `FnImageTlsCallback`, etc.).
- `Align::alignDown<T>(value, factor)` and `Align::alignUp<T>(value, factor)`.

### Headers and classification

```cpp
template <Arch arch> class PeHeaders;
struct PeArch { static Arch classify(std::span<const std::uint8_t>) noexcept; };
```

`PeHeaders<arch>`:

- Constructors: default, `PeHeaders(std::span<const std::uint8_t>)`,
  `PeHeaders(std::span<const std::byte>)`, and
  `PeHeaders(const std::uint8_t*, std::size_t)`. The constructor creates its
  own parsed model copy and never throws; truncated/wrong-magic input yields
  an invalid header object.
- `valid()` — true only when the image has a valid DOS header, `PE\0\0`
  signature, matching optional-header magic (`0x10B` for X32, `0x20B` for
  X64), minimum standard optional header, and complete section table.
- `dos()`, `nt()`, `opt()` — model-owned header pointers, or `nullptr` when
  invalid.
- `mod()` — model-owned pointer to the copied image bytes, or `nullptr`.
- `ArchTypes`, `k_magic` type aliases/constants.

`PeArch::classify(span<uint8_t>)`, `classify(span<byte>)`, and
`classify(const uint8_t*, size_t)` return `Arch::X32` for `MZ` + `PE\0\0` +
optional magic `0x10B`, `Arch::X64` for optional magic `0x20B`, and
`Arch::Unknown` otherwise (including truncated input and non-X32/X64 magic).

### `PeView`

```cpp
template <Arch arch, ImgType itype> class PeView;
using Pe32File   = PeView<Arch::X32, ImgType::File>;
using Pe32Module = PeView<Arch::X32, ImgType::Module>;
using Pe64File   = PeView<Arch::X64, ImgType::File>;
using Pe64Module = PeView<Arch::X64, ImgType::Module>;
```

Constructors:

- `PeView()` — invalid empty view.
- `PeView(std::span<const std::uint8_t>)`, `PeView(std::span<const std::byte>)`,
  `PeView(const uint8_t* / byte* / void*, std::size_t)` — parse immediately
  into an owned immutable model. Copy and move share the model cheaply; all
  operations are `noexcept`.
- `LoadFromFile<arch = Arch::Native>(span<uint8_t> | span<byte> | pointer+size)`
  — returns `std::optional<PeView<arch, ImgType::File>>`, empty when invalid.
- `LoadFromModule<arch = Arch::Native>(...)` — same for `ImgType::Module`.

Accessors (all `noexcept`):

- `valid()` — model header validation passed.
- `headers()` — `PeHeaders<arch>` sharing this model.
- `imageBase()`, `imageSize()`, `entryPoint()` — optional-header values;
  `entryPoint()` returns the entry-point RVA as `unsigned long long` (not a
  host pointer).
- `sections()` — `Sections` (`std::span<const ImageSectionHeader>`); empty for
  invalid views.
- `byRva<T>(rva)` / `byOffset<T>(offset)` — return a const pointer to
  model-owned bytes only when the whole `sizeof(T)` (or one byte for
  `void`/`std::byte`) is mapped and the address satisfies `alignof(T)`.
  Otherwise `nullptr`.
- `directory(id)` — raw `const ImageDataDirectory*` for `id < 16`, else
  `nullptr`; invalid views return `nullptr`.
- `directory<DirType>()` — returns `DirectoryDescriptor<DirType>` (`ptr`,
  `size`, `valid()`, `empty()`). It maps `sizeof(DirType::Type)` bytes with
  `alignof(DirType::Type)` alignment, requires a non-zero directory RVA and
  declared size, and reports `size` as the declared size capped to the bytes
  available in the mapped region. Invalid/misaligned/unmapped directories
  yield an empty descriptor.
- Directory view factories: `imports()`, `delayedImports()`,
  `boundImports()`, `exports()`, `relocs()`, `exceptions()`, `tls()`,
  `debug()` (documented below).

DSL directory descriptors are `DirImports`, `DirDelayedImports`,
`DirBoundImports`, `DirExports`, `DirRelocs`, `DirExceptions`, `DirDebug`,
`DirTls<arch>`, and `DirConfig<arch>` (use an explicit X32/X64 argument for
the latter two).

Mapping rules:

- **File views:** RVAs below `SizeOfHeaders` map directly to offsets in the
  copied image (bounded by both `SizeOfHeaders` and image size). Otherwise the
  first section whose virtual span contains the RVA is used; mappings never
  cross section raw data or file bounds, and `VirtualSize` (when non-zero) and
  `SizeOfRawData` are both enforced.
- **Module views:** an RVA is an offset directly into the copied image and must
  fit the image. Alignment is checked for typed accesses.
- `cstring`/name accessors validate a NUL terminator within at most 4096 bytes
  of the mapped region.

### Directory views

All directory views expose `valid()`, `pe()`, and iterator `begin()`/`end()`;
invalid views iterate empty and never dereference invalid storage.

#### `Imports`

- `descriptor()` — `DirectoryDescriptor<DirImports>`; `valid()` is true when
  the directory maps; `empty()` is true for absent/invalid descriptors or when
  the first descriptor is not valid.
- Iterates `ModuleEntry` descriptors up to the declared directory size
  (stops at the first descriptor whose `FirstThunk` or `Name` is zero or
  invalid). Each module entry exposes: `descriptor()`, `valid()`,
  `libName()`, `bound()` (`TimeDateStamp != 0`), `importAddressTable()`,
  `importLookupTable()` (falls back to `FirstThunk` when
  `OriginalFirstThunk == 0`), `importAddressTableEntryAt(index)`,
  `importLookupTableEntryAt(index)`, and function iteration.
- Function entries (`FunctionEntry`) expose `lib()`, `index()`, `valid()`,
  `type()`, `name()`, `ordinal()` (PE ordinal for ordinal imports), `address()`,
  `importAddressTableEntry()`, and `importLookupTableEntry()`.
  `name()` returns a model-owned `ImageImportByName*` (2-byte hint followed by
  a validated NUL-terminated name) for name imports and `nullptr` otherwise.
  `address()` returns the raw IAT slot value when readable; for file views it
  returns 0 unless the descriptor timestamp indicates a bound import.
- Thunk width is 4 bytes for PE32 and 8 bytes for PE32+; thunk iteration is
  bounded by 65,536 entries and stops at an invalid/zero IAT/ILT slot.

#### `DelayedImports`

- `descriptor()`, `valid()`, `empty()`, iteration of `ModuleEntry`.
- Module entries expose `descriptor()`, `valid()`, `moduleName()`,
  `importAddressTable()`, `importNameTable()`,
  `importAddressTableEntryAt(index)`, `importNameTableEntryAt(index)`, and
  function iteration.
- Descriptor fields are interpreted as RVAs when `Attributes & 1` is set,
  otherwise as VAs converted through `imageBase()` with overflow/bounds checks.
- Function entries expose `lib()`, `index()`, `valid()`, `type()`, `name()`,
  `ordinal()`, `address()`, `importAddressTableEntry()`, and
  `importNameTableEntry()`.

#### `BoundImports`

- `descriptor()`, `valid()`, iteration of `ModuleEntry`.
- Module entries expose `directoryBase()`, `descriptor()`, `valid()`, `empty()`
  (no forwarders), `libName()`, `resolveName(offset)`,
  `forwardersCount()`, `forwarders()`, and forwarder iteration. Names are
  offsets from the directory base, bounded by the mapped directory size and a
  4096-byte NUL search limit.
- Forwarder entries expose `lib()`, `index()`, `descriptor()`, `valid()`,
  `libName()`, and `timestamp()`.

#### `Exports`

- `descriptor()`, `directoryRva()`, `directorySize()`, `valid()`, `count()`,
  `moduleName()`, `ordinalBase()`, `nameRvaAt(index)`,
  `contains(rva)` (tests whether an RVA lies inside the declared export
  directory), and `tables()` returning
  `{ exportAddressTable, namePointerTable, nameOrdinalTable }`.
- Iterates `FunctionEntry` over the function address table. Entries expose
  `index()`, `valid()`, `exportAddressTableEntry()`, `type()` (`Forwarder` when
  the function RVA lies inside the export directory, otherwise `Exact`),
  `hasName()`, `name()` (validated NUL-terminated string or `nullptr`),
  `ordinal()` (`Base + index`, 0 when invalid), `address()` (mapped function
  pointer or `nullptr` for forwarders/zero RVAs), `forwarder()` (validated
  forwarder string or `nullptr`), and `ordinal()`.
- `find(const char* name)` performs bounded binary search over the export name
  pointer table and returns `Export` with `type()`, `ordinal()`, `address()`,
  and `forwarder()`; missing names, null input, or malformed/unreadable name
  tables return an `Unknown` export.
- `find(unsigned ordinal)` looks up a raw ordinal (including `Base`) and
  returns an `Unknown` export when outside the table.
- Table sizes are validated against mapped bytes, capped at 1,048,576
  functions/names; allocation failure marks the view invalid.

#### `Relocs`

- `descriptor()`, `valid()`; iterates `PageEntry` blocks across the directory
  size.
- `PageEntry` exposes `relocs()`, `valid()`, `descriptor()`, `page()` (mapped
  page RVAs via `byRva<void>`), `count()` (entries in the block), and iterates
  `RelocEntry` (`page()`, `index()`, `reloc()`, `addr()`, `valid()`).
  `reloc()` returns a model-owned `Reloc*`; `addr()` maps
  `VirtualAddress + offsetInPage`. Blocks are validated for alignment, minimum
  header size, block-size multiple of 4, and containment; invalid blocks
  terminate iteration.

#### `Exceptions`

- `descriptor()`, `valid()`; iterates 12-byte `RuntimeFunctionEntry` records
  from the exception directory (`size / 12`). Entries expose `valid()`
  (nonzero `BeginAddress` and in range) and `runtimeFunction()`; iteration stops
  at the first zero/invalid entry.

#### `Tls`

- `descriptor()`, `valid()`, `callbackCount()`, `callbacks()`.
- TLS callbacks are parsed eagerly into model-owned storage (up to 1024 slots,
  stopping at zero/unmapped slots) using the PE32 4-byte or PE32+ 8-byte VA
  width, converting each `AddressOfCallbacks` VA through `imageBase()`.
  `callbacks()` returns the null-terminated `FnImageTlsCallback*` array (or
  `nullptr` when empty).
- Iterates `CallbackEntry` with `valid()` and `callback()` (returns a callback
  pointer value when its RVA maps, otherwise `nullptr`).

#### `Debug`

- `debugTable()`, `valid()`, `count()` (`size / 28` entries, capped at 65,536),
  iteration of `DebugEntry` exposing `debugEntry()` and `valid()`.
- `findPdbDebugInfo()` returns `nullptr` when the debug view is invalid; otherwise
  it scans CodeView (`K_IMAGE_DEBUG_TYPE_CODEVIEW`) entries
  for a validated `RSDS` or `NB10` record (payload via file pointer for file
  views, with RVA fallback; payload via `AddressOfRawData` for module views),
  requiring a NUL-terminated PDB name inside `SizeOfData`. On success it
  returns a model-owned `const CodeView::DebugInfo*` (union of `pdb70`/
  `pdb20` layouts, including the NUL-terminated `pdbName`), otherwise
  `nullptr`. The first valid recognized record is selected.

## `pdbview`

### Error codes

| Code | Meaning |
| --- | --- |
| `io_error` | File access/open/read failure in `PdbFile::open`. |
| `file_too_small` | Input smaller than the MSF superblock. |
| `invalid_superblock` | Bad MSF magic, bad free block map index, or raw_pdb validation failure. |
| `unsupported_msf` | Block size/directory size not supported by MSF 7.00 constraints. |
| `malformed_msf` | Stream directory/block map/block count inconsistent or out of bounds. |
| `missing_stream` | Required info/TPI/DBI stream absent, stream index out of range. |
| `invalid_stream` | A known stream has an invalid signature, version, or minimum size. |
| `fast_link_unsupported` | PDB uses `/DEBUG:FASTLINK`. |
| `malformed_pdb` | A stream record/table/type is truncated or inconsistent. |
| `unsupported` | Unsupported TPI version or operation on an empty view. |

### Data model

- `Guid { data1, data2, data3, data4[8] }`.
- `Info { version, signature, age, guid, fast_link, feature_codes }`.
- `Stats { stream_count, public_symbol_count, global_symbol_count,
  module_symbol_count, type_count, module_count }`.
- `SymbolKind`: `public_symbol`, `global_data`, `local_data`,
  `thread_local_data`, `function`, `thunk`, `user_defined_type`.
- `Symbol { name, kind, optional rva, section, offset, type_index, optional
  module_index }` — `rva` is computed from DBI image section contributions
  when available and left empty for symbols without a section contribution.
  `module_index` is set only for module symbols.
- `AggregateKind`: `structure`, `class_type`, `union_type`.
- `Bitfield { length, position }`.
- `Field { name, type_name, offset, is_static, optional bitfield, type_index }`.
- `StructInfo { name, kind, optional size, fields }`.
- `UnderlyingType { name, size, is_signed }`.
- `EnumValue { name, signed_value, unsigned_value }`.
- `EnumInfo { name, underlying, values }`.
- `ModuleInfo { name, object_name, symbol_stream_index, symbol_size, c11_size,
  c13_size, source_file_count }`.

### `PdbView`

```cpp
static Result<PdbView> parse(std::span<const std::byte> data);
```

Validates the MSF 7.00 container (including all block maps, directory blocks,
stream sizes, and block indices), confirms info/TPI/DBI streams exist, calls
raw_pdb validation privately, parses the info stream and DBI header/streams,
loads image section contributions, indexes all TPI type records (validating
record headers and the index count), and parses the DBI module list. Fast-link
PDBs are rejected with `fast_link_unsupported`. Struct/enum/symbol decoding is
performed when the corresponding accessor is called.

Accessors:

- `bytes()`, `info()` (noexcept; returns default `Info` for an empty view).
- `stats()` — counts streams, TPI records, and modules; counts public, global,
  and module symbols by decoding those symbol streams.
- `modules()` — returns the module list loaded at parse time.
- `symbols()` — concatenation of `public_symbols()`, `global_symbols()`, and
  `module_symbols()` in that order.
- `public_symbols()` — reads the public symbol stream hash table
  (signature/version validated), resolves each `S_PUB32` record offset
  (`raw_offset - 1`) in the symbol record stream, and emits public symbols
  with names and RVAs.
- `global_symbols()` — reads the global symbol hash table and decodes supported
  records (`S_GDATA32`, `S_LDATA32`, `S_GTHREAD32`, `S_LTHREAD32`, `S_UDT`,
  `S_UDT_ST`); other record kinds are skipped.
- `module_symbols()` — iterates modules; for each module with a symbol stream
  and non-zero `symbol_size`, reads exactly `symbol_size` bytes, skips the
  4-byte stream header, then decodes records: procedures
  (`S_GPROC32`/`S_LPROC32` and `_ID` variants), thunks (`S_THUNK32`),
  trampolines (`S_TRAMPOLINE`), data (`S_GDATA32`/`S_LDATA32` and
  thread-local variants), and user defined types (`S_UDT`/`S_UDT_ST`).
  Padding is skipped according to record alignment.
- `find_symbol(name)` — first matching symbol in `symbols()` order; empty
  optional when not found.
- `structs()` — iterates TPI records whose leaf is `LF_STRUCTURE`, `LF_CLASS`,
  `LF_UNION`, or the newer `LF_STRUCTURE2`/`LF_CLASS2` forms, skipping forward
  declarations. Resolves names (including the anonymized name layout), sizes,
  base classes, and member field lists (`LF_FIELDLIST`, including continuation
  via `LF_INDEX`). Fields are:
  - `LF_MEMBER`: offset, type, name.
  - `LF_STMEMBER`: static member (`is_static = true`, offset 0).
  - `LF_BCLASS` / `LF_VBCLASS` / `LF_IVBCLASS`: consumed as base-class entries
    and not emitted as fields.
  - methods (`LF_ONEMETHOD`, `LF_METHOD`, `LF_METHODLIST`) and other method
    leaves are consumed and skipped.
  - `LF_ENUMERATE` inside a class field list is consumed and skipped.
  Field types are rendered to readable names by `type_name` (primitives,
  pointers, arrays, functions, modifiers, `LF_CLASS`/`LF_STRUCTURE`/
  `LF_UNION`/`LF_ENUM`/`LF_ALIAS` targets; depth-limited to 16).
- `find_struct(name)` — first matching struct by name.
- `enums()` — iterates `LF_ENUM` records, resolving underlying type
  (following `LF_ALIAS` and depth-limited) and enumerator list values.
- `find_enum(name)` — first matching enum by name.

### `PdbFile`

- `PdbFile::open(path)` / `PdbFile::from_bytes(span)` — owning wrappers over
  `PdbView` that copy input bytes into shared owned storage; `view()` borrows
  that storage for the lifetime of the file object (or a copy).
- `source_path()`, `bytes()`, `view()`.
