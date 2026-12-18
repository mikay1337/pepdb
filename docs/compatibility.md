# Compatibility

## Platforms and toolchains

- **Operating systems:** Windows, Linux, macOS.
- **Language standard:** C++23 (`std::expected`, `std::span`, `std::filesystem`).
- **Compilers:** recent MSVC 2022 (VS 17.10+ / Insiders tested), GCC 13+,
  Clang 17+ (including AppleClang 17+).
- **Build system:** CMake 3.28 or newer. The build is generator-independent
  (Ninja, Makefiles, Visual Studio, Xcode).
- **Fuzzing targets:** optional libFuzzer targets require Clang on Linux or
  macOS; they are not built on Windows.

### Build modes

- **Static libraries** (default): `BUILD_SHARED_LIBS=OFF`. Consumers link
  `peview::peview` / `pdbview::pdbview` with no runtime library dependencies
  beyond the C++ runtime.
- **Shared libraries:** `BUILD_SHARED_LIBS=ON`. Public headers expose
  `PEVIEW_API`/`PDBVIEW_API`; the installed CMake targets carry
  `PEVIEW_SHARED`/`PDBVIEW_SHARED` definitions automatically. On Windows the
  DLLs import/export via `__declspec(dllexport/dllimport)`; on GCC/Clang they
  use default visibility.

The libraries use the platform C++ ABI (MSVC ABI on Windows, Itanium C++ ABI
with libstdc++/libc++ elsewhere). All consumers of a shared library should use
a compatible compiler and standard library. The v0.1 API is source-compatible
but not yet ABI-frozen; the CMake package version uses `SameMajorVersion`.

## Supported formats

### PE (`peview`)

`peview` exposes the `Pe::PeView<arch, itype>` API (with `Pe::PeHeaders`,
`Pe::PeArch`, `Pe::Align`, directory accessors, and PE/CodeView structures).
Both on-disk (`ImgType::File`) and loaded-module (`ImgType::Module`) images are
supported.

| Area | Support |
| --- | --- |
| COFF headers | PE32 (`0x10B`) and PE32+ (`0x20B`), up to 16 data directories |
| View architectures | `Arch::X32`, `Arch::X64`, plus host-resolved `Arch::Native` / `Arch::Inverse`; `PeArch::classify` reports X32/X64/Unknown |
| Machine types | COFF `Machine` is exposed as data; view layout selection uses optional-header magic, not machine type |
| Data directories | raw `ImageDataDirectory` access for all 16; typed descriptors for export, import, delay import, bound import, base relocations, exceptions, debug, TLS, and load config |
| Exports | named/unnamed, ordinals, forwarders (forwarder string when function RVA lies inside export directory), lookup by name or ordinal |
| Imports | standard import descriptors and thunk tables (4-byte PE32, 8-byte PE32+), hints, names, ordinals, IAT/ILT entries |
| Delay imports | both RVA-based (`Attributes & 1`) and legacy VA-based descriptors; PE32/PE32+ thunk width |
| Bound imports | module descriptors with names and forwarder references |
| Debug | 28-byte `ImageDebugDirectory` entries; CodeView `RSDS`/`NB10` record lookup with copied payload |
| Relocations | `ImageBaseRelocation` blocks and 16-bit entries with corrected type mapping |
| TLS | PE32 (24-byte) and PE32+ (40-byte) directory plus callback arrays |
| Runtime functions | 12-byte `RUNTIME_FUNCTION` entries from the exception directory |
| Load config | typed 32/64 `ImageLoadConfigDirectory` descriptor via `directory<DirConfig<arch>>()` |

PE limitations in v0.1:

- Certificate table, CLR header, architecture directory, global pointer
  directory, IAT directory, and COM descriptor are exposed only as raw
  `ImageDataDirectory` values (not decoded structures).
- Resource directory trees are not decoded by the new `Pe` API; the raw
  resource directory entry is available through `directory(2)`.
- No PE checksum/signature verification.
- No COFF symbol table or line-number decoding.
- ARM/ARM64/IA64/RISC-V/EFI machine types are not modeled as distinct view
  architectures; views support only PE32 and PE32+ optional-header layouts.
- Sections are not required to be sorted or non-overlapping; RVA lookup uses
  the first matching section in table order.
- File views read only from the copied image bytes; there is no path-based
  file loader in `peview` (`LoadFromFile` means "load from a file-layout
  buffer"). Callers read file bytes themselves and pass a span/pointer.
- Module views assume the supplied buffer is a loaded image laid out at the
  image's RVAs; no relocation fixups are applied.

### PDB (`pdbview`)

| Area | Support |
| --- | --- |
| Container | MSF 7.00 ("Microsoft C/C++ MSF 7.00"), power-of-two block sizes 512–65536 (real PDBs use 1024 or 4096) |
| PDB info | version, signature, age, GUID, feature codes, named stream map, fast-link detection |
| DBI | version/age, module info stream, image section contributions |
| TPI | CodeView type records, TPI stream version V80 (`20040203`), exact type index range validation |
| Symbols | public hash table (`S_PUB32`) and symbol record stream; global hash table (`S_GDATA32`, `S_LDATA32`, `S_GTHREAD32`, `S_LTHREAD32`, `S_UDT`, `S_UDT_ST`); per-module symbols (`S_GPROC32`/`S_LPROC32` + `_ID`, `S_THUNK32`, `S_TRAMPOLINE`, data/thread-local, `S_UDT`/`S_UDT_ST`) |
| Types | `LF_CLASS`, `LF_STRUCTURE`, `LF_UNION`, `LF_CLASS2`, `LF_STRUCTURE2`, forward declarations (skipped from `structs()`), field lists with members/static members/bitfields/base classes/`LF_INDEX` continuations, `LF_ENUM` with underlying type and enumerators, aliases for type names |
| RVA mapping | DBI image section contributions map section:offset to RVA; symbols without a valid contribution have `rva` empty |

PDB limitations in v0.1:

- `/DEBUG:FASTLINK` PDBs are rejected with `fast_link_unsupported`.
- No line numbers, local variables, call stacks, source file lists, or PDB
  IPI/ID stream decoding.
- Module symbol decoding emits only the record kinds listed above; other
  CodeView symbol records are skipped.
- `LF_INTERFACE` and managed/interfaces-specific aggregate forms are not
  emitted as structs; interface pointers appear only through type names where
  handled.
- TPI version other than V80 is rejected with `unsupported`.
- Struct field lists skip methods, nested types, friends, vftable/vbptr
  entries, and other non-data leaves. Bitfield metadata captures length and
  position (`position` is the bit position within the storage unit). Anonymous
  field list entries without names may still be emitted with empty names for
  members; nested anonymous aggregates are not flattened.
- Source PDBs produced with `/DEBUG:FASTLINK`, type-server/PDB references, or
  non-MSVC CodeView producers may hit unsupported records or layouts.
- `PdbFile::from_bytes` copies the entire input into owned storage; very large
  PDBs require memory proportional to file size. Streams are copied when
  decoded.

## Thread safety

- **`peview`:** parsed views own an immutable model (including copied input
  bytes). Copying a `PeView`/`PeHeaders` shares that model, so copies and
  their accessors may be used concurrently from multiple threads. Accessor
  views (`Imports`, `Exports`, etc.) hold references to their parent `PeView`
  and must not outlive it.
- **`pdbview`:** read-only operations on a parsed view are thread-safe
  (immutable shared state). Concurrent calls to `structs()`, `enums()`,
  `symbols()`, `stats()`, etc. parse into local result objects and do not
  mutate shared state. `PdbView::parse` borrows caller storage; the buffer must
  stay alive and unmodified while the view is used. `PdbFile` owns its bytes
  and is safe to share by copy for concurrent reads.
