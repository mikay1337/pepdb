# pepdb

`pepdb` is a pair of small, public, cross-platform C++23 libraries for safely
inspecting PE/COFF images and PDB debug databases on Windows, Linux, and macOS:

- **`peview`** — safe PE32/PE32+ file and loaded-module views exposing the
  `Pe` API. It provides headers, sections, exports, imports, delayed imports,
  bound imports, relocations, exception runtime functions, TLS callbacks,
  debug/CodeView records, and typed load-config descriptors.
- **`pdbview`** — parses MSF 7.00 / PDB 7.0 files and exposes stream/module
  metadata, public/global/module CodeView symbols, and TPI structs, classes,
  unions, fields, and enums.

Both libraries are read-only parsers for untrusted input. They never throw for
invalid input or I/O failures. The public headers are self-contained, portable
C++23, and expose no OS headers, no `raw_pdb` types, and no global
configuration macros beyond the per-library export macros.

`peview` reports invalid or truncated images through its value API:
`valid()` is false, pointers are `nullptr`, and directory views iterate as
empty. `pdbview` keeps its `std::expected<T, Error>` (`Result<T>` / `Status`)
API. Neither library has exceptions as part of its failure contract.

## Features

### `peview`

- PE32 (`0x10B`) and PE32+ (`0x20B`) headers, DOS/COFF/optional headers, and
  up to 16 data directories through `Pe::PeHeaders<arch>` / `Pe::PeArch`.
- Immutable parsed model owned by `Pe::PeView<arch, itype>`; copies share it
  cheaply and all returned pointers/strings remain valid while the view (or a
  copy) is alive.
- `ImgType::File` views map RVAs through headers/sections; `ImgType::Module`
  views map RVAs directly as loaded-image offsets.
- Bounds- and alignment-checked `byRva<T>()` / `byOffset<T>()` accessors.
- Sections (`std::span<const ImageSectionHeader>`).
- Export table: ordinals, named/unnamed entries, forwarders, lookup by name
  or ordinal.
- Import table: libraries, bound timestamp status, hints, names, ordinals,
  IAT/ILT entries; 4-byte thunks for PE32 and 8-byte thunks for PE32+.
- Delay-load import descriptors in both RVA-based and legacy VA-based form.
- Bound import descriptors with forwarder references.
- Base relocations with validated block sizes and relocation type mapping.
- Exception directory runtime functions (12-byte entries).
- TLS directory and PE32/PE32+ TLS callback arrays.
- Debug directory entries, plus CodeView `RSDS` (PDB 7.0) and `NB10` (PDB 2.0)
  record lookup.
- Typed load-config directory descriptors (`DirConfig<arch>`).

### `pdbview`

- MSF 7.00 container validation and stream loading, backed privately by a
  pinned copy of `raw_pdb`.
- PDB info stream (version, signature, age, GUID, feature codes, fast-link
  detection), DBI module list, and image section contributions.
- Public symbols, global symbols, and module symbols (procedures, thunks,
  trampolines, data, thread-local data, user-defined types).
- TPI type stream: structs, classes, unions, field lists (including base
  classes, static members, methods skipped, bitfields), forward declarations,
  and enums with underlying types and values.
- Owning `PdbFile` wrapper with `open(path)` / `from_bytes(span)`.

## Requirements

- C++23 compiler: recent MSVC 2022 (19.3x+), GCC 13+, or Clang 17+.
- CMake 3.28 or newer.
- No external runtime dependencies.

`raw_pdb` sources are compiled privately into `pdbview`; the library has no
link-time dependency on the upstream `raw_pdb` CMake project.

## Quick start

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `PEPDB_BUILD_TESTS` | `ON` | Build and register the unit test executable. |
| `PEPDB_BUILD_FUZZERS` | `OFF` | Build Clang libFuzzer targets (see [Fuzzing](#fuzzing)). |
| `BUILD_SHARED_LIBS` | `OFF` | Build `peview`/`pdbview` as shared libraries instead of static. |

### Install and consume

```sh
cmake --install build --prefix /path/to/prefix
```

A consumer project can then use either package independently:

```cmake
find_package(peview CONFIG REQUIRED)
find_package(pdbview CONFIG REQUIRED)

target_link_libraries(my_app PRIVATE peview::peview pdbview::pdbview)
```

`examples/basic` is a complete consumer example:

```sh
cmake -S examples/basic -B build-example -DCMAKE_PREFIX_PATH=/path/to/prefix
cmake --build build-example
```

## Usage

### PE

```cpp
#include <peview/pe.hpp>

#include <cstdint>
#include <fstream>
#include <vector>

std::vector<std::uint8_t> bytes = /* read file bytes */;
const auto arch = Pe::PeArch::classify(std::span<const std::uint8_t>(bytes));

if (arch == Pe::Arch::X64)
{
    auto pe = Pe::LoadFromFile<Pe::Arch::X64>(bytes);
    if (pe)
    {
        auto exports = pe->exports();
        for (auto it = exports.begin(); it != exports.end(); ++it)
        {
            // it->ordinal(), it->hasName(), it->name(), it->address(),
            // it->forwarder(), it->type()
        }

        auto imports = pe->imports();
        for (auto module = imports.begin(); module != imports.end(); ++module)
        {
            for (auto fn = module->begin(); fn != module->end(); ++fn)
            {
                // fn->type(), fn->name(), fn->ordinal(), fn->address()
            }
        }
    }
}
```

`include/peview/peview.hpp` forwards to `<peview/pe.hpp>`. `Pe::PeView` owns a
copy of the input bytes inside its immutable model, so the caller's buffer may
be released after construction. Pointers and strings returned by accessors
belong to that model and are valid while the view or a copy of it is alive.
`Pe::PeHeaders<arch>` is the header-only entry point when only DOS/NT/optional
headers are needed.

### PDB

```cpp
#include <pdbview/pdbview.hpp>

auto file = pdbview::PdbFile::open("app.pdb");
if (!file)
    return;

pdbview::PdbView pdb = file->view();

if (auto stats = pdb.stats(); stats)
{
    // stats->type_count, stats->module_count, stats->public_symbol_count
}

if (auto found = pdb.find_struct("Point"); found && found->has_value())
{
    for (const pdbview::Field& field : (*found)->fields)
    {
        // field.name, field.type_name, field.offset, field.bitfield
    }
}
```

`PdbView::parse(span)` is non-owning; `PdbFile::from_bytes(span)` copies. A
default-constructed `PeView`/`PdbView` is empty: `PeView::valid()` is false and
its accessors return null/empty values, while `PdbView` operations return
`ErrorCode::unsupported`.

## Error handling

- **`peview`:** constructors and accessors are `noexcept`. Invalid input
  produces an invalid view (`valid() == false`). Lookups return `nullptr`,
  `ExportType::Unknown`, empty spans, or empty iteration ranges. Declared
  counts and directory sizes are capped by mapped bytes and explicit limits.
- **`pdbview`:** fallible API calls return `Result<T>` or `Status`.
  `to_string(ErrorCode)`, `to_string(Arch)`, and `to_string(SymbolKind)` provide
  stable names for diagnostics.

## Thread safety

Parsed views are immutable. Copying a `PeView`/`PdbView` shares an immutable
implementation, so copies may be used concurrently from multiple threads.
`peview` copies caller bytes into its model; `pdbview`'s non-owning views
require the caller's buffer to remain alive and unmodified. `PdbFile` owns
its bytes and is safe to share by copy for concurrent reads.

## Fuzzing

libFuzzer targets are supported with Clang on Linux and macOS:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DPEPDB_BUILD_TESTS=OFF -DPEPDB_BUILD_FUZZERS=ON
cmake --build build-fuzz
./build-fuzz/bin/fuzz_pe  -max_total_time=60
./build-fuzz/bin/fuzz_pdb -max_total_time=60
```

Both fuzzers build with AddressSanitizer, UndefinedBehaviorSanitizer, and
libFuzzer. `fuzz_pdb` caps each input at 8 MiB and `fuzz_pe` at 1 MiB. The PE
fuzzer exercises PE32 and PE32+ file and module views plus native aliases,
including every directory family.

## Documentation

- [docs/api.md](docs/api.md) — public API reference and semantics.
- [docs/design.md](docs/design.md) — architecture and implementation notes.
- [docs/security.md](docs/security.md) — threat model, validation, and limits.
- [docs/compatibility.md](docs/compatibility.md) — supported formats and limits.

## License

`pepdb` is licensed under the MIT License; see [LICENSE](LICENSE).
The vendored `raw_pdb` copy is licensed under BSD-2-Clause; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
`third_party/raw_pdb/LICENSE`.
