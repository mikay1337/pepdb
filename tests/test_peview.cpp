#include "test_support.hpp"

#include <peview/pe.hpp>
#include <peview/peview.hpp>

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace Pe;
using testutil::Writer;

namespace
{
constexpr std::uint64_t kImageBase64 = 0x140000000ull;
constexpr std::uint32_t kImageBase32 = 0x00400000u;

std::size_t ro64(const std::uint32_t rva)
{
    return 0x1400u + static_cast<std::size_t>(rva - 0x2000u);
}

std::size_t ro32(const std::uint32_t rva)
{
    return 0x800u + static_cast<std::size_t>(rva - 0x2000u);
}

std::vector<std::byte> build_pe64_file()
{
    Writer f;
    f.zeros(0x2400);

    // DOS header.
    f.patch_u16(0x00, 0x5A4D);
    f.patch_u32(0x3C, 0x80);

    // NT headers.
    f.patch_u32(0x80, 0x00004550u);
    constexpr std::size_t coff = 0x84;
    f.patch_u16(coff + 0, 0x8664);
    f.patch_u16(coff + 2, 2);
    f.patch_u32(coff + 4, 0x11223344u);
    f.patch_u16(coff + 16, 240);
    f.patch_u16(coff + 18, 0x0022);

    constexpr std::size_t opt = 0x98;
    f.patch_u16(opt + 0, 0x20B);
    f.patch_u8(opt + 2, 14);
    f.patch_u8(opt + 3, 29);
    f.patch_u32(opt + 4, 0x400);
    f.patch_u32(opt + 8, 0x1000);
    f.patch_u32(opt + 16, 0x1010);
    f.patch_u32(opt + 20, 0x1000);
    f.patch_u64(opt + 24, kImageBase64);
    f.patch_u32(opt + 32, 0x1000);
    f.patch_u32(opt + 36, 0x200);
    f.patch_u32(opt + 56, 0x3000);
    f.patch_u32(opt + 60, 0x200);
    f.patch_u16(opt + 68, 3);
    f.patch_u16(opt + 70, 0x8160);
    f.patch_u64(opt + 72, 0x100000);
    f.patch_u64(opt + 80, 0x1000);
    f.patch_u64(opt + 88, 0x100000);
    f.patch_u64(opt + 96, 0x1000);
    f.patch_u32(opt + 108, 16);

    constexpr std::size_t dirs = opt + 112;
    auto set_dir = [&](const std::size_t index, const std::uint32_t rva, const std::uint32_t size) {
        f.patch_u32(dirs + index * 8, rva);
        f.patch_u32(dirs + index * 8 + 4, size);
    };
    set_dir(0, 0x2000, 0x200);  // export
    set_dir(1, 0x2200, 40);     // import
    set_dir(3, 0x2900, 24);     // exception
    set_dir(5, 0x2800, 28);     // reloc
    set_dir(6, 0x2B00, 28);     // debug
    set_dir(9, 0x2A00, 40);     // TLS
    set_dir(10, 0x2C00, 0x100); // load config (intentionally smaller than full struct)
    set_dir(11, 0x2700, 0x100); // bound imports
    set_dir(13, 0x2400, 96);    // delayed imports

    constexpr std::size_t sec = 0x188;
    const auto setName = [&](const std::size_t at, const std::string_view name) {
        for (std::size_t i = 0; i < 8 && i < name.size(); ++i)
            f.data[at + i] = static_cast<std::byte>(name[i]);
    };
    setName(sec, ".text");
    f.patch_u32(sec + 8, 0x1000);
    f.patch_u32(sec + 12, 0x1000);
    f.patch_u32(sec + 16, 0x1000);
    f.patch_u32(sec + 20, 0x400);
    f.patch_u32(sec + 36, 0x60000020);

    const std::size_t sec2 = sec + 40;
    setName(sec2, ".rdata");
    f.patch_u32(sec2 + 8, 0x1000);
    f.patch_u32(sec2 + 12, 0x2000);
    f.patch_u32(sec2 + 16, 0x1000);
    f.patch_u32(sec2 + 20, 0x1400);
    f.patch_u32(sec2 + 36, 0x40000040);

    // Export directory and tables.
    const std::size_t ex = ro64(0x2000);
    f.patch_u32(ex + 12, 0x2080); // Name
    f.patch_u32(ex + 16, 5);      // Base
    f.patch_u32(ex + 20, 3);      // NumberOfFunctions
    f.patch_u32(ex + 24, 2);      // NumberOfNames
    f.patch_u32(ex + 28, 0x2040); // AddressOfFunctions
    f.patch_u32(ex + 32, 0x2050); // AddressOfNames
    f.patch_u32(ex + 36, 0x205C); // AddressOfNameOrdinals
    f.patch_u32(ro64(0x2040) + 0, 0x1010);
    f.patch_u32(ro64(0x2040) + 4, 0x2100); // forwarder inside export dir
    f.patch_u32(ro64(0x2040) + 8, 0x1020);
    f.patch_u32(ro64(0x2050) + 0, 0x2120);
    f.patch_u32(ro64(0x2050) + 4, 0x2130);
    f.patch_u16(ro64(0x205C) + 0, 0);
    f.patch_u16(ro64(0x205C) + 2, 1);
    f.set_cstr(ro64(0x2080), "test.dll");
    f.set_cstr(ro64(0x2100), "KERNEL32.Sleep");
    f.set_cstr(ro64(0x2120), "Alpha");
    f.set_cstr(ro64(0x2130), "Zulu");

    // Import directory (bound TimeDateStamp set so address() exposes IAT values).
    const std::size_t im = ro64(0x2200);
    f.patch_u32(im + 0, 0x2240);
    f.patch_u32(im + 4, 0x12345678u);
    f.patch_u32(im + 12, 0x2300);
    f.patch_u32(im + 16, 0x2260);
    for (std::size_t i = 0; i < 3; ++i)
    {
        const std::uint64_t value = i == 0 ? 0x2340ull : (i == 1 ? 0x8000000000000007ull : 0ull);
        f.patch_u64(ro64(0x2240) + i * 8, value);
        f.patch_u64(ro64(0x2260) + i * 8, value);
    }
    f.set_cstr(ro64(0x2300), "KERNEL32.dll");
    f.patch_u16(ro64(0x2340), 7);
    f.set_cstr(ro64(0x2340) + 2, "CreateFileW");

    // Delayed imports: RVA-based descriptor followed by VA-based descriptor.
    const std::size_t dl = ro64(0x2400);
    f.patch_u32(dl + 0, 1);
    f.patch_u32(dl + 4, 0x2480);
    f.patch_u32(dl + 12, 0x24C0);
    f.patch_u32(dl + 16, 0x24A0);
    f.patch_u32(dl + 28, 0x55667788u);

    const std::size_t dl2 = ro64(0x2420);
    f.patch_u32(dl2 + 0, 1);
    f.patch_u32(dl2 + 4, 0x2680);
    f.patch_u32(dl2 + 12, 0x2640);
    f.patch_u32(dl2 + 16, 0x2620);
    f.patch_u32(dl2 + 28, 0x99AABBCCu);

    f.set_cstr(ro64(0x2480), "DELAY.dll");
    f.patch_u64(ro64(0x24A0) + 0, 0x2500ull);
    f.patch_u64(ro64(0x24A0) + 8, 0x8000000000000009ull);
    f.patch_u64(ro64(0x24C0) + 0, 0x2500ull);
    f.patch_u64(ro64(0x24C0) + 8, 0x8000000000000009ull);
    f.patch_u16(ro64(0x2500), 3);
    f.set_cstr(ro64(0x2500) + 2, "DelayedFunc");

    f.set_cstr(ro64(0x2680), "VA.dll");
    f.patch_u64(ro64(0x2620) + 0, 0x2660ull);
    f.patch_u64(ro64(0x2640) + 0, kImageBase64 + 0x1010ull);
    f.patch_u16(ro64(0x2660), 4);
    f.set_cstr(ro64(0x2660) + 2, "VAFunc");

    // Bound imports.
    const std::size_t bd = ro64(0x2700);
    f.patch_u32(bd + 0, 0x11111111u);
    f.patch_u16(bd + 4, 0x50);
    f.patch_u16(bd + 6, 1);
    f.patch_u32(bd + 8, 0x22222222u);
    f.patch_u16(bd + 12, 0x60);
    f.patch_u16(bd + 14, 0);
    f.patch_u32(bd + 16, 0x33333333u);
    f.patch_u16(bd + 20, 0x70);
    f.patch_u16(bd + 22, 0);
    f.set_cstr(ro64(0x2750), "BOUND.dll");
    f.set_cstr(ro64(0x2760), "FWD.dll");
    f.set_cstr(ro64(0x2770), "SECOND.dll");

    // Base relocations.
    const std::size_t rel = ro64(0x2800);
    f.patch_u32(rel + 0, 0x1000);
    f.patch_u32(rel + 4, 16);
    f.patch_u16(rel + 8, 0xA010);
    f.patch_u16(rel + 10, 0x3010);
    f.patch_u16(rel + 12, 0x0004);
    f.patch_u16(rel + 14, 0x1010);
    f.patch_u32(rel + 16, 0x2000);
    f.patch_u32(rel + 20, 12);
    f.patch_u16(rel + 24, 0xA020);
    f.patch_u16(rel + 26, 0x0000);

    // Exceptions.
    const std::size_t exc = ro64(0x2900);
    f.patch_u32(exc + 0, 0x1000);
    f.patch_u32(exc + 4, 0x1040);
    f.patch_u32(exc + 8, 0x3000);
    f.patch_u32(exc + 12, 0x1050);
    f.patch_u32(exc + 16, 0x1080);
    f.patch_u32(exc + 20, 0x3010);

    // TLS directory and callback array.
    const std::size_t tls = ro64(0x2A00);
    f.patch_u64(tls + 0, kImageBase64 + 0x1000ull);
    f.patch_u64(tls + 8, kImageBase64 + 0x1020ull);
    f.patch_u64(tls + 16, kImageBase64 + 0x1030ull);
    f.patch_u64(tls + 24, kImageBase64 + 0x2A40ull);
    f.patch_u32(tls + 32, 0x10);
    f.patch_u32(tls + 36, 0x12340000u);
    f.patch_u64(ro64(0x2A40) + 0, kImageBase64 + 0x1010ull);
    f.patch_u64(ro64(0x2A40) + 8, kImageBase64 + 0x1020ull);
    f.patch_u64(ro64(0x2A40) + 16, 0);

    // Debug directory with an RSDS CodeView record.
    const std::size_t dbg = ro64(0x2B00);
    f.patch_u32(dbg + 12, K_IMAGE_DEBUG_TYPE_CODEVIEW);
    f.patch_u32(dbg + 16, 24 + 9);
    f.patch_u32(dbg + 20, 0x2B40);
    f.patch_u32(dbg + 24, static_cast<std::uint32_t>(ro64(0x2B40)));
    const std::size_t cv = ro64(0x2B40);
    f.patch_u32(cv + 0, 0x53445352u);
    f.patch_u32(cv + 4, 0x11223344u);
    f.patch_u16(cv + 8, 0x5566);
    f.patch_u16(cv + 10, 0x7788);
    for (int i = 0; i < 8; ++i)
        f.patch_u8(cv + 12 + static_cast<std::size_t>(i), static_cast<std::uint8_t>(i + 1));
    f.patch_u32(cv + 20, 1);
    f.set_cstr(cv + 24, "test.pdb");

    // Load config directory.
    const std::size_t cfg = ro64(0x2C00);
    f.patch_u32(cfg + 0, 0x100);
    f.patch_u32(cfg + 4, 0xAABBCCDDu);

    // Non-zero bytes at the mapped entry point.
    f.patch_u8(0x410, 0x42);
    return f.data;
}

std::vector<std::byte> build_pe32_file()
{
    Writer f;
    f.zeros(0x1000);

    f.patch_u16(0x00, 0x5A4D);
    f.patch_u32(0x3C, 0x40);
    f.patch_u32(0x40, 0x00004550u);

    constexpr std::size_t coff = 0x44;
    f.patch_u16(coff + 0, 0x014C);
    f.patch_u16(coff + 2, 2);
    f.patch_u16(coff + 16, 224);
    f.patch_u16(coff + 18, 0x2102);

    constexpr std::size_t opt = 0x58;
    f.patch_u16(opt + 0, 0x10B);
    f.patch_u32(opt + 16, 0x1010);
    f.patch_u32(opt + 20, 0x1000);
    f.patch_u32(opt + 24, 0x2000);
    f.patch_u32(opt + 28, kImageBase32);
    f.patch_u32(opt + 32, 0x1000);
    f.patch_u32(opt + 36, 0x200);
    f.patch_u32(opt + 56, 0x3000);
    f.patch_u32(opt + 60, 0x200);
    f.patch_u16(opt + 68, 3);
    f.patch_u32(opt + 92, 16);

    constexpr std::size_t dirs = opt + 96;
    auto set_dir = [&](const std::size_t index, const std::uint32_t rva, const std::uint32_t size) {
        f.patch_u32(dirs + index * 8, rva);
        f.patch_u32(dirs + index * 8 + 4, size);
    };
    set_dir(1, 0x2000, 40);
    set_dir(6, 0x2500, 28);
    set_dir(9, 0x2300, 24);
    set_dir(13, 0x2100, 96);

    constexpr std::size_t sec = opt + 224;
    auto setName = [&](const std::size_t at, const std::string_view name) {
        for (std::size_t i = 0; i < 8 && i < name.size(); ++i)
            f.data[at + i] = static_cast<std::byte>(name[i]);
    };
    setName(sec, ".text");
    f.patch_u32(sec + 8, 0x400);
    f.patch_u32(sec + 12, 0x1000);
    f.patch_u32(sec + 16, 0x400);
    f.patch_u32(sec + 20, 0x400);
    f.patch_u32(sec + 36, 0x60000020);

    const std::size_t sec2 = sec + 40;
    setName(sec2, ".rdata");
    f.patch_u32(sec2 + 8, 0x800);
    f.patch_u32(sec2 + 12, 0x2000);
    f.patch_u32(sec2 + 16, 0x800);
    f.patch_u32(sec2 + 20, 0x800);
    f.patch_u32(sec2 + 36, 0x40000040);

    // Import directory.
    const std::size_t im = ro32(0x2000);
    f.patch_u32(im + 0, 0x2040);
    f.patch_u32(im + 12, 0x2080);
    f.patch_u32(im + 16, 0x2060);
    f.patch_u32(ro32(0x2040) + 0, 0x20C0);
    f.patch_u32(ro32(0x2040) + 4, 0x80000003u);
    f.patch_u32(ro32(0x2060) + 0, 0x20C0);
    f.patch_u32(ro32(0x2060) + 4, 0x80000003u);
    f.set_cstr(ro32(0x2080), "USER32.dll");
    f.patch_u16(ro32(0x20C0), 1);
    f.set_cstr(ro32(0x20C0) + 2, "MessageBoxA");

    // Delay import directory.
    const std::size_t dl = ro32(0x2100);
    f.patch_u32(dl + 0, 1);
    f.patch_u32(dl + 4, 0x2180);
    f.patch_u32(dl + 12, 0x21C0);
    f.patch_u32(dl + 16, 0x21A0);
    f.patch_u32(dl + 28, 0x01020304u);
    const std::size_t dl2 = ro32(0x2120);
    f.patch_u32(dl2 + 0, 0); // VA-based descriptor
    f.patch_u32(dl2 + 4, kImageBase32 + 0x2280);
    f.patch_u32(dl2 + 12, kImageBase32 + 0x22C0);
    f.patch_u32(dl2 + 16, kImageBase32 + 0x22A0);
    f.patch_u32(dl2 + 28, 0x05060708u);
    f.set_cstr(ro32(0x2180), "WINMM.dll");
    f.patch_u32(ro32(0x21A0) + 0, 0x2200);
    f.patch_u32(ro32(0x21C0) + 0, 0x2200);
    f.patch_u16(ro32(0x2200), 2);
    f.set_cstr(ro32(0x2200) + 2, "PlaySoundW");
    f.set_cstr(ro32(0x2280), "VADLL.dll");
    f.patch_u32(ro32(0x22A0) + 0, 0x22E0);
    f.patch_u32(ro32(0x22C0) + 0, kImageBase32 + 0x1010);
    f.patch_u16(ro32(0x22E0), 5);
    f.set_cstr(ro32(0x22E0) + 2, "VA32Func");

    // TLS directory with 32-bit callback slots.
    const std::size_t tls = ro32(0x2300);
    f.patch_u32(tls + 0, kImageBase32 + 0x1000);
    f.patch_u32(tls + 4, kImageBase32 + 0x1020);
    f.patch_u32(tls + 8, kImageBase32 + 0x1030);
    f.patch_u32(tls + 12, kImageBase32 + 0x2400);
    f.patch_u32(ro32(0x2400) + 0, kImageBase32 + 0x1010);
    f.patch_u32(ro32(0x2400) + 4, kImageBase32 + 0x1020);

    // Debug directory with an NB10 CodeView record.
    const std::size_t dbg = ro32(0x2500);
    f.patch_u32(dbg + 12, K_IMAGE_DEBUG_TYPE_CODEVIEW);
    f.patch_u32(dbg + 16, 24);
    f.patch_u32(dbg + 20, 0x2540);
    f.patch_u32(dbg + 24, static_cast<std::uint32_t>(ro32(0x2540)));
    const std::size_t cv = ro32(0x2540);
    f.patch_u32(cv + 0, 0x3031424Eu);
    f.patch_u32(cv + 4, 0);
    f.patch_u32(cv + 8, 0x12345678u);
    f.patch_u32(cv + 12, 2);
    f.set_cstr(cv + 16, "old.pdb");

    f.patch_u8(0x410, 0x33);
    return f.data;
}

std::vector<std::byte> build_pe64_module(const std::vector<std::byte>& file)
{
    std::vector<std::byte> module(0x3000, std::byte{0});
    std::memcpy(module.data(), file.data(), 0x400);
    std::memcpy(module.data() + 0x1000, file.data() + 0x400, 0x1000);
    std::memcpy(module.data() + 0x2000, file.data() + 0x1400, 0x1000);
    return module;
}

template <typename View>
void exercise(View& pe)
{
    auto headers = pe.headers();
    (void)headers.dos();
    (void)headers.nt();
    (void)headers.opt();
    (void)headers.mod();
    (void)headers.valid();
    (void)pe.imageBase();
    (void)pe.imageSize();
    (void)pe.entryPoint();
    (void)pe.valid();
    (void)pe.sections();
    for (const auto& section : pe.sections())
        (void)section;

    auto imports = pe.imports();
    (void)imports.valid();
    (void)imports.empty();
    for (auto module = imports.begin(); module != imports.end(); ++module)
    {
        (void)module->valid();
        (void)module->libName();
        (void)module->bound();
        (void)module->importAddressTable();
        (void)module->importLookupTable();
        for (auto function = module->begin(); function != module->end(); ++function)
        {
            (void)function->valid();
            (void)function->type();
            (void)function->name();
            (void)function->ordinal();
            (void)function->address();
            (void)function->importAddressTableEntry();
            (void)function->importLookupTableEntry();
        }
    }

    auto delayed = pe.delayedImports();
    (void)delayed.valid();
    (void)delayed.empty();
    for (auto module = delayed.begin(); module != delayed.end(); ++module)
    {
        (void)module->valid();
        (void)module->moduleName();
        (void)module->importAddressTable();
        (void)module->importNameTable();
        for (auto function = module->begin(); function != module->end(); ++function)
        {
            (void)function->valid();
            (void)function->type();
            (void)function->name();
            (void)function->ordinal();
            (void)function->address();
        }
    }

    auto bound = pe.boundImports();
    (void)bound.valid();
    for (auto module = bound.begin(); module != bound.end(); ++module)
    {
        (void)module->valid();
        (void)module->empty();
        (void)module->libName();
        (void)module->forwardersCount();
        (void)module->forwarders();
        for (auto fwd = module->begin(); fwd != module->end(); ++fwd)
        {
            (void)fwd->valid();
            (void)fwd->libName();
            (void)fwd->timestamp();
        }
    }

    auto exports = pe.exports();
    (void)exports.valid();
    (void)exports.count();
    (void)exports.moduleName();
    (void)exports.ordinalBase();
    (void)exports.find("Alpha");
    (void)exports.find(5u);
    (void)exports.tables();
    for (auto function = exports.begin(); function != exports.end(); ++function)
    {
        (void)function->valid();
        (void)function->type();
        (void)function->hasName();
        (void)function->name();
        (void)function->ordinal();
        (void)function->address();
        (void)function->forwarder();
        (void)function->exportAddressTableEntry();
    }

    auto relocs = pe.relocs();
    (void)relocs.valid();
    for (auto page = relocs.begin(); page != relocs.end(); ++page)
    {
        (void)page->valid();
        (void)page->descriptor();
        (void)page->page();
        (void)page->count();
        for (auto reloc = page->begin(); reloc != page->end(); ++reloc)
        {
            (void)reloc->valid();
            if (const auto* r = reloc->reloc())
            {
                (void)r->type();
                (void)r->offsetInPage;
            }
            (void)reloc->addr();
        }
    }

    auto exceptions = pe.exceptions();
    (void)exceptions.valid();
    for (auto function = exceptions.begin(); function != exceptions.end(); ++function)
    {
        (void)function->valid();
        (void)function->runtimeFunction();
    }

    auto tls = pe.tls();
    (void)tls.valid();
    (void)tls.callbackCount();
    (void)tls.callbacks();
    for (auto callback = tls.begin(); callback != tls.end(); ++callback)
    {
        (void)callback->valid();
        (void)callback->callback();
    }

    auto debug = pe.debug();
    (void)debug.valid();
    (void)debug.count();
    (void)debug.debugTable();
    (void)debug.findPdbDebugInfo();
    for (auto entry = debug.begin(); entry != debug.end(); ++entry)
        (void)entry->debugEntry();

    (void)pe.template byRva<void>(0x1010);
    (void)pe.template byOffset<void>(0);
    (void)pe.directory(K_IMAGE_DIRECTORY_ENTRY_EXPORT);
    (void)pe.template directory<DirImports>();
    (void)pe.template directory<DirDelayedImports>();
    (void)pe.template directory<DirBoundImports>();
    (void)pe.template directory<DirExports>();
    (void)pe.template directory<DirRelocs>();
    (void)pe.template directory<DirExceptions>();
    (void)pe.template directory<DirDebug>();
    (void)pe.template directory<DirTls<View::k_arch>>();
    (void)pe.template directory<DirConfig<View::k_arch>>();
}

TEST(peview_default_and_invalid_inputs_are_safe)
{
    Pe64File empty;
    REQUIRE(!empty.valid());
    REQUIRE(empty.headers().dos() == nullptr);
    REQUIRE(empty.headers().nt() == nullptr);
    REQUIRE(empty.sections().empty());
    REQUIRE(empty.byRva<void>(0) == nullptr);
    REQUIRE(empty.byOffset<void>(0) == nullptr);
    REQUIRE(empty.directory(K_IMAGE_DIRECTORY_ENTRY_EXPORT) == nullptr);
    REQUIRE(!empty.imports().valid());
    REQUIRE(!empty.exports().valid());
    REQUIRE(!empty.relocs().valid());
    REQUIRE(!empty.exceptions().valid());
    REQUIRE(!empty.tls().valid());
    REQUIRE(!empty.debug().valid());
    exercise(empty);

    const std::vector<std::byte> garbage(512, std::byte{0xCC});
    Pe64File bad(testutil::as_bytes(garbage));
    REQUIRE(!bad.valid());
    REQUIRE(PeArch::classify(testutil::as_bytes(garbage)) == Arch::Unknown);
    exercise(bad);
}

TEST(peview_pe64_headers_and_sections)
{
    const auto image = build_pe64_file();
    REQUIRE(PeArch::classify(testutil::as_bytes(image)) == Arch::X64);
    REQUIRE(PeArch::classify(reinterpret_cast<const std::uint8_t*>(image.data()), image.size()) == Arch::X64);

    Pe64File pe{testutil::as_bytes(image)};
    REQUIRE(pe.valid());
    REQUIRE(pe.headers().valid());
    REQUIRE(pe.headers().dos() != nullptr);
    REQUIRE(pe.headers().nt() != nullptr);
    REQUIRE(pe.headers().opt() != nullptr);
    REQUIRE(pe.headers().mod() != nullptr);
    REQUIRE_EQ(pe.headers().dos()->e_magic, 0x5A4Du);
    REQUIRE_EQ(pe.headers().dos()->e_lfanew, 0x80);
    REQUIRE_EQ(pe.headers().nt()->Signature, 0x00004550u);
    REQUIRE_EQ(pe.headers().nt()->FileHeader.Machine, 0x8664u);
    REQUIRE_EQ(pe.headers().nt()->FileHeader.NumberOfSections, 2u);
    REQUIRE_EQ(pe.headers().opt()->Magic, 0x020Bu);
    REQUIRE_EQ(pe.headers().opt()->ImageBase, kImageBase64);
    REQUIRE_EQ(pe.imageBase(), kImageBase64);
    REQUIRE_EQ(pe.imageSize(), 0x3000ul);
    REQUIRE_EQ(pe.entryPoint(), 0x1010ull);

    const auto sections = pe.sections();
    REQUIRE_EQ(sections.size(), std::size_t{2});
    REQUIRE_EQ(std::string_view(sections[0].Name, 5), std::string_view(".text"));
    REQUIRE_EQ(sections[0].VirtualAddress, 0x1000u);
    REQUIRE_EQ(sections[0].PointerToRawData, 0x400u);
    REQUIRE_EQ(sections[1].VirtualAddress, 0x2000u);

    const auto* entry = pe.byRva<std::uint8_t>(0x1010);
    REQUIRE(entry != nullptr);
    REQUIRE_EQ(static_cast<unsigned>(*entry), 0x42u);
    REQUIRE(pe.byRva<std::uint64_t>(0x1011) == nullptr); // alignment not satisfied
    REQUIRE(pe.byRva<std::uint8_t>(0x4000) == nullptr);  // unmapped
    const auto* off = pe.byOffset<std::uint8_t>(0x410);
    REQUIRE(off != nullptr);
    REQUIRE_EQ(static_cast<unsigned>(*off), 0x42u);
    REQUIRE(pe.byOffset<std::uint8_t>(image.size()) == nullptr);

    const auto dir = pe.directory(K_IMAGE_DIRECTORY_ENTRY_EXPORT);
    REQUIRE(dir != nullptr);
    REQUIRE_EQ(dir->VirtualAddress, 0x2000u);
    REQUIRE_EQ(dir->Size, 0x200u);
    REQUIRE(pe.directory(16) == nullptr);

    PeHeaders<Arch::X64> hdr(testutil::as_bytes(image));
    REQUIRE(hdr.valid());
    REQUIRE(hdr.opt() != nullptr);
    REQUIRE_EQ(hdr.opt()->AddressOfEntryPoint, 0x1010u);
    PeHeaders<Arch::X64> hdrPtr(reinterpret_cast<const std::uint8_t*>(image.data()), image.size());
    REQUIRE(hdrPtr.valid());
    PeHeaders<Arch::X32> wrong(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(image.data()), image.size()));
    REQUIRE(!wrong.valid());

    auto loaded = LoadFromFile<Arch::X64>(testutil::as_bytes(image));
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->valid());
    auto loadedNative = LoadFromFile(testutil::as_bytes(image));
    REQUIRE(loadedNative.has_value());

    PeView<Arch::X64, ImgType::Module> notModuleFile{testutil::as_bytes(image)};
    REQUIRE(notModuleFile.valid());
}

TEST(peview_pe64_exports)
{
    const auto image = build_pe64_file();
    Pe64File pe{testutil::as_bytes(image)};
    auto exports = pe.exports();
    REQUIRE(exports.valid());
    REQUIRE_EQ(exports.moduleName(), std::string_view("test.dll"));
    REQUIRE_EQ(exports.ordinalBase(), 5u);
    REQUIRE_EQ(exports.count(), 3u);
    REQUIRE(exports.descriptor() != nullptr);
    REQUIRE(exports.contains(0x2000));
    REQUIRE(exports.contains(0x2100));
    REQUIRE(!exports.contains(0x1010));
    REQUIRE(exports.tables().exportAddressTable != nullptr);
    REQUIRE(exports.tables().namePointerTable != nullptr);
    REQUIRE(exports.tables().nameOrdinalTable != nullptr);

    auto byName = exports.find("Alpha");
    REQUIRE(byName.type() == ExportType::Exact);
    REQUIRE_EQ(byName.ordinal(), 5u);
    REQUIRE(byName.address() != nullptr);
    REQUIRE(byName.forwarder() == nullptr);

    auto forwarded = exports.find(6u);
    REQUIRE(forwarded.type() == ExportType::Forwarder);
    REQUIRE_EQ(forwarded.ordinal(), 6u);
    REQUIRE(forwarded.address() == nullptr);
    REQUIRE_EQ(std::string_view(forwarded.forwarder() ? forwarded.forwarder() : ""),
               std::string_view("KERNEL32.Sleep"));

    auto byOrdinal = exports.find(7u);
    REQUIRE(byOrdinal.type() == ExportType::Exact);
    REQUIRE(byOrdinal.address() != nullptr);
    REQUIRE_EQ(std::string_view(exports.find("Zulu").type() == ExportType::Forwarder ? "fwd" : "bad"),
               std::string_view("fwd"));
    REQUIRE(exports.find("Missing").type() == ExportType::Unknown);
    REQUIRE(exports.find(4u).type() == ExportType::Unknown);
    REQUIRE(exports.find(99u).type() == ExportType::Unknown);
    REQUIRE(exports.find(static_cast<const char*>(nullptr)).type() == ExportType::Unknown);

    std::size_t count = 0;
    for (auto it = exports.begin(); it != exports.end(); ++it)
    {
        REQUIRE(it->valid());
        REQUIRE_EQ(it->ordinal(), 5u + it->index());
        if (it->index() == 0)
        {
            REQUIRE(it->hasName());
            REQUIRE_EQ(std::string_view(it->name()), std::string_view("Alpha"));
        }
        if (it->index() == 1)
        {
            REQUIRE(it->hasName());
            REQUIRE_EQ(std::string_view(it->name()), std::string_view("Zulu"));
            REQUIRE(it->type() == ExportType::Forwarder);
        }
        if (it->index() == 2)
        {
            REQUIRE(!it->hasName());
            REQUIRE(it->name() == nullptr);
            REQUIRE(it->type() == ExportType::Exact);
        }
        ++count;
    }
    REQUIRE_EQ(count, std::size_t{3});
}

TEST(peview_pe64_imports)
{
    const auto image = build_pe64_file();
    Pe64File pe{testutil::as_bytes(image)};
    auto imports = pe.imports();
    REQUIRE(imports.valid());
    REQUIRE(!imports.empty());
    REQUIRE(imports.descriptor().valid());

    std::size_t modules = 0;
    for (auto it = imports.begin(); it != imports.end(); ++it)
    {
        REQUIRE(it->valid());
        REQUIRE_EQ(std::string_view(it->libName()), std::string_view("KERNEL32.dll"));
        REQUIRE(it->bound());
        REQUIRE(it->importAddressTable() != nullptr);
        REQUIRE(it->importLookupTable() != nullptr);
        REQUIRE(it->importLookupTableEntryAt(0) != nullptr);
        REQUIRE(it->importLookupTableEntryAt(2) != nullptr);
        REQUIRE(!it->importLookupTableEntryAt(2)->valid());
        const auto* pastTerminator = it->importLookupTableEntryAt(3);
        REQUIRE(pastTerminator == nullptr || !pastTerminator->valid());

        std::size_t functions = 0;
        for (auto fn = it->begin(); fn != it->end(); ++fn)
        {
            REQUIRE(fn->valid());
            REQUIRE_EQ(fn->index(), static_cast<unsigned int>(functions));
            if (functions == 0)
            {
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE(fn->name() != nullptr);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("CreateFileW"));
                REQUIRE_EQ(fn->name()->Hint, 7u);
                REQUIRE_EQ(fn->address(), 0x2340ull);
                REQUIRE_EQ(fn->ordinal(), 0u);
            }
            else if (functions == 1)
            {
                REQUIRE(fn->type() == ImportType::Ordinal);
                REQUIRE(fn->name() == nullptr);
                REQUIRE_EQ(fn->ordinal(), 7u);
                REQUIRE_EQ(fn->address(), 0x8000000000000007ull);
            }
            ++functions;
        }
        REQUIRE_EQ(functions, std::size_t{2});
        ++modules;
    }
    REQUIRE_EQ(modules, std::size_t{1});
}

TEST(peview_pe64_delayed_and_bound_imports)
{
    const auto image = build_pe64_file();
    Pe64File pe{testutil::as_bytes(image)};

    auto delayed = pe.delayedImports();
    REQUIRE(delayed.valid());
    REQUIRE(!delayed.empty());
    std::size_t modules = 0;
    for (auto it = delayed.begin(); it != delayed.end(); ++it)
    {
        REQUIRE(it->valid());
        const std::string_view lib = it->moduleName() ? it->moduleName() : "";
        REQUIRE(it->importAddressTable() != nullptr);
        REQUIRE(it->importNameTable() != nullptr);
        if (modules == 0)
        {
            REQUIRE_EQ(lib, std::string_view("DELAY.dll"));
            REQUIRE_EQ(it->descriptor()->TimeDateStamp, 0x55667788u);
            std::size_t functions = 0;
            for (auto fn = it->begin(); fn != it->end(); ++fn)
            {
                if (functions == 0)
                {
                    REQUIRE(fn->type() == ImportType::Name);
                    REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("DelayedFunc"));
                    REQUIRE_EQ(fn->address(), 0x2500ull);
                }
                else if (functions == 1)
                {
                    REQUIRE(fn->type() == ImportType::Ordinal);
                    REQUIRE_EQ(fn->ordinal(), 9u);
                    REQUIRE_EQ(fn->address(), 0x8000000000000009ull);
                }
                ++functions;
            }
            REQUIRE_EQ(functions, std::size_t{2});
        }
        else if (modules == 1)
        {
            REQUIRE_EQ(lib, std::string_view("VA.dll"));
            REQUIRE_EQ(it->descriptor()->TimeDateStamp, 0x99AABBCCu);
            std::size_t functions = 0;
            for (auto fn = it->begin(); fn != it->end(); ++fn)
            {
                REQUIRE(fn->valid());
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("VAFunc"));
                REQUIRE_EQ(fn->address(), kImageBase64 + 0x1010ull);
                ++functions;
            }
            REQUIRE_EQ(functions, std::size_t{1});
        }
        ++modules;
    }
    REQUIRE_EQ(modules, std::size_t{2});

    auto bound = pe.boundImports();
    REQUIRE(bound.valid());
    std::size_t boundModules = 0;
    for (auto it = bound.begin(); it != bound.end(); ++it)
    {
        REQUIRE(it->valid());
        if (boundModules == 0)
        {
            REQUIRE_EQ(std::string_view(it->libName()), std::string_view("BOUND.dll"));
            REQUIRE_EQ(it->forwardersCount(), 1u);
            REQUIRE(!it->empty());
            REQUIRE(it->forwarders() != nullptr);
            std::size_t forwarders = 0;
            for (auto fwd = it->begin(); fwd != it->end(); ++fwd)
            {
                REQUIRE(fwd->valid());
                REQUIRE_EQ(std::string_view(fwd->libName()), std::string_view("FWD.dll"));
                REQUIRE_EQ(fwd->timestamp(), 0x22222222u);
                ++forwarders;
            }
            REQUIRE_EQ(forwarders, std::size_t{1});
        }
        else if (boundModules == 1)
        {
            REQUIRE_EQ(std::string_view(it->libName()), std::string_view("SECOND.dll"));
            REQUIRE_EQ(it->descriptor()->TimeDateStamp, 0x33333333u);
            REQUIRE_EQ(it->forwardersCount(), 0u);
            REQUIRE(it->empty());
            REQUIRE(it->forwarders() == nullptr);
        }
        ++boundModules;
    }
    REQUIRE_EQ(boundModules, std::size_t{2});
}

TEST(peview_pe64_relocs_exceptions_tls_debug_config)
{
    const auto image = build_pe64_file();
    Pe64File pe{testutil::as_bytes(image)};

    auto relocs = pe.relocs();
    REQUIRE(relocs.valid());
    std::size_t pages = 0;
    std::size_t relocCount = 0;
    for (auto page = relocs.begin(); page != relocs.end(); ++page)
    {
        REQUIRE(page->valid());
        if (pages == 0)
        {
            REQUIRE_EQ(page->descriptor()->VirtualAddress, 0x1000u);
            REQUIRE_EQ(page->count(), 4u);
            REQUIRE(page->page() != nullptr);
        }
        else if (pages == 1)
        {
            REQUIRE_EQ(page->descriptor()->VirtualAddress, 0x2000u);
            REQUIRE_EQ(page->count(), 2u);
        }
        std::size_t pageRelocIndex = 0;
        for (auto reloc = page->begin(); reloc != page->end(); ++reloc)
        {
            REQUIRE(reloc->valid());
            REQUIRE(reloc->reloc() != nullptr);
            if (pages == 0 && pageRelocIndex == 0)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Dir64);
                REQUIRE_EQ(reloc->reloc()->offsetInPage, 0x10u);
                REQUIRE(reloc->addr() != nullptr);
                REQUIRE_EQ(reloc->addr(), pe.byRva<void>(0x1010));
            }
            else if (pages == 0 && pageRelocIndex == 1)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Highlow);
            }
            else if (pages == 0 && pageRelocIndex == 2)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Absolute);
            }
            else if (pages == 0 && pageRelocIndex == 3)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::High);
            }
            else if (pages == 1 && pageRelocIndex == 0)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Dir64);
            }
            ++pageRelocIndex;
            ++relocCount;
        }
        ++pages;
    }
    REQUIRE_EQ(pages, std::size_t{2});
    REQUIRE_EQ(relocCount, std::size_t{6});

    auto exceptions = pe.exceptions();
    REQUIRE(exceptions.valid());
    std::size_t functions = 0;
    for (auto fn = exceptions.begin(); fn != exceptions.end(); ++fn)
    {
        REQUIRE(fn->valid());
        REQUIRE(fn->runtimeFunction() != nullptr);
        if (functions == 0)
        {
            REQUIRE_EQ(fn->runtimeFunction()->BeginAddress, 0x1000u);
            REQUIRE_EQ(fn->runtimeFunction()->EndAddress, 0x1040u);
        }
        else if (functions == 1)
        {
            REQUIRE_EQ(fn->runtimeFunction()->BeginAddress, 0x1050u);
            REQUIRE_EQ(fn->runtimeFunction()->UnwindInfo.UnwindInfoAddress, 0x3010u);
        }
        ++functions;
    }
    REQUIRE_EQ(functions, std::size_t{2});

    auto tls = pe.tls();
    REQUIRE(tls.valid());
    REQUIRE_EQ(tls.callbackCount(), std::size_t{2});
    REQUIRE(tls.callbacks() != nullptr);
    REQUIRE(tls.callbacks()[0] != nullptr);
    REQUIRE(tls.callbacks()[1] != nullptr);
    REQUIRE(tls.callbacks()[2] == nullptr);
    std::size_t callbacks = 0;
    FnImageTlsCallback firstCallback = nullptr;
    for (auto cb = tls.begin(); cb != tls.end(); ++cb)
    {
        REQUIRE(cb->valid());
        REQUIRE(cb->callback() != nullptr);
        if (callbacks == 0)
        {
            REQUIRE(cb->callback() != nullptr);
            firstCallback = cb->callback();
        }
        else if (callbacks == 1)
        {
            REQUIRE(cb->callback() != nullptr);
            REQUIRE(cb->callback() != firstCallback);
        }
        ++callbacks;
    }
    REQUIRE_EQ(callbacks, std::size_t{2});

    auto debug = pe.debug();
    REQUIRE(debug.valid());
    REQUIRE_EQ(debug.count(), 1u);
    std::size_t entries = 0;
    for (auto entry = debug.begin(); entry != debug.end(); ++entry)
    {
        REQUIRE(entry->valid());
        REQUIRE(entry->debugEntry() != nullptr);
        REQUIRE_EQ(entry->debugEntry()->Type, K_IMAGE_DEBUG_TYPE_CODEVIEW);
        REQUIRE_EQ(entry->debugEntry()->SizeOfData, 33u);
        ++entries;
    }
    REQUIRE_EQ(entries, std::size_t{1});

    const auto* cv = debug.findPdbDebugInfo();
    REQUIRE(cv != nullptr);
    REQUIRE(cv->magic == CodeView::CodeViewMagic::pdb70);
    REQUIRE_EQ(cv->pdb70.guid.Data1, 0x11223344u);
    REQUIRE_EQ(cv->pdb70.guid.Data2, 0x5566u);
    REQUIRE_EQ(cv->pdb70.guid.Data3, 0x7788u);
    REQUIRE_EQ(cv->pdb70.age, 1u);
    REQUIRE_EQ(std::string_view(cv->pdb70.pdbName), std::string_view("test.pdb"));

    const auto cfgDesc = pe.directory<DirConfig<Arch::X64>>();
    REQUIRE(cfgDesc.valid());
    REQUIRE(cfgDesc.ptr != nullptr);
    REQUIRE_EQ(cfgDesc.size, 0x100ul);
    REQUIRE_EQ(cfgDesc.ptr->Size, 0x100u);
    REQUIRE_EQ(cfgDesc.ptr->TimeDateStamp, 0xAABBCCDDu);
}

TEST(peview_pe32_imports_delay_tls_codeview_nb10)
{
    const auto image = build_pe32_file();
    REQUIRE(PeArch::classify(testutil::as_bytes(image)) == Arch::X32);
    Pe32File pe{testutil::as_bytes(image)};
    REQUIRE(pe.valid());
    REQUIRE(pe.headers().nt() != nullptr);
    REQUIRE_EQ(pe.headers().nt()->OptionalHeader.Magic, 0x010Bu);
    REQUIRE_EQ(pe.imageBase(), static_cast<unsigned long long>(kImageBase32));
    REQUIRE_EQ(pe.entryPoint(), 0x1010ull);

    // PE32 imports use 4-byte thunk slots.
    auto imports = pe.imports();
    REQUIRE(imports.valid());
    std::size_t modules = 0;
    for (auto it = imports.begin(); it != imports.end(); ++it)
    {
        REQUIRE_EQ(std::string_view(it->libName()), std::string_view("USER32.dll"));
        std::size_t functions = 0;
        for (auto fn = it->begin(); fn != it->end(); ++fn)
        {
            if (functions == 0)
            {
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("MessageBoxA"));
                REQUIRE_EQ(fn->name()->Hint, 1u);
            }
            else if (functions == 1)
            {
                REQUIRE(fn->type() == ImportType::Ordinal);
                REQUIRE_EQ(fn->ordinal(), 3u);
                REQUIRE_EQ(fn->importLookupTableEntry()->raw, 0x80000003u);
            }
            ++functions;
        }
        REQUIRE_EQ(functions, std::size_t{2});
        ++modules;
    }
    REQUIRE_EQ(modules, std::size_t{1});

    auto delayed = pe.delayedImports();
    REQUIRE(delayed.valid());
    std::size_t delayedModules = 0;
    for (auto it = delayed.begin(); it != delayed.end(); ++it)
    {
        if (delayedModules == 0)
        {
            REQUIRE_EQ(std::string_view(it->moduleName()), std::string_view("WINMM.dll"));
            std::size_t functions = 0;
            for (auto fn = it->begin(); fn != it->end(); ++fn)
            {
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("PlaySoundW"));
                ++functions;
            }
            REQUIRE_EQ(functions, std::size_t{1});
        }
        else if (delayedModules == 1)
        {
            REQUIRE_EQ(std::string_view(it->moduleName()), std::string_view("VADLL.dll"));
            std::size_t functions = 0;
            for (auto fn = it->begin(); fn != it->end(); ++fn)
            {
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("VA32Func"));
                REQUIRE_EQ(fn->address(), static_cast<unsigned long long>(kImageBase32 + 0x1010));
                ++functions;
            }
            REQUIRE_EQ(functions, std::size_t{1});
        }
        ++delayedModules;
    }
    REQUIRE_EQ(delayedModules, std::size_t{2});

    auto tls = pe.tls();
    REQUIRE(tls.valid());
    REQUIRE_EQ(tls.callbackCount(), std::size_t{2});
    std::size_t callbacks = 0;
    for (auto cb = tls.begin(); cb != tls.end(); ++cb)
    {
        REQUIRE(cb->callback() != nullptr);
        ++callbacks;
    }
    REQUIRE_EQ(callbacks, std::size_t{2});
    REQUIRE_EQ(tls.callbacks()[0] != nullptr, true);

    auto debug = pe.debug();
    const auto* cv = debug.findPdbDebugInfo();
    REQUIRE(cv != nullptr);
    REQUIRE(cv->magic == CodeView::CodeViewMagic::pdb20);
    REQUIRE_EQ(cv->pdb20.offset, 0u);
    REQUIRE_EQ(cv->pdb20.signature, 0x12345678u);
    REQUIRE_EQ(cv->pdb20.age, 2u);
    REQUIRE_EQ(std::string_view(cv->pdb20.pdbName), std::string_view("old.pdb"));

    Pe64File wrongWidth{testutil::as_bytes(image)};
    REQUIRE(!wrongWidth.valid());
    exercise(pe);
}

TEST(peview_module_view_maps_rvas_directly)
{
    const auto file = build_pe64_file();
    const auto module = build_pe64_module(file);
    Pe64Module pe{testutil::as_bytes(module)};
    REQUIRE(pe.valid());
    REQUIRE(pe.byRva<std::uint8_t>(0x1010) != nullptr);

    auto loaded = LoadFromModule<Arch::X64>(testutil::as_bytes(module));
    REQUIRE(loaded.has_value());
    REQUIRE(loaded->valid());

    auto exports = pe.exports();
    REQUIRE(exports.valid());
    auto alpha = exports.find("Alpha");
    REQUIRE(alpha.type() == ExportType::Exact);
    REQUIRE(alpha.address() != nullptr);
    REQUIRE_EQ(alpha.ordinal(), 5u);
    REQUIRE_EQ(std::string_view(exports.find(6u).forwarder()), std::string_view("KERNEL32.Sleep"));

    auto imports = pe.imports();
    REQUIRE(imports.valid());
    std::size_t imported = 0;
    for (auto it = imports.begin(); it != imports.end(); ++it)
    {
        REQUIRE_EQ(std::string_view(it->libName()), std::string_view("KERNEL32.dll"));
        for (auto fn = it->begin(); fn != it->end(); ++fn)
            ++imported;
    }
    REQUIRE_EQ(imported, std::size_t{2});

    auto delayed = pe.delayedImports();
    REQUIRE(delayed.valid());
    std::size_t delayedModules = 0;
    for (auto it = delayed.begin(); it != delayed.end(); ++it)
        ++delayedModules;
    REQUIRE_EQ(delayedModules, std::size_t{2});

    auto tls = pe.tls();
    REQUIRE(tls.valid());
    REQUIRE_EQ(tls.callbackCount(), std::size_t{2});
    for (auto cb = tls.begin(); cb != tls.end(); ++cb)
        REQUIRE(cb->callback() != nullptr);

    auto debug = pe.debug();
    REQUIRE(debug.findPdbDebugInfo() != nullptr);
    REQUIRE_EQ(std::string_view(debug.findPdbDebugInfo()->pdb70.pdbName), std::string_view("test.pdb"));

    auto relocs = pe.relocs();
    REQUIRE(relocs.valid());
    std::size_t pages = 0;
    for (auto page = relocs.begin(); page != relocs.end(); ++page)
        ++pages;
    REQUIRE_EQ(pages, std::size_t{2});

    exercise(pe);
}

TEST(peview_truncated_and_corrupt_inputs_are_safe)
{
    const auto image = build_pe64_file();
    const std::size_t cuts[] = {0,   1,    2,    63,   64,   0x3D, 0x40, 0x7F, 0x80, 0x84, 0x98,
                                0xC0, 0x100, 0x188, 0x1D8, 0x200, 0x400, 0x410, 0x1000, 0x1400, 0x2000, image.size() - 1};
    for (const std::size_t cut : cuts)
    {
        Pe64File pe(std::span<const std::byte>(image.data(), cut));
        exercise(pe);
        if (cut < 0x1D8)
            REQUIRE(!pe.valid());
    }

    // Corrupt directory/tables/headers but stay within bounds.
    auto corrupt = image;
    Writer w;
    w.data = corrupt;
    // Huge table counts and out-of-range RVAs.
    w.patch_u32(ro64(0x2000) + 20, 0xFFFFFFFFu); // NumberOfFunctions
    w.patch_u32(ro64(0x2000) + 24, 0xFFFFFFFFu); // NumberOfNames
    w.patch_u32(ro64(0x2000) + 28, 0xFFFFFFF0u); // AddressOfFunctions
    w.patch_u32(ro64(0x2200) + 0, 0xFFFFFFF0u);  // OriginalFirstThunk
    w.patch_u32(ro64(0x2200) + 12, 0xFFFFFFF0u); // Name
    w.patch_u32(ro64(0x2200) + 16, 0xFFFFFFF0u); // FirstThunk
    w.patch_u32(ro64(0x2400) + 4, 0xFFFFFFF0u);  // delay name
    w.patch_u32(ro64(0x2800) + 4, 0xFFFFFFF0u);  // reloc block size
    w.patch_u32(ro64(0x2B00) + 16, 0xFFFFFFF0u); // codeview size
    w.patch_u32(ro64(0x2B00) + 20, 0xFFFFFFF0u); // codeview RVA
    w.patch_u32(ro64(0x2B00) + 24, 0xFFFFFFF0u); // codeview raw pointer
    w.patch_u32(ro64(0x2A00) + 24, static_cast<std::uint32_t>(kImageBase64 + 0xFFFFFFF0ull)); // TLS callbacks
    w.patch_u32(ro64(0x2900) + 0, 0); // zero begin address terminates exception iteration
    w.patch_u32(ro64(0x2700) + 6, 0xFFFFu); // huge forwarder count
    corrupt = w.data;
    Pe64File bad{testutil::as_bytes(corrupt)};
    REQUIRE(bad.valid());
    exercise(bad);
    REQUIRE(!bad.exports().valid());
    REQUIRE(bad.exports().find("Alpha").type() == ExportType::Unknown);
    REQUIRE(!bad.imports().empty()); // descriptor is still readable, entries fail safely
    REQUIRE(bad.debug().findPdbDebugInfo() == nullptr);
    REQUIRE_EQ(bad.tls().callbackCount(), std::size_t{0});

    // Malformed strings: replace a string terminator with non-zero bytes and
    // fill the rest of the backing section to ensure bounded scans fail.
    auto noNul = image;
    Writer w2;
    w2.data = noNul;
    for (std::size_t i = 0; i < 0x1000; ++i)
        w2.patch_u8(ro64(0x2000) + i, static_cast<std::uint8_t>('A'));
    // Rebuild the export header/tables but leave names unterminated.
    const std::size_t ex = ro64(0x2000);
    w2.patch_u32(ex + 12, 0x2080);
    w2.patch_u32(ex + 16, 5);
    w2.patch_u32(ex + 20, 1);
    w2.patch_u32(ex + 24, 1);
    w2.patch_u32(ex + 28, 0x2040);
    w2.patch_u32(ex + 32, 0x2050);
    w2.patch_u32(ex + 36, 0x205C);
    w2.patch_u32(ro64(0x2040), 0x1010);
    w2.patch_u32(ro64(0x2050), 0x2120);
    w2.patch_u16(ro64(0x205C), 0);
    w2.data[ro64(0x2080)] = std::byte{'A'};
    w2.data[ro64(0x2120)] = std::byte{'A'};
    noNul = w2.data;
    Pe64File badStrings{testutil::as_bytes(noNul)};
    REQUIRE(badStrings.valid());
    auto exView = badStrings.exports();
    REQUIRE(exView.moduleName() == nullptr);
    REQUIRE(exView.find("Alpha").type() == ExportType::Unknown);
    exercise(badStrings);

    // Misaligned directory VA.
    auto misaligned = image;
    Writer w3;
    w3.data = misaligned;
    w3.patch_u32(0x108 + 0, 0x2001); // export directory RVA
    misaligned = w3.data;
    Pe64File badDir{testutil::as_bytes(misaligned)};
    REQUIRE(badDir.valid());
    REQUIRE(!badDir.exports().valid());
    REQUIRE(!badDir.directory<DirExports>().valid());

    // Overlapping/invalid section bounds.
    auto badSections = image;
    Writer w4;
    w4.data = badSections;
    w4.patch_u32(0x188 + 20, 0xFFFFFFF0u); // .text raw pointer
    w4.patch_u32(0x188 + 16, 0xFFFFFFF0u); // .text raw size
    w4.patch_u32(0x1B0 + 20, 0xFFFFFFF0u);
    badSections = w4.data;
    Pe64File badSec{testutil::as_bytes(badSections)};
    REQUIRE(badSec.valid());
    REQUIRE(badSec.byRva<std::uint8_t>(0x1010) == nullptr);
    exercise(badSec);
}

TEST(peview_copy_move_and_pointer_lifetime)
{
    std::optional<Pe64File> source;
    {
        const auto image = build_pe64_file();
        source.emplace(testutil::as_bytes(image));
        REQUIRE(source->valid());
    }
    Pe64File copy = *source;
    Pe64File moved = std::move(*source);
    REQUIRE(copy.valid());
    REQUIRE(moved.valid());
    REQUIRE(copy.exports().valid());
    const char* const name = copy.exports().moduleName();
    REQUIRE(name != nullptr);
    REQUIRE_EQ(std::string_view(name), std::string_view("test.dll"));
    REQUIRE_EQ(std::string_view(copy.imports().begin()->libName()), std::string_view("KERNEL32.dll"));

    // Original source objects can be destroyed without invalidating the copy.
    Pe64File assigned;
    assigned = copy;
    source.reset();
    REQUIRE(assigned.valid());
    REQUIRE_EQ(std::string_view(assigned.exports().moduleName()), std::string_view("test.dll"));

    // PeHeaders retains its own independent model.
    auto headersOwner = [&]() {
        const auto image = build_pe64_file();
        return PeHeaders<Arch::X64>(testutil::as_bytes(image));
    }();
    REQUIRE(headersOwner.valid());
    REQUIRE(headersOwner.opt() != nullptr);
    REQUIRE_EQ(headersOwner.opt()->AddressOfEntryPoint, 0x1010u);
}

TEST(peview_native_arch_aliases_and_align_helpers)
{
    const auto image = build_pe64_file();
    PeView<Arch::Native, ImgType::File> native{testutil::as_bytes(image)};
    (void)native.headers().dos();
    (void)native.imports();
    (void)native.delayedImports();
    (void)native.boundImports();
    (void)native.exports();
    (void)native.relocs();
    (void)native.exceptions();
    (void)native.tls();
    (void)native.debug();
    if constexpr (sizeof(void*) == 8)
    {
        REQUIRE(native.valid());
        REQUIRE_EQ(Pe::detail::resolveArch(Arch::Native), Arch::X64);
        REQUIRE_EQ(Pe::detail::resolveArch(Arch::Inverse), Arch::X32);
    }

    static_assert(Align::alignDown<std::uint32_t>(0x1234u, 0x100u) == 0x1200u);
    static_assert(Align::alignUp<std::uint32_t>(0x1201u, 0x100u) == 0x1300u);
    static_assert(Align::alignUp<std::uint32_t>(0u, 0x100u) == 0u);
    static_assert(sizeof(ImageDosHeader) == 64);
    static_assert(sizeof(ImageSectionHeader) == 40);
    static_assert(sizeof(ImageImportDescriptor) == 20);
    static_assert(sizeof(ImageDelayloadDescriptor) == 32);
    static_assert(sizeof(ImageBoundImportDescriptor) == 8);
    static_assert(sizeof(ImageExportDirectory) == 40);
    static_assert(sizeof(ImageDebugDirectory) == 28);
    static_assert(sizeof(Reloc) == 2);
}

TEST(peview_import_fallback_reloc_types_and_directory_edge_cases)
{
    const auto image = build_pe64_file();

    // OriginalFirstThunk == 0 falls back to FirstThunk.
    {
        Writer w;
        w.data = image;
        w.patch_u32(ro64(0x2200) + 0, 0);
        Pe64File pe(testutil::as_bytes(w.data));
        REQUIRE(pe.valid());
        auto imports = pe.imports();
        REQUIRE(imports.valid());
        auto module = imports.begin();
        REQUIRE(module != imports.end());
        REQUIRE(module->importLookupTable() == module->importAddressTable());
        std::size_t functions = 0;
        for (auto fn = module->begin(); fn != module->end(); ++fn)
        {
            if (functions == 0)
            {
                REQUIRE(fn->type() == ImportType::Name);
                REQUIRE(fn->name() != nullptr);
                REQUIRE_EQ(std::string_view(fn->name()->Name), std::string_view("CreateFileW"));
            }
            else
            {
                REQUIRE(fn->type() == ImportType::Ordinal);
                REQUIRE_EQ(fn->ordinal(), 7u);
            }
            ++functions;
        }
        REQUIRE_EQ(functions, std::size_t{2});
    }

    // Remaining relocation type mappings.
    {
        Writer w;
        w.data = image;
        w.patch_u16(ro64(0x2800) + 12, 0x2004); // Low, offset 4
        w.patch_u16(ro64(0x2800) + 14, 0x400A); // Highadj, offset A
        Pe64File pe(testutil::as_bytes(w.data));
        auto relocs = pe.relocs();
        REQUIRE(relocs.valid());
        auto page = relocs.begin();
        REQUIRE(page != relocs.end());
        std::size_t index = 0;
        for (auto reloc = page->begin(); reloc != page->end(); ++reloc)
        {
            if (index == 2)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Low);
                REQUIRE_EQ(reloc->reloc()->offsetInPage, 4u);
            }
            else if (index == 3)
            {
                REQUIRE(reloc->reloc()->type() == RelocType::Highadj);
                REQUIRE_EQ(reloc->reloc()->offsetInPage, 0xAu);
            }
            ++index;
        }
        REQUIRE_EQ(index, std::size_t{4});
    }

    // Debug directories smaller than one entry are invalid and expose no CodeView data.
    {
        Writer w;
        w.data = image;
        w.patch_u32(0x108 + 6 * 8 + 4, 27); // debug directory declared size
        Pe64File pe(testutil::as_bytes(w.data));
        REQUIRE(pe.valid());
        REQUIRE(pe.directory<DirDebug>().valid());
        REQUIRE_EQ(pe.directory<DirDebug>().size, 27ul);
        REQUIRE(!pe.debug().valid());
        REQUIRE(pe.debug().findPdbDebugInfo() == nullptr);
        exercise(pe);
    }

    // Empty byte spans/pointers do not construct invalid spans.
    {
        const std::span<const std::byte> emptyBytes;
        REQUIRE(PeArch::classify(emptyBytes) == Arch::Unknown);
        REQUIRE(PeArch::classify(nullptr, 0) == Arch::Unknown);
        REQUIRE(!PeHeaders<Arch::X64>(emptyBytes).valid());
        REQUIRE(!(PeView<Arch::X64, ImgType::File>(emptyBytes).valid()));
        REQUIRE(!LoadFromFile(emptyBytes).has_value());
        REQUIRE(!LoadFromModule(emptyBytes).has_value());
        REQUIRE(!LoadFromFile(static_cast<const std::uint8_t*>(nullptr), 0).has_value());
    }
}
} // namespace
