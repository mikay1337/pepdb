#include <peview/pe.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

using namespace Pe;

namespace
{
constexpr std::size_t kMaxEntries = 4096;

template <Arch A, ImgType I>
void exercise(const std::span<const std::uint8_t> bytes) noexcept
{
    PeView<A, I> pe(bytes);
    (void)pe.valid();
    (void)pe.imageBase();
    (void)pe.imageSize();
    (void)pe.entryPoint();

    auto headers = pe.headers();
    (void)headers.valid();
    (void)headers.dos();
    (void)headers.nt();
    (void)headers.opt();
    (void)headers.mod();

    std::size_t guard = 0;
    for (const auto& section : pe.sections())
    {
        if (++guard > kMaxEntries)
            break;
        (void)section;
    }

    for (unsigned int id = 0; id < 16; ++id)
        (void)pe.directory(id);
    (void)pe.template directory<DirExports>();
    (void)pe.template directory<DirImports>();
    (void)pe.template directory<DirDelayedImports>();
    (void)pe.template directory<DirBoundImports>();
    (void)pe.template directory<DirRelocs>();
    (void)pe.template directory<DirExceptions>();
    (void)pe.template directory<DirDebug>();
    (void)pe.template directory<DirTls<detail::resolveArch(A)>>();
    (void)pe.template directory<DirConfig<detail::resolveArch(A)>>();

    (void)pe.template byRva<void>(0);
    (void)pe.template byRva<std::uint32_t>(0x1000);
    (void)pe.template byOffset<void>(0);
    (void)pe.template byOffset<std::uint32_t>(0x100);

    auto imports = pe.imports();
    (void)imports.valid();
    (void)imports.empty();
    (void)imports.descriptor();
    guard = 0;
    for (auto module = imports.begin(); module != imports.end() && guard++ < kMaxEntries; ++module)
    {
        (void)module->valid();
        (void)module->libName();
        (void)module->bound();
        (void)module->importAddressTable();
        (void)module->importLookupTable();
        std::size_t fnGuard = 0;
        for (auto fn = module->begin(); fn != module->end() && fnGuard++ < kMaxEntries; ++fn)
        {
            (void)fn->valid();
            (void)fn->type();
            (void)fn->name();
            (void)fn->ordinal();
            (void)fn->address();
            (void)fn->importAddressTableEntry();
            (void)fn->importLookupTableEntry();
        }
    }

    auto delayed = pe.delayedImports();
    (void)delayed.valid();
    (void)delayed.empty();
    guard = 0;
    for (auto module = delayed.begin(); module != delayed.end() && guard++ < kMaxEntries; ++module)
    {
        (void)module->valid();
        (void)module->moduleName();
        (void)module->importAddressTable();
        (void)module->importNameTable();
        std::size_t fnGuard = 0;
        for (auto fn = module->begin(); fn != module->end() && fnGuard++ < kMaxEntries; ++fn)
        {
            (void)fn->valid();
            (void)fn->type();
            (void)fn->name();
            (void)fn->ordinal();
            (void)fn->address();
            (void)fn->importAddressTableEntry();
            (void)fn->importNameTableEntry();
        }
    }

    auto bound = pe.boundImports();
    (void)bound.valid();
    guard = 0;
    for (auto module = bound.begin(); module != bound.end() && guard++ < kMaxEntries; ++module)
    {
        (void)module->valid();
        (void)module->empty();
        (void)module->libName();
        (void)module->forwardersCount();
        (void)module->forwarders();
        std::size_t fwdGuard = 0;
        for (auto fwd = module->begin(); fwd != module->end() && fwdGuard++ < kMaxEntries; ++fwd)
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
    (void)exports.descriptor();
    (void)exports.tables();
    (void)exports.find("Text");
    (void)exports.find(1u);
    guard = 0;
    for (auto fn = exports.begin(); fn != exports.end() && guard++ < kMaxEntries; ++fn)
    {
        (void)fn->valid();
        (void)fn->type();
        (void)fn->hasName();
        (void)fn->name();
        (void)fn->ordinal();
        (void)fn->address();
        (void)fn->forwarder();
        (void)fn->exportAddressTableEntry();
    }

    auto relocs = pe.relocs();
    (void)relocs.valid();
    guard = 0;
    for (auto page = relocs.begin(); page != relocs.end() && guard++ < kMaxEntries; ++page)
    {
        (void)page->valid();
        (void)page->descriptor();
        (void)page->page();
        (void)page->count();
        std::size_t relocGuard = 0;
        for (auto reloc = page->begin(); reloc != page->end() && relocGuard++ < kMaxEntries; ++reloc)
        {
            (void)reloc->valid();
            if (const auto* const item = reloc->reloc())
            {
                (void)item->type();
                (void)item->offsetInPage;
            }
            (void)reloc->addr();
        }
    }

    auto exceptions = pe.exceptions();
    (void)exceptions.valid();
    (void)exceptions.descriptor();
    guard = 0;
    for (auto fn = exceptions.begin(); fn != exceptions.end() && guard++ < kMaxEntries; ++fn)
    {
        (void)fn->valid();
        (void)fn->runtimeFunction();
    }

    auto tls = pe.tls();
    (void)tls.valid();
    (void)tls.callbackCount();
    (void)tls.callbacks();
    guard = 0;
    for (auto callback = tls.begin(); callback != tls.end() && guard++ < kMaxEntries; ++callback)
    {
        (void)callback->valid();
        (void)callback->callback();
    }

    auto debug = pe.debug();
    (void)debug.valid();
    (void)debug.count();
    (void)debug.debugTable();
    (void)debug.findPdbDebugInfo();
    guard = 0;
    for (auto entry = debug.begin(); entry != debug.end() && guard++ < kMaxEntries; ++entry)
        (void)entry->debugEntry();
}

template <Arch A>
void exerciseFile(const std::span<const std::uint8_t> bytes) noexcept
{
    exercise<A, ImgType::File>(bytes);
    PeHeaders<A> headers(bytes);
    (void)headers.valid();
    (void)headers.dos();
    (void)headers.nt();
    (void)headers.opt();
    (void)headers.mod();
    auto loaded = LoadFromFile(bytes);
    if (loaded)
        (void)loaded->valid();
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size > (1u << 20))
        return 0;

    const auto bytes = std::span<const std::uint8_t>(data, size);
    (void)PeArch::classify(bytes);

    exerciseFile<Arch::X64>(bytes);
    exerciseFile<Arch::X32>(bytes);
    exercise<Arch::X64, ImgType::Module>(bytes);
    exercise<Arch::X32, ImgType::Module>(bytes);
    exerciseFile<Arch::Native>(bytes);
    exercise<Arch::Native, ImgType::Module>(bytes);

    auto loaded = LoadFromModule<Arch::Native>(bytes);
    if (loaded)
        (void)loaded->valid();
    return 0;
}
