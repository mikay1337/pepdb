#include <peview/pe.hpp>
#include <pdbview/pdbview.hpp>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <span>
#include <vector>

namespace
{
bool read_file(const char* const path, std::vector<std::uint8_t>& out)
{
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream)
    {
        return false;
    }
    const std::streamoff size = stream.tellg();
    if (size < 0)
    {
        return false;
    }
    out.resize(static_cast<std::size_t>(size));
    stream.seekg(0, std::ios::beg);
    if (size != 0 && !stream.read(reinterpret_cast<char*>(out.data()), size))
    {
        return false;
    }
    return true;
}

template <Pe::Arch A>
void print_pe(const char* const path, const std::span<const std::uint8_t> bytes)
{
    Pe::PeView<A, Pe::ImgType::File> pe(bytes);
    if (!pe.valid())
    {
        std::printf("%s: invalid PE image\n", path);
        return;
    }

    const char* const arch = (A == Pe::Arch::X64) ? "PE32+" : "PE32";
    std::printf("%s: %s, %zu section(s), image base 0x%llX, entry point 0x%llX\n", path, arch,
                pe.sections().size(), pe.imageBase(), pe.entryPoint());

    auto importView = pe.imports();
    std::size_t imports = 0;
    for (auto it = importView.begin(); it != importView.end(); ++it)
    {
        ++imports;
    }
    std::printf("  import libraries: %zu\n", imports);
    auto exportView = pe.exports();
    std::printf("  exports: %u\n", exportView.count());
    auto tlsView = pe.tls();
    std::printf("  TLS callbacks: %zu\n", tlsView.callbackCount());
    if (const auto* const pdb = pe.debug().findPdbDebugInfo())
    {
        const char* const name =
            pdb->magic == Pe::CodeView::CodeViewMagic::pdb70 ? pdb->pdb70.pdbName : pdb->pdb20.pdbName;
        std::printf("  PDB: %s\n", name ? name : "");
    }
}
} // namespace

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        std::printf("usage: %s <file.exe|file.dll|file.pdb> ...\n", argv[0]);
        return 2;
    }

    int status = 0;
    for (int i = 1; i < argc; ++i)
    {
        const char* const path = argv[i];
        std::vector<std::uint8_t> bytes;
        if (!read_file(path, bytes))
        {
            std::printf("%s: error: unable to read file\n", path);
            status = 1;
            continue;
        }

        const std::span<const std::uint8_t> span(bytes.data(), bytes.size());
        const Pe::Arch arch = Pe::PeArch::classify(span);
        if (arch == Pe::Arch::X32)
        {
            print_pe<Pe::Arch::X32>(path, span);
            continue;
        }
        if (arch == Pe::Arch::X64)
        {
            print_pe<Pe::Arch::X64>(path, span);
            continue;
        }

        auto pdb = pdbview::PdbFile::open(path);
        if (!pdb)
        {
            std::printf("%s: error: %s\n", path, pdb.error().message.c_str());
            status = 1;
            continue;
        }
        const pdbview::PdbView view = pdb->view();
        auto stats = view.stats();
        if (!stats)
        {
            std::printf("%s: PDB error: %s\n", path, stats.error().message.c_str());
            status = 1;
            continue;
        }
        std::printf("%s: PDB age %u, %zu type(s), %zu module(s), %zu public symbol(s)\n", path, view.info().age,
                    stats->type_count, stats->module_count, stats->public_symbol_count);
    }
    return status;
}
