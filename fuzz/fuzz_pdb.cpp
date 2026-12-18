#include <pdbview/pdbview.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size > (8u << 20))
        return 0;

    const auto bytes = std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), size);
    auto parsed = pdbview::PdbView::parse(bytes);
    if (!parsed)
        return 0;

    const pdbview::PdbView& pdb = *parsed;
    (void)pdb.bytes();
    (void)pdb.info();
    (void)pdb.stats();
    (void)pdb.modules();
    (void)pdb.symbols();
    (void)pdb.public_symbols();
    (void)pdb.global_symbols();
    (void)pdb.module_symbols();
    (void)pdb.find_symbol("main");
    if (auto structs = pdb.structs(); structs)
    {
        for (const pdbview::StructInfo& info : *structs)
            (void)info.fields.size();
    }
    (void)pdb.find_struct("Point");
    if (auto enums = pdb.enums(); enums)
    {
        for (const pdbview::EnumInfo& info : *enums)
            (void)info.values.size();
    }
    (void)pdb.find_enum("Color");
    return 0;
}
