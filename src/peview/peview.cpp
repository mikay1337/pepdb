#include "peview/pe.hpp"

#include "common/byte_reader.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace Pe::detail
{
struct Model
{
    std::vector<std::uint8_t> image;
    Arch requestedArch = Arch::Unknown;
    Arch resolvedArch = Arch::Unknown;
    bool want64 = false;
    bool module = false;
    bool headerValid = false;

    ImageDosHeader dos{};
    ImageNtHeaders32 nt32{};
    ImageNtHeaders64 nt64{};
    std::vector<ImageSectionHeader> sections;

    std::vector<FnImageTlsCallback> tlsCallbacks;
    std::vector<Rva> tlsCallbackRvas;
    std::vector<std::vector<std::uint8_t>> codeViewBlobs;

    bool mapRvaToOffset(const Rva rva, const std::size_t needed, std::size_t& outOffset,
                        std::size_t& outAvailable) const noexcept
    {
        if (module)
        {
            if (rva >= image.size())
                return false;
            outOffset = rva;
            outAvailable = image.size() - rva;
            return needed <= outAvailable;
        }

        if (headerValid)
        {
            const auto sizeOfHeaders = want64 ? nt64.OptionalHeader.SizeOfHeaders : nt32.OptionalHeader.SizeOfHeaders;
            if (sizeOfHeaders != 0 && rva < sizeOfHeaders && rva < image.size())
            {
                outOffset = rva;
                const std::size_t headerBacking =
                    std::min<std::size_t>(static_cast<std::size_t>(sizeOfHeaders), image.size());
                outAvailable = headerBacking - rva;
                return needed <= outAvailable;
            }
        }

        for (const ImageSectionHeader& sec : sections)
        {
            if (rva < sec.VirtualAddress)
                continue;
            const std::uint64_t delta = static_cast<std::uint64_t>(rva) - sec.VirtualAddress;
            const std::uint64_t virtualSize = sec.Misc.VirtualSize;
            if (virtualSize != 0 && delta >= virtualSize)
                continue;
            if (delta >= sec.SizeOfRawData)
                continue;
            const std::uint64_t fileOffset = static_cast<std::uint64_t>(sec.PointerToRawData) + delta;
            if (fileOffset >= image.size())
                continue;
            const std::uint64_t rawRemaining = static_cast<std::uint64_t>(sec.SizeOfRawData) - delta;
            const std::uint64_t fileRemaining = image.size() - fileOffset;
            const std::uint64_t available = std::min(rawRemaining, fileRemaining);
            outOffset = static_cast<std::size_t>(fileOffset);
            outAvailable = static_cast<std::size_t>(available);
            return needed <= outAvailable;
        }
        return false;
    }
};

namespace
{
using pepdb::detail::ByteReader;

ByteReader make_reader(const std::vector<std::uint8_t>& image) noexcept
{
    return ByteReader(std::span<const std::byte>(reinterpret_cast<const std::byte*>(image.data()), image.size()));
}

std::uint64_t read_u64(const ByteReader& reader, const std::size_t offset) noexcept
{
    return reader.u64(offset).value_or(0);
}

void parse_dos_header(const ByteReader& reader, ImageDosHeader& dos)
{
    dos.e_magic = reader.u16(0x00).value_or(0);
    dos.e_cblp = reader.u16(0x02).value_or(0);
    dos.e_cp = reader.u16(0x04).value_or(0);
    dos.e_crlc = reader.u16(0x06).value_or(0);
    dos.e_cparhdr = reader.u16(0x08).value_or(0);
    dos.e_minalloc = reader.u16(0x0A).value_or(0);
    dos.e_maxalloc = reader.u16(0x0C).value_or(0);
    dos.e_ss = reader.u16(0x0E).value_or(0);
    dos.e_sp = reader.u16(0x10).value_or(0);
    dos.e_csum = reader.u16(0x12).value_or(0);
    dos.e_ip = reader.u16(0x14).value_or(0);
    dos.e_cs = reader.u16(0x16).value_or(0);
    dos.e_lfarlc = reader.u16(0x18).value_or(0);
    dos.e_ovno = reader.u16(0x1A).value_or(0);
    for (int i = 0; i < 4; ++i)
        dos.e_res[i] = reader.u16(0x1C + static_cast<std::size_t>(i) * 2).value_or(0);
    dos.e_oemid = reader.u16(0x24).value_or(0);
    dos.e_oeminfo = reader.u16(0x26).value_or(0);
    for (int i = 0; i < 10; ++i)
        dos.e_res2[i] = reader.u16(0x28 + static_cast<std::size_t>(i) * 2).value_or(0);
    dos.e_lfanew = static_cast<std::int32_t>(reader.u32(0x3C).value_or(0));
}

ImageFileHeader parse_file_header(const ByteReader& reader, const std::size_t at) noexcept
{
    ImageFileHeader fh{};
    fh.Machine = reader.u16(at + 0).value_or(0);
    fh.NumberOfSections = reader.u16(at + 2).value_or(0);
    fh.TimeDateStamp = reader.u32(at + 4).value_or(0);
    fh.PointerToSymbolTable = reader.u32(at + 8).value_or(0);
    fh.NumberOfSymbols = reader.u32(at + 12).value_or(0);
    fh.SizeOfOptionalHeader = reader.u16(at + 16).value_or(0);
    fh.Characteristics = reader.u16(at + 18).value_or(0);
    return fh;
}

void parse_optional32(const ByteReader& reader, const std::size_t opt, const std::size_t optSize,
                      ImageOptionalHeader32& o)
{
    o.Magic = reader.u16(opt + 0).value_or(0);
    o.MajorLinkerVersion = reader.u8(opt + 2).value_or(0);
    o.MinorLinkerVersion = reader.u8(opt + 3).value_or(0);
    o.SizeOfCode = reader.u32(opt + 4).value_or(0);
    o.SizeOfInitializedData = reader.u32(opt + 8).value_or(0);
    o.SizeOfUninitializedData = reader.u32(opt + 12).value_or(0);
    o.AddressOfEntryPoint = reader.u32(opt + 16).value_or(0);
    o.BaseOfCode = reader.u32(opt + 20).value_or(0);
    o.BaseOfData = reader.u32(opt + 24).value_or(0);
    o.ImageBase = reader.u32(opt + 28).value_or(0);
    o.SectionAlignment = reader.u32(opt + 32).value_or(0);
    o.FileAlignment = reader.u32(opt + 36).value_or(0);
    o.MajorOperatingSystemVersion = reader.u16(opt + 40).value_or(0);
    o.MinorOperatingSystemVersion = reader.u16(opt + 42).value_or(0);
    o.MajorImageVersion = reader.u16(opt + 44).value_or(0);
    o.MinorImageVersion = reader.u16(opt + 46).value_or(0);
    o.MajorSubsystemVersion = reader.u16(opt + 48).value_or(0);
    o.MinorSubsystemVersion = reader.u16(opt + 50).value_or(0);
    o.Win32VersionValue = reader.u32(opt + 52).value_or(0);
    o.SizeOfImage = reader.u32(opt + 56).value_or(0);
    o.SizeOfHeaders = reader.u32(opt + 60).value_or(0);
    o.CheckSum = reader.u32(opt + 64).value_or(0);
    o.Subsystem = reader.u16(opt + 68).value_or(0);
    o.DllCharacteristics = reader.u16(opt + 70).value_or(0);
    o.SizeOfStackReserve = reader.u32(opt + 72).value_or(0);
    o.SizeOfStackCommit = reader.u32(opt + 76).value_or(0);
    o.SizeOfHeapReserve = reader.u32(opt + 80).value_or(0);
    o.SizeOfHeapCommit = reader.u32(opt + 84).value_or(0);
    o.LoaderFlags = reader.u32(opt + 88).value_or(0);
    o.NumberOfRvaAndSizes = reader.u32(opt + 92).value_or(0);

    const std::size_t standardSize = 96;
    if (optSize < standardSize)
        return;
    const std::size_t availableEntries = (optSize - standardSize) / 8;
    const std::size_t count = static_cast<std::size_t>(std::min<std::uint64_t>(
        {o.NumberOfRvaAndSizes, 16ull, static_cast<std::uint64_t>(availableEntries)}));
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t at = opt + standardSize + i * 8;
        o.DataDirectory[i].VirtualAddress = reader.u32(at).value_or(0);
        o.DataDirectory[i].Size = reader.u32(at + 4).value_or(0);
    }
}

void parse_optional64(const ByteReader& reader, const std::size_t opt, const std::size_t optSize,
                      ImageOptionalHeader64& o)
{
    o.Magic = reader.u16(opt + 0).value_or(0);
    o.MajorLinkerVersion = reader.u8(opt + 2).value_or(0);
    o.MinorLinkerVersion = reader.u8(opt + 3).value_or(0);
    o.SizeOfCode = reader.u32(opt + 4).value_or(0);
    o.SizeOfInitializedData = reader.u32(opt + 8).value_or(0);
    o.SizeOfUninitializedData = reader.u32(opt + 12).value_or(0);
    o.AddressOfEntryPoint = reader.u32(opt + 16).value_or(0);
    o.BaseOfCode = reader.u32(opt + 20).value_or(0);
    o.ImageBase = reader.u64(opt + 24).value_or(0);
    o.SectionAlignment = reader.u32(opt + 32).value_or(0);
    o.FileAlignment = reader.u32(opt + 36).value_or(0);
    o.MajorOperatingSystemVersion = reader.u16(opt + 40).value_or(0);
    o.MinorOperatingSystemVersion = reader.u16(opt + 42).value_or(0);
    o.MajorImageVersion = reader.u16(opt + 44).value_or(0);
    o.MinorImageVersion = reader.u16(opt + 46).value_or(0);
    o.MajorSubsystemVersion = reader.u16(opt + 48).value_or(0);
    o.MinorSubsystemVersion = reader.u16(opt + 50).value_or(0);
    o.Win32VersionValue = reader.u32(opt + 52).value_or(0);
    o.SizeOfImage = reader.u32(opt + 56).value_or(0);
    o.SizeOfHeaders = reader.u32(opt + 60).value_or(0);
    o.CheckSum = reader.u32(opt + 64).value_or(0);
    o.Subsystem = reader.u16(opt + 68).value_or(0);
    o.DllCharacteristics = reader.u16(opt + 70).value_or(0);
    o.SizeOfStackReserve = reader.u64(opt + 72).value_or(0);
    o.SizeOfStackCommit = reader.u64(opt + 80).value_or(0);
    o.SizeOfHeapReserve = reader.u64(opt + 88).value_or(0);
    o.SizeOfHeapCommit = reader.u64(opt + 96).value_or(0);
    o.LoaderFlags = reader.u32(opt + 104).value_or(0);
    o.NumberOfRvaAndSizes = reader.u32(opt + 108).value_or(0);

    const std::size_t standardSize = 112;
    if (optSize < standardSize)
        return;
    const std::size_t availableEntries = (optSize - standardSize) / 8;
    const std::size_t count = static_cast<std::size_t>(std::min<std::uint64_t>(
        {o.NumberOfRvaAndSizes, 16ull, static_cast<std::uint64_t>(availableEntries)}));
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t at = opt + standardSize + i * 8;
        o.DataDirectory[i].VirtualAddress = reader.u32(at).value_or(0);
        o.DataDirectory[i].Size = reader.u32(at + 4).value_or(0);
    }
}

void parse_sections(const ByteReader& reader, const std::size_t sectionOffset, const std::uint16_t count,
                    std::vector<ImageSectionHeader>& out)
{
    out.clear();
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t at = sectionOffset + i * 40;
        ImageSectionHeader sec{};
        for (std::size_t j = 0; j < kImageSizeOfShortName; ++j)
            sec.Name[j] = static_cast<char>(reader.u8(at + j).value_or(0));
        sec.Misc.VirtualSize = reader.u32(at + 8).value_or(0);
        sec.VirtualAddress = reader.u32(at + 12).value_or(0);
        sec.SizeOfRawData = reader.u32(at + 16).value_or(0);
        sec.PointerToRawData = reader.u32(at + 20).value_or(0);
        sec.PointerToRelocations = reader.u32(at + 24).value_or(0);
        sec.PointerToLinenumbers = reader.u32(at + 28).value_or(0);
        sec.NumberOfRelocations = reader.u16(at + 32).value_or(0);
        sec.NumberOfLinenumbers = reader.u16(at + 34).value_or(0);
        sec.Characteristics = reader.u32(at + 36).value_or(0);
        out.push_back(sec);
    }
}

const ImageDataDirectory* directories_of(const Model& model) noexcept
{
    return model.want64 ? model.nt64.OptionalHeader.DataDirectory : model.nt32.OptionalHeader.DataDirectory;
}

void parse_tls(Model& model, const ByteReader& reader)
{
    const auto* const dirs = directories_of(model);
    const Rva dirRva = dirs[K_IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    const auto dirSize = dirs[K_IMAGE_DIRECTORY_ENTRY_TLS].Size;
    if (dirRva == 0 || dirSize == 0)
        return;

    const std::size_t tlsSize = model.want64 ? sizeof(ImageTlsDirectory64) : sizeof(ImageTlsDirectory32);
    if (dirSize < tlsSize)
        return;
    std::size_t offset = 0;
    std::size_t available = 0;
    if (!model.mapRvaToOffset(dirRva, tlsSize, offset, available))
        return;

    std::uint64_t addressOfCallbacks = 0;
    if (model.want64)
        addressOfCallbacks = read_u64(reader, offset + 24);
    else
        addressOfCallbacks = reader.u32(offset + 12).value_or(0);
    if (addressOfCallbacks == 0)
        return;

    const std::uint64_t imageBase = model.want64
                                        ? model.nt64.OptionalHeader.ImageBase
                                        : static_cast<std::uint64_t>(model.nt32.OptionalHeader.ImageBase);
    if (addressOfCallbacks < imageBase)
        return;
    const std::uint64_t callbackRva64 = addressOfCallbacks - imageBase;
    if (callbackRva64 > std::numeric_limits<Rva>::max())
        return;
    const Rva callbackRva = static_cast<Rva>(callbackRva64);
    const std::size_t width = model.want64 ? 8u : 4u;
    constexpr std::size_t kMaxTlsCallbacks = 1024;

    for (std::size_t i = 0; i < kMaxTlsCallbacks; ++i)
    {
        const std::uint64_t slotRva64 = static_cast<std::uint64_t>(callbackRva) + i * width;
        if (slotRva64 > std::numeric_limits<Rva>::max())
            break;
        std::size_t slotOffset = 0;
        std::size_t slotAvailable = 0;
        if (!model.mapRvaToOffset(static_cast<Rva>(slotRva64), width, slotOffset, slotAvailable))
            break;
        const std::uint64_t raw = model.want64 ? reader.u64(slotOffset).value_or(0)
                                               : reader.u32(slotOffset).value_or(0);
        if (raw == 0)
            break;

        Rva targetRva = 0;
        if (raw >= imageBase)
        {
            const std::uint64_t delta = raw - imageBase;
            if (delta <= std::numeric_limits<Rva>::max())
                targetRva = static_cast<Rva>(delta);
        }
        model.tlsCallbackRvas.push_back(targetRva);

        FnImageTlsCallback callback = nullptr;
        static_assert(sizeof(callback) == sizeof(std::uintptr_t), "unsupported function pointer size");
        const std::uintptr_t bits = static_cast<std::uintptr_t>(raw);
        std::memcpy(&callback, &bits, sizeof(callback));
        model.tlsCallbacks.push_back(callback);
    }
    if (!model.tlsCallbacks.empty())
        model.tlsCallbacks.push_back(nullptr);
}

void parse_codeview(Model& model, const ByteReader& reader)
{
    const auto* const dirs = directories_of(model);
    const Rva dbgRva = dirs[K_IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
    const auto dbgSize = dirs[K_IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
    if (dbgRva == 0 || dbgSize < sizeof(ImageDebugDirectory))
        return;
    const std::size_t count = dbgSize / sizeof(ImageDebugDirectory);
    if (count > 0x10000u)
        return;

    for (std::size_t i = 0; i < count; ++i)
    {
        const std::uint64_t entryRva64 =
            static_cast<std::uint64_t>(dbgRva) + static_cast<std::uint64_t>(i) * sizeof(ImageDebugDirectory);
        if (entryRva64 > std::numeric_limits<Rva>::max())
            break;
        std::size_t entryOffset = 0;
        std::size_t entryAvailable = 0;
        if (!model.mapRvaToOffset(static_cast<Rva>(entryRva64), sizeof(ImageDebugDirectory), entryOffset,
                                  entryAvailable))
            return;
        const std::uint32_t type = reader.u32(entryOffset + 12).value_or(0);
        if (type != K_IMAGE_DEBUG_TYPE_CODEVIEW)
            continue;
        const std::uint32_t sizeOfData = reader.u32(entryOffset + 16).value_or(0);
        const std::uint32_t addressOfRawData = reader.u32(entryOffset + 20).value_or(0);
        const std::uint32_t pointerToRawData = reader.u32(entryOffset + 24).value_or(0);
        if (sizeOfData < 17)
            continue;

        std::size_t dataOffset = 0;
        bool located = false;
        if (!model.module)
        {
            if (pointerToRawData != 0 && pointerToRawData <= model.image.size() &&
                sizeOfData <= model.image.size() - pointerToRawData)
            {
                dataOffset = pointerToRawData;
                located = true;
            }
            else if (addressOfRawData != 0)
            {
                std::size_t rvaOffset = 0;
                std::size_t rvaAvailable = 0;
                if (model.mapRvaToOffset(addressOfRawData, sizeOfData, rvaOffset, rvaAvailable))
                {
                    dataOffset = rvaOffset;
                    located = true;
                }
            }
        }
        else
        {
            if (addressOfRawData != 0)
            {
                std::size_t rvaOffset = 0;
                std::size_t rvaAvailable = 0;
                if (model.mapRvaToOffset(addressOfRawData, sizeOfData, rvaOffset, rvaAvailable))
                {
                    dataOffset = rvaOffset;
                    located = true;
                }
            }
        }
        if (!located || dataOffset > model.image.size() || sizeOfData > model.image.size() - dataOffset)
            continue;

        const std::uint32_t magic = reader.u32(dataOffset).value_or(0);
        std::size_t nameOffset = 0;
        if (magic == static_cast<std::uint32_t>(CodeView::CodeViewMagic::pdb70))
            nameOffset = offsetof(CodeView::DebugInfoPdb70, pdbName);
        else if (magic == static_cast<std::uint32_t>(CodeView::CodeViewMagic::pdb20))
            nameOffset = offsetof(CodeView::DebugInfoPdb20, pdbName);
        else
            continue;
        if (sizeOfData <= nameOffset)
            continue;

        bool terminated = false;
        for (std::size_t j = nameOffset; j < sizeOfData; ++j)
        {
            if (model.image[dataOffset + j] == 0)
            {
                terminated = true;
                break;
            }
        }
        if (!terminated)
            continue;

        std::vector<std::uint8_t> blob(sizeOfData);
        std::memcpy(blob.data(), model.image.data() + dataOffset, sizeOfData);
        if ((reinterpret_cast<std::uintptr_t>(blob.data()) % alignof(CodeView::DebugInfo)) != 0)
            continue;
        model.codeViewBlobs.push_back(std::move(blob));
        break;
    }
}

void parse_model(Model& model)
{
    model.want64 = is64Arch(model.resolvedArch);
    if (model.resolvedArch != Arch::X32 && model.resolvedArch != Arch::X64)
        return;
    if (model.image.size() < 64)
        return;

    const ByteReader reader = make_reader(model.image);
    parse_dos_header(reader, model.dos);
    if (model.dos.e_magic != PeMagic::k_mz || model.dos.e_lfanew < 0)
        return;

    const std::uint64_t peOffset64 = static_cast<std::uint64_t>(static_cast<std::int64_t>(model.dos.e_lfanew));
    if (peOffset64 > model.image.size() || model.image.size() - peOffset64 < 24)
        return;
    const std::size_t peOffset = static_cast<std::size_t>(peOffset64);
    if (reader.u32(peOffset).value_or(0) != PeMagic::k_pe)
        return;

    const ImageFileHeader fileHeader = parse_file_header(reader, peOffset + 4);
    const std::size_t optOffset = peOffset + 24;
    const std::size_t optSize = fileHeader.SizeOfOptionalHeader;
    if (optSize < 2 || optSize > model.image.size() - optOffset)
        return;
    const std::uint16_t optMagic = reader.u16(optOffset).value_or(0);
    const std::uint16_t expectedMagic = model.want64 ? 0x020Bu : 0x010Bu;
    if (optMagic != expectedMagic)
        return;
    const std::size_t minimumStandard = model.want64 ? 112u : 96u;
    if (optSize < minimumStandard)
        return;

    if (model.want64)
    {
        model.nt64.Signature = PeMagic::k_pe;
        model.nt64.FileHeader = fileHeader;
        parse_optional64(reader, optOffset, optSize, model.nt64.OptionalHeader);
    }
    else
    {
        model.nt32.Signature = PeMagic::k_pe;
        model.nt32.FileHeader = fileHeader;
        parse_optional32(reader, optOffset, optSize, model.nt32.OptionalHeader);
    }

    const std::uint64_t sectionOffset64 = static_cast<std::uint64_t>(optOffset) + optSize;
    const std::uint64_t sectionBytes = static_cast<std::uint64_t>(fileHeader.NumberOfSections) * 40u;
    if (sectionOffset64 > model.image.size() || sectionBytes > model.image.size() - sectionOffset64)
        return;
    parse_sections(reader, static_cast<std::size_t>(sectionOffset64), fileHeader.NumberOfSections, model.sections);
    model.headerValid = true;

    parse_tls(model, reader);
    parse_codeview(model, reader);
}

}  // namespace

std::shared_ptr<const Model> createModel(const std::span<const std::uint8_t> data, const Arch arch,
                                         const ImgType itype) noexcept
{
    try
    {
        auto model = std::make_shared<Model>();
        model->requestedArch = arch;
        model->resolvedArch = resolveArch(arch);
        model->module = (itype == ImgType::Module);
        if (!data.empty())
            model->image.assign(data.begin(), data.end());
        parse_model(*model);
        return model;
    }
    catch (...)
    {
        return nullptr;
    }
}

Arch classifyArch(const std::span<const std::uint8_t> data) noexcept
{
    if (data.size() < 64)
        return Arch::Unknown;
    const ByteReader reader(std::span<const std::byte>(reinterpret_cast<const std::byte*>(data.data()), data.size()));
    if (reader.u16(0).value_or(0) != PeMagic::k_mz)
        return Arch::Unknown;
    const std::uint32_t peOffset = reader.u32(0x3C).value_or(0);
    if (static_cast<std::uint64_t>(peOffset) > data.size() || data.size() - peOffset < 26)
        return Arch::Unknown;
    if (reader.u32(peOffset).value_or(0) != PeMagic::k_pe)
        return Arch::Unknown;
    const std::uint16_t magic = reader.u16(static_cast<std::size_t>(peOffset) + 24).value_or(0);
    if (magic == 0x010Bu)
        return Arch::X32;
    if (magic == 0x020Bu)
        return Arch::X64;
    return Arch::Unknown;
}

const ImageDosHeader* modelDos(const Model* model) noexcept
{
    return model ? &model->dos : nullptr;
}

const ImageNtHeaders32* modelNt32(const Model* model) noexcept
{
    return model ? &model->nt32 : nullptr;
}

const ImageNtHeaders64* modelNt64(const Model* model) noexcept
{
    return model ? &model->nt64 : nullptr;
}

bool modelHeaderValid(const Model* model, const bool want64) noexcept
{
    return model && model->headerValid && model->want64 == want64;
}

const ImageSectionHeader* modelSections(const Model* model, std::size_t* count) noexcept
{
    if (count)
        *count = model ? model->sections.size() : 0;
    if (!model || model->sections.empty())
        return nullptr;
    return model->sections.data();
}

const std::uint8_t* modelImage(const Model* model, std::size_t* size) noexcept
{
    if (size)
        *size = model ? model->image.size() : 0;
    if (!model || model->image.empty())
        return nullptr;
    return model->image.data();
}

const ImageDataDirectory* modelDirectory(const Model* model, const unsigned int id) noexcept
{
    if (!model || id >= K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
        return nullptr;
    return &directories_of(*model)[id];
}

const void* mapRva(const Model* model, const Rva rva, const std::size_t size, const std::size_t align,
                   const bool module) noexcept
{
    if (!model || size == 0)
        return nullptr;
    if (align != 0 && (align & (align - 1)) != 0)
        return nullptr;
    std::size_t offset = 0;
    std::size_t available = 0;
    if (module != model->module)
        return nullptr;
    if (!model->mapRvaToOffset(rva, size, offset, available))
        return nullptr;
    if (offset > model->image.size() || size > model->image.size() - offset)
        return nullptr;
    const auto* const ptr = model->image.data() + offset;
    const std::size_t checkAlign = align == 0 ? 1 : align;
    if ((reinterpret_cast<std::uintptr_t>(ptr) % checkAlign) != 0)
        return nullptr;
    return ptr;
}

const void* mapOffset(const Model* model, const std::size_t offset, const std::size_t size,
                      const std::size_t align) noexcept
{
    if (!model || size == 0 || offset > model->image.size() || size > model->image.size() - offset)
        return nullptr;
    if (align != 0 && (align & (align - 1)) != 0)
        return nullptr;
    const auto* const ptr = model->image.data() + offset;
    const std::size_t checkAlign = align == 0 ? 1 : align;
    if ((reinterpret_cast<std::uintptr_t>(ptr) % checkAlign) != 0)
        return nullptr;
    return ptr;
}

std::size_t rvaAvailable(const Model* model, const Rva rva, const bool module) noexcept
{
    if (!model || module != model->module)
        return 0;
    std::size_t offset = 0;
    std::size_t available = 0;
    if (!model->mapRvaToOffset(rva, 0, offset, available))
        return 0;
    return available;
}

const char* cstringRva(const Model* model, const Rva rva, const bool module) noexcept
{
    if (!model || module != model->module)
        return nullptr;
    std::size_t offset = 0;
    std::size_t available = 0;
    if (!model->mapRvaToOffset(rva, 1, offset, available))
        return nullptr;
    const std::size_t limit = std::min<std::size_t>(available, 4096u);
    for (std::size_t i = 0; i < limit; ++i)
    {
        if (model->image[offset + i] == 0)
            return reinterpret_cast<const char*>(model->image.data() + offset);
    }
    return nullptr;
}

const ImageImportByName* importByName(const Model* model, const Rva rva, const bool module) noexcept
{
    if (!model || module != model->module)
        return nullptr;
    std::size_t offset = 0;
    std::size_t available = 0;
    if (!model->mapRvaToOffset(rva, sizeof(ImageImportByName), offset, available))
        return nullptr;
    if (available < sizeof(ImageImportByName))
        return nullptr;
    const auto* const ptr = model->image.data() + offset;
    if ((reinterpret_cast<std::uintptr_t>(ptr) % alignof(ImageImportByName)) != 0)
        return nullptr;
    const std::size_t limit = std::min<std::size_t>(available - 2, 4096u);
    for (std::size_t i = 0; i < limit; ++i)
    {
        if (model->image[offset + 2 + i] == 0)
            return reinterpret_cast<const ImageImportByName*>(ptr);
    }
    return nullptr;
}

const CodeView::DebugInfo* findPdbDebugInfo(const Model* model) noexcept
{
    if (!model || model->codeViewBlobs.empty())
        return nullptr;
    const auto& blob = model->codeViewBlobs.front();
    if (blob.size() < sizeof(CodeView::CodeViewMagic))
        return nullptr;
    if ((reinterpret_cast<std::uintptr_t>(blob.data()) % alignof(CodeView::DebugInfo)) != 0)
        return nullptr;
    return reinterpret_cast<const CodeView::DebugInfo*>(blob.data());
}

const FnImageTlsCallback* tlsCallbacks(const Model* model) noexcept
{
    if (!model || model->tlsCallbacks.empty())
        return nullptr;
    return model->tlsCallbacks.data();
}

std::size_t tlsCallbackCount(const Model* model) noexcept
{
    if (!model)
        return 0;
    return model->tlsCallbackRvas.size();
}

const Rva* tlsCallbackRvas(const Model* model, std::size_t* count) noexcept
{
    if (count)
        *count = model ? model->tlsCallbackRvas.size() : 0;
    if (!model || model->tlsCallbackRvas.empty())
        return nullptr;
    return model->tlsCallbackRvas.data();
}

}  // namespace Pe::detail
