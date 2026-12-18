#include "pdbview/pdbview.hpp"

#include "common/byte_reader.hpp"
#include "common/file_io.hpp"

#include <PDB.h>
#include <PDB_CoalescedMSFStream.h>
#include <PDB_RawFile.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <utility>

namespace pdbview
{
namespace
{
using pepdb::detail::ByteReader;

constexpr std::uint32_t kBlockMapHeaderSize = 56;
constexpr std::uint32_t kInfoStreamIndex = 1;
constexpr std::uint32_t kTpiStreamIndex = 2;
constexpr std::uint32_t kDbiStreamIndex = 3;
constexpr std::uint32_t kNilStreamSize = 0xFFFFFFFFu;

constexpr const char kMsfMagic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53";
constexpr std::size_t kMsfMagicLength = 29;

// CodeView TPI leaf kinds.
constexpr std::uint16_t kLfModifier = 0x1001;
constexpr std::uint16_t kLfPointer = 0x1002;
constexpr std::uint16_t kLfProcedure = 0x1008;
constexpr std::uint16_t kLfMFunction = 0x1009;
constexpr std::uint16_t kLfArgList = 0x1201;
constexpr std::uint16_t kLfFieldList = 0x1203;
constexpr std::uint16_t kLfBitfield = 0x1205;
constexpr std::uint16_t kLfBClass = 0x1400;
constexpr std::uint16_t kLfVBClass = 0x1401;
constexpr std::uint16_t kLfIVBClass = 0x1402;
constexpr std::uint16_t kLfFriendFcnSt = 0x1403;
constexpr std::uint16_t kLfIndex = 0x1404;
constexpr std::uint16_t kLfMemberSt = 0x1405;
constexpr std::uint16_t kLfSTMemberSt = 0x1406;
constexpr std::uint16_t kLfMethodSt = 0x1407;
constexpr std::uint16_t kLfNestTypeSt = 0x1408;
constexpr std::uint16_t kLfVFuncTab = 0x1409;
constexpr std::uint16_t kLfFriendCls = 0x140A;
constexpr std::uint16_t kLfOneMethodSt = 0x140B;
constexpr std::uint16_t kLfVFuncOff = 0x140C;
constexpr std::uint16_t kLfNestTypeExSt = 0x140D;
constexpr std::uint16_t kLfMemberModifySt = 0x140E;
constexpr std::uint16_t kLfManagedSt = 0x140F;
constexpr std::uint16_t kLfEnumerate = 0x1502;
constexpr std::uint16_t kLfArray = 0x1503;
constexpr std::uint16_t kLfClass = 0x1504;
constexpr std::uint16_t kLfStructure = 0x1505;
constexpr std::uint16_t kLfUnion = 0x1506;
constexpr std::uint16_t kLfEnum = 0x1507;
constexpr std::uint16_t kLfAlias = 0x150A;
constexpr std::uint16_t kLfMember = 0x150D;
constexpr std::uint16_t kLfSTMember = 0x150E;
constexpr std::uint16_t kLfFriendFcn = 0x150C;
constexpr std::uint16_t kLfMethod = 0x150F;
constexpr std::uint16_t kLfNestType = 0x1510;
constexpr std::uint16_t kLfOneMethod = 0x1511;
constexpr std::uint16_t kLfNestTypeEx = 0x1512;
constexpr std::uint16_t kLfMemberModify = 0x1513;
constexpr std::uint16_t kLfManaged = 0x1514;
constexpr std::uint16_t kLfBInterface = 0x151A;
constexpr std::uint16_t kLfClass2 = 0x1608;
constexpr std::uint16_t kLfStructure2 = 0x1609;

// Numeric leaf kinds.
constexpr std::uint16_t kLfChar = 0x8000;
constexpr std::uint16_t kLfShort = 0x8001;
constexpr std::uint16_t kLfUShort = 0x8002;
constexpr std::uint16_t kLfLong = 0x8003;
constexpr std::uint16_t kLfULong = 0x8004;
constexpr std::uint16_t kLfReal32 = 0x8005;
constexpr std::uint16_t kLfReal64 = 0x8006;
constexpr std::uint16_t kLfReal80 = 0x8007;
constexpr std::uint16_t kLfReal128 = 0x8008;
constexpr std::uint16_t kLfQuadword = 0x8009;
constexpr std::uint16_t kLfUQuadword = 0x800A;
constexpr std::uint16_t kLfReal48 = 0x800B;
constexpr std::uint16_t kLfComplex32 = 0x800C;
constexpr std::uint16_t kLfComplex64 = 0x800D;
constexpr std::uint16_t kLfComplex80 = 0x800E;
constexpr std::uint16_t kLfComplex128 = 0x800F;
constexpr std::uint16_t kLfVarString = 0x8010;
constexpr std::uint16_t kLfOctword = 0x8017;
constexpr std::uint16_t kLfUOctword = 0x8018;
constexpr std::uint16_t kLfDecimal = 0x8019;
constexpr std::uint16_t kLfDate = 0x801A;
constexpr std::uint16_t kLfUtf8String = 0x801B;
constexpr std::uint16_t kLfReal16 = 0x801C;

// CodeView DBI symbol kinds.
constexpr std::uint16_t kSUdt = 0x1108;
constexpr std::uint16_t kSUdtSt = 0x1003;
constexpr std::uint16_t kSPub32 = 0x110E;
constexpr std::uint16_t kSLData32 = 0x110C;
constexpr std::uint16_t kSGData32 = 0x110D;
constexpr std::uint16_t kSLProc32 = 0x110F;
constexpr std::uint16_t kSGProc32 = 0x1110;
constexpr std::uint16_t kSLThread32 = 0x1112;
constexpr std::uint16_t kSGThread32 = 0x1113;
constexpr std::uint16_t kSLProc32Id = 0x1146;
constexpr std::uint16_t kSGProc32Id = 0x1147;
constexpr std::uint16_t kSThunk32 = 0x1102;
constexpr std::uint16_t kSTrampoline = 0x112C;

Error make_error(ErrorCode code, std::string message)
{
    return Error{code, std::move(message)};
}

struct DbiInfo
{
    std::uint32_t age{0};
    std::uint16_t global_stream_index{0xFFFF};
    std::uint16_t public_stream_index{0xFFFF};
    std::uint16_t symbol_record_stream_index{0xFFFF};
    std::uint32_t module_info_size{0};
    std::uint32_t section_contribution_size{0};
    std::uint32_t section_map_size{0};
    std::uint32_t source_info_size{0};
    std::uint32_t type_server_map_size{0};
    std::uint32_t ec_size{0};
    std::uint32_t optional_debug_header_size{0};
    std::uint16_t machine{0};
    std::uint32_t debug_header_offset{0};
};

struct TypeRecordRef
{
    std::uint32_t offset{0}; // absolute offset in the TPI stream
    std::uint32_t size{0};   // size field (excluding the 2-byte size itself)
    std::uint16_t kind{0};
};

struct TypeTable
{
    std::uint32_t first_index{0};
    std::uint32_t last_index{0};
    std::vector<TypeRecordRef> records;
};

struct MsfLayout
{
    std::uint32_t block_size{0};
    std::uint32_t stream_count{0};
    std::vector<std::uint32_t> stream_sizes;
};

struct NumericLeaf
{
    std::int64_t signed_value{0};
    std::uint64_t unsigned_value{0};
    std::size_t next_offset{0}; // offset of the name immediately after the leaf
};

std::optional<std::size_t> numeric_leaf_size(std::uint16_t kind) noexcept
{
    switch (kind)
    {
    case kLfChar: return 1;
    case kLfShort:
    case kLfUShort:
    case kLfReal16: return 2;
    case kLfLong:
    case kLfULong:
    case kLfReal32: return 4;
    case kLfReal48: return 6;
    case kLfReal64:
    case kLfQuadword:
    case kLfUQuadword:
    case kLfDate: return 8;
    case kLfComplex32: return 8;
    case kLfReal80: return 10;
    case kLfComplex64: return 16;
    case kLfComplex80: return 20;
    case kLfComplex128: return 32;
    case kLfReal128:
    case kLfOctword:
    case kLfUOctword:
    case kLfDecimal: return 16;
    default: return std::nullopt;
    }
}

Result<NumericLeaf> read_numeric_leaf(const ByteReader& reader, std::size_t offset, std::size_t limit)
{
    if (offset + 2 > limit)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "numeric leaf is truncated"));
    const std::uint16_t kind = reader.u16(offset).value_or(0);
    NumericLeaf leaf;
    if (kind < 0x8000u)
    {
        leaf.unsigned_value = kind;
        leaf.signed_value = static_cast<std::int16_t>(kind);
        leaf.next_offset = offset + 2;
        return leaf;
    }
    std::size_t value_size = 0;
    if (kind == kLfVarString || kind == kLfUtf8String)
    {
        if (offset + 4 > limit)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "numeric string leaf is truncated"));
        value_size = 2 + static_cast<std::size_t>(reader.u16(offset + 2).value_or(0));
    }
    else
    {
        auto size = numeric_leaf_size(kind);
        if (!size)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "unknown numeric leaf kind"));
        value_size = *size;
    }
    const std::size_t value_offset = offset + 2;
    if (value_offset + value_size > limit)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "numeric leaf value is truncated"));
    if (kind == kLfVarString || kind == kLfUtf8String)
    {
        leaf.unsigned_value = reader.u16(offset + 2).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        leaf.next_offset = value_offset + value_size;
        return leaf;
    }
    const ByteReader value(reader.data().subspan(value_offset, value_size));
    switch (kind)
    {
    case kLfChar:
        leaf.signed_value = static_cast<std::int8_t>(value.u8(0).value_or(0));
        leaf.unsigned_value = value.u8(0).value_or(0);
        break;
    case kLfShort:
        leaf.signed_value = static_cast<std::int16_t>(value.u16(0).value_or(0));
        leaf.unsigned_value = value.u16(0).value_or(0);
        break;
    case kLfUShort:
        leaf.unsigned_value = value.u16(0).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        break;
    case kLfLong:
        leaf.signed_value = static_cast<std::int32_t>(value.u32(0).value_or(0));
        leaf.unsigned_value = value.u32(0).value_or(0);
        break;
    case kLfULong:
        leaf.unsigned_value = value.u32(0).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        break;
    case kLfQuadword:
        leaf.unsigned_value = value.u64(0).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        break;
    case kLfUQuadword:
        leaf.unsigned_value = value.u64(0).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        break;
    case kLfOctword:
    case kLfUOctword:
        // Only the low 64 bits are exposed; high 64 bits must be zero for the
        // value to fit. Keep the low part and flag nothing fancy here.
        leaf.unsigned_value = value.u64(0).value_or(0);
        leaf.signed_value = static_cast<std::int64_t>(leaf.unsigned_value);
        break;
    default:
        leaf.unsigned_value = 0;
        leaf.signed_value = 0;
        break;
    }
    leaf.next_offset = value_offset + value_size;
    return leaf;
}

struct PrimitiveInfo
{
    const char* name{nullptr};
    std::uint8_t size{0};
    bool is_signed{false};
    bool is_pointer{false};
};

PrimitiveInfo primitive_info(std::uint16_t type_index) noexcept
{
    // Low byte carries the base type for the T_* primitive type indices; the
    // high byte carries pointer kind (0 = value, 0x01/0x04/0x06 = pointers).
    const std::uint8_t base = static_cast<std::uint8_t>(type_index & 0xFFu);
    const std::uint8_t high = static_cast<std::uint8_t>(type_index >> 8);
    if (high != 0)
    {
        const PrimitiveInfo pointee = primitive_info(base);
        if (pointee.name)
            return PrimitiveInfo{pointee.name, 0, false, true};
        return PrimitiveInfo{"void", 0, false, true};
    }
    switch (base)
    {
    case 0x00: return {"unknown", 0, false, false};
    case 0x01: return {"absolute", 0, false, false};
    case 0x02: return {"segment", 0, false, false};
    case 0x03: return {"void", 0, false, false};
    case 0x04: return {"CURRENCY", 8, true, false};
    case 0x05: return {"near BASIC string", 0, false, false};
    case 0x06: return {"far BASIC string", 0, false, false};
    case 0x07: return {"not translated", 0, false, false};
    case 0x08: return {"HRESULT", 4, true, false};
    case 0x10:
    case 0x70:
    case 0x7C: return {"char", 1, true, false};
    case 0x20: return {"unsigned char", 1, false, false};
    case 0x68: return {"int8_t", 1, true, false};
    case 0x69: return {"uint8_t", 1, false, false};
    case 0x11: return {"short", 2, true, false};
    case 0x21: return {"unsigned short", 2, false, false};
    case 0x71: return {"wchar_t", 2, false, false};
    case 0x7A: return {"char16_t", 2, false, false};
    case 0x72: return {"int16_t", 2, true, false};
    case 0x73: return {"uint16_t", 2, false, false};
    case 0x12: return {"long", 4, true, false};
    case 0x74: return {"int", 4, true, false};
    case 0x22: return {"unsigned long", 4, false, false};
    case 0x75: return {"unsigned int", 4, false, false};
    case 0x7B: return {"char32_t", 4, false, false};
    case 0x13:
    case 0x76: return {"long long", 8, true, false};
    case 0x23:
    case 0x77: return {"unsigned long long", 8, false, false};
    case 0x40: return {"float", 4, false, false};
    case 0x45: return {"float", 4, false, false};
    case 0x46: return {"float", 2, false, false};
    case 0x44: return {"float", 6, false, false};
    case 0x41: return {"double", 8, false, false};
    case 0x42: return {"long double", 10, false, false};
    case 0x43: return {"long double", 16, false, false};
    case 0x50: return {"complex<float>", 8, false, false};
    case 0x51: return {"complex<double>", 16, false, false};
    case 0x52: return {"complex<long double>", 20, false, false};
    case 0x53: return {"complex<long double>", 32, false, false};
    case 0x14: return {"int128", 16, true, false};
    case 0x24: return {"uint128", 16, false, false};
    case 0x78: return {"int128_t", 16, true, false};
    case 0x79: return {"uint128_t", 16, false, false};
    case 0x60: return {"bit", 1, false, false};
    case 0x61: return {"Pascal char", 1, true, false};
    case 0x62: return {"BOOL", 4, true, false};
    case 0x30: return {"bool", 1, false, false};
    case 0x31: return {"bool", 2, false, false};
    case 0x32: return {"bool", 4, false, false};
    case 0x33: return {"bool", 8, false, false};
    default: return {nullptr, 0, false, false};
    }
}

} // namespace

std::string_view to_string(ErrorCode code) noexcept
{
    switch (code)
    {
    case ErrorCode::io_error: return "io_error";
    case ErrorCode::file_too_small: return "file_too_small";
    case ErrorCode::invalid_superblock: return "invalid_superblock";
    case ErrorCode::unsupported_msf: return "unsupported_msf";
    case ErrorCode::malformed_msf: return "malformed_msf";
    case ErrorCode::missing_stream: return "missing_stream";
    case ErrorCode::invalid_stream: return "invalid_stream";
    case ErrorCode::fast_link_unsupported: return "fast_link_unsupported";
    case ErrorCode::malformed_pdb: return "malformed_pdb";
    case ErrorCode::unsupported: return "unsupported";
    }
    return "unknown";
}

std::string_view to_string(SymbolKind kind) noexcept
{
    switch (kind)
    {
    case SymbolKind::public_symbol: return "public_symbol";
    case SymbolKind::global_data: return "global_data";
    case SymbolKind::local_data: return "local_data";
    case SymbolKind::thread_local_data: return "thread_local_data";
    case SymbolKind::function: return "function";
    case SymbolKind::thunk: return "thunk";
    case SymbolKind::user_defined_type: return "user_defined_type";
    }
    return "unknown";
}

struct PdbView::Impl
{
    std::span<const std::byte> file_data;
    std::optional<PDB::RawFile> raw;
    MsfLayout msf;
    Info pdb_info;
    DbiInfo dbi;
    std::vector<std::uint32_t> image_section_rvas;
    std::vector<std::byte> type_stream;
    TypeTable types;
    std::vector<ModuleInfo> modules;

    explicit Impl(std::span<const std::byte> bytes) noexcept : file_data(bytes) {}

    Status initialize();
    Result<std::vector<std::byte>> read_stream(std::uint32_t index, std::uint32_t size_limit = 0) const;
    Result<Info> parse_info() const;
    Result<DbiInfo> parse_dbi() const;
    Status load_image_sections();
    Status load_types();
    Result<std::vector<ModuleInfo>> load_modules() const;

    Result<std::optional<std::uint32_t>> section_offset_to_rva(std::uint16_t section, std::uint32_t offset) const;
    Result<std::vector<Symbol>> parse_public_symbols() const;
    Result<std::vector<Symbol>> parse_global_symbols() const;
    Result<std::vector<Symbol>> parse_module_symbols() const;
    Result<std::vector<Symbol>> parse_symbols() const;

    Result<std::string> type_name(const TypeTable& table, std::uint32_t type_index, int depth) const;
    Result<void> collect_fields(const ByteReader& reader, const TypeRecordRef& ref, std::uint32_t field_list_index,
                                std::vector<Field>& out, std::unordered_set<std::uint32_t>& visited,
                                int depth) const;
    Result<void> collect_enumerates(const ByteReader& reader, const TypeRecordRef& ref, std::uint32_t field_list_index,
                                    std::vector<EnumValue>& out, std::unordered_set<std::uint32_t>& visited,
                                    int depth) const;
    Result<std::vector<StructInfo>> parse_structs() const;
    Result<std::vector<EnumInfo>> parse_enums() const;
    Result<UnderlyingType> enum_underlying(const TypeTable& table, std::uint32_t type_index, int depth = 0) const;
};

Status PdbView::Impl::initialize()
{
    ByteReader reader(file_data);
    if (file_data.size() < kBlockMapHeaderSize)
        return std::unexpected(make_error(ErrorCode::file_too_small, "file is smaller than an MSF superblock"));
    if (file_data.size() < kMsfMagicLength ||
        std::memcmp(file_data.data(), kMsfMagic, kMsfMagicLength) != 0)
        return std::unexpected(make_error(ErrorCode::invalid_superblock, "invalid MSF 7.00 magic"));

    const auto block_size_v = reader.u32(32);
    const auto free_map_v = reader.u32(36);
    const auto block_count_v = reader.u32(40);
    const auto directory_size_v = reader.u32(44);
    const auto block_map_v = reader.u32(52);
    if (!block_size_v || !free_map_v || !block_count_v || !directory_size_v || !block_map_v)
        return std::unexpected(make_error(ErrorCode::invalid_superblock, "truncated MSF superblock"));

    const std::uint32_t block_size = *block_size_v;
    const std::uint32_t block_count = *block_count_v;
    const std::uint32_t directory_size = *directory_size_v;
    const std::uint32_t block_map = *block_map_v;
    if (block_size < 512 || block_size > 65536 || (block_size & (block_size - 1)) != 0)
        return std::unexpected(make_error(ErrorCode::unsupported_msf, "unsupported MSF block size"));
    if (*free_map_v != 1 && *free_map_v != 2)
        return std::unexpected(make_error(ErrorCode::invalid_superblock, "invalid MSF free block map index"));
    if (block_count == 0 || directory_size == 0 || directory_size > block_size * (block_size / 4))
        return std::unexpected(make_error(ErrorCode::unsupported_msf, "invalid MSF directory size"));
    if (block_map >= block_count)
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF block map address is out of range"));

    const std::uint64_t file_bytes = static_cast<std::uint64_t>(block_count) * block_size;
    if (file_bytes > file_data.size())
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF block count exceeds the file size"));
    if (directory_size > file_bytes)
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF directory size exceeds the file size"));

    const std::uint32_t directory_block_count = (directory_size + block_size - 1) / block_size;
    if (directory_block_count == 0 || directory_block_count > block_size / 4)
        return std::unexpected(make_error(ErrorCode::unsupported_msf, "MSF directory is too large for the block map"));

    const std::uint64_t map_offset = static_cast<std::uint64_t>(block_map) * block_size;
    if (map_offset + static_cast<std::uint64_t>(directory_block_count) * 4 > file_data.size())
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF block map exceeds the file size"));
    const ByteReader map_reader(file_data.subspan(static_cast<std::size_t>(map_offset),
                                             static_cast<std::size_t>(directory_block_count) * 4));
    std::vector<std::uint32_t> directory_blocks(directory_block_count);
    for (std::uint32_t i = 0; i < directory_block_count; ++i)
    {
        const auto index = map_reader.u32(static_cast<std::size_t>(i) * 4);
        if (!index || *index >= block_count)
            return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF directory block index is out of range"));
        directory_blocks[i] = *index;
    }

    std::vector<std::byte> directory(directory_size);
    for (std::uint32_t i = 0; i < directory_block_count; ++i)
    {
        const std::size_t chunk = std::min<std::size_t>(block_size, directory_size - static_cast<std::size_t>(i) * block_size);
        const std::uint64_t at = static_cast<std::uint64_t>(directory_blocks[i]) * block_size;
        if (at + chunk > file_data.size())
            return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF directory block is out of range"));
        std::memcpy(directory.data() + static_cast<std::size_t>(i) * block_size, file_data.data() + at, chunk);
    }

    const ByteReader dir_reader(directory);
    const auto stream_count_v = dir_reader.u32(0);
    if (!stream_count_v)
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF directory is truncated"));
    const std::uint32_t stream_count = *stream_count_v;
    if (stream_count > (directory_size - 4) / 4)
        return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF stream count exceeds the directory"));
    msf.block_size = block_size;
    msf.stream_count = stream_count;
    msf.stream_sizes.assign(stream_count, 0);
    std::size_t cursor = 4;
    for (std::uint32_t i = 0; i < stream_count; ++i)
    {
        const auto size = dir_reader.u32(cursor);
        if (!size)
            return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF stream size table is truncated"));
        msf.stream_sizes[i] = *size == kNilStreamSize ? 0u : *size;
        cursor += 4;
    }
    for (std::uint32_t i = 0; i < stream_count; ++i)
    {
        if (msf.stream_sizes[i] > file_data.size())
            return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF stream size exceeds the file size"));
        const std::uint64_t blocks = (static_cast<std::uint64_t>(msf.stream_sizes[i]) + block_size - 1) / block_size;
        if (blocks > (directory_size - cursor) / 4)
            return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF stream block list exceeds the directory"));
        for (std::uint64_t b = 0; b < blocks; ++b)
        {
            const auto index = dir_reader.u32(cursor);
            if (!index || *index >= block_count)
                return std::unexpected(make_error(ErrorCode::malformed_msf, "MSF stream block index is out of range"));
            cursor += 4;
        }
    }
    if (stream_count <= kDbiStreamIndex)
        return std::unexpected(make_error(ErrorCode::missing_stream, "PDB has no info, TPI or DBI stream"));

    const auto validation = PDB::ValidateFile(file_data.data(), file_data.size());
    if (validation != PDB::ErrorCode::Success)
        return std::unexpected(make_error(ErrorCode::invalid_superblock, "raw_pdb validation failed"));
    raw.emplace(PDB::CreateRawFile(file_data.data()));

    auto info_result = parse_info();
    if (!info_result)
        return std::unexpected(info_result.error());
    pdb_info = std::move(*info_result);
    if (pdb_info.fast_link)
        return std::unexpected(make_error(ErrorCode::fast_link_unsupported, "PDB uses /DEBUG:FASTLINK"));

    auto dbi_result = parse_dbi();
    if (!dbi_result)
        return std::unexpected(dbi_result.error());
    dbi = *dbi_result;
    Status status = load_image_sections();
    if (!status)
        return status;
    status = load_types();
    if (!status)
        return status;
    auto module_result = load_modules();
    if (!module_result)
        return std::unexpected(module_result.error());
    modules = std::move(*module_result);
    return {};
}

Result<std::vector<std::byte>> PdbView::Impl::read_stream(std::uint32_t index, std::uint32_t size_limit) const
{
    if (!raw)
        return std::unexpected(make_error(ErrorCode::unsupported, "PDB was not initialized"));
    if (index >= msf.stream_count)
        return std::unexpected(make_error(ErrorCode::missing_stream, "MSF stream index is out of range"));
    const std::uint32_t stream_size = msf.stream_sizes[index];
    if (stream_size == 0)
        return std::vector<std::byte>{};
    std::uint32_t read_size = stream_size;
    if (size_limit != 0)
    {
        if (size_limit > stream_size)
            return std::unexpected(make_error(ErrorCode::invalid_stream, "stream size exceeds the actual stream"));
        read_size = size_limit;
    }
    const PDB::CoalescedMSFStream stream = raw->CreateMSFStream<PDB::CoalescedMSFStream>(index, read_size);
    std::vector<std::byte> result(read_size);
    if (read_size != 0)
        std::memcpy(result.data(), stream.GetDataAtOffset<const std::byte>(0), read_size);
    return result;
}

Result<Info> PdbView::Impl::parse_info() const
{
    auto bytes = read_stream(kInfoStreamIndex);
    if (!bytes)
        return std::unexpected(bytes.error());
    const std::vector<std::byte>& stream = *bytes;
    if (stream.size() < 28)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "PDB info stream is too small"));
    const ByteReader r(stream);
    Info result;
    result.version = r.u32(0).value_or(0);
    result.signature = r.u32(4).value_or(0);
    result.age = r.u32(8).value_or(0);
    result.guid.data1 = r.u32(12).value_or(0);
    result.guid.data2 = r.u16(16).value_or(0);
    result.guid.data3 = r.u16(18).value_or(0);
    for (std::size_t i = 0; i < 8; ++i)
        result.guid.data4[i] = r.u8(20 + i).value_or(0);

    std::size_t cursor = 28;
    const auto named_length = r.u32(cursor);
    if (!named_length || static_cast<std::uint64_t>(cursor) + 4 + *named_length > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "PDB info named stream map is truncated"));
    cursor += 4 + *named_length;
    if (cursor + 8 > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "PDB info hash table header is truncated"));
    const std::uint32_t hash_size = r.u32(cursor).value_or(0);
    cursor += 8;
    for (int bitvector = 0; bitvector < 2; ++bitvector)
    {
        const auto words = r.u32(cursor);
        if (!words || static_cast<std::uint64_t>(cursor) + 4 + static_cast<std::uint64_t>(*words) * 4 > stream.size())
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "PDB info bit vector is truncated"));
        cursor += 4 + static_cast<std::size_t>(*words) * 4;
    }
    if (cursor + static_cast<std::uint64_t>(hash_size) * 8 > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "PDB info hash table is truncated"));
    cursor += static_cast<std::size_t>(hash_size) * 8;
    while (cursor + 4 <= stream.size())
    {
        const std::uint32_t code = r.u32(cursor).value_or(0);
        result.feature_codes.push_back(code);
        if (code == 0x494E494Du) // "MINI", /DEBUG:FASTLINK
            result.fast_link = true;
        cursor += 4;
    }
    return result;
}

Result<DbiInfo> PdbView::Impl::parse_dbi() const
{
    auto bytes = read_stream(kDbiStreamIndex);
    if (!bytes)
        return std::unexpected(bytes.error());
    const std::vector<std::byte>& stream = *bytes;
    if (stream.size() < 64)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "DBI stream is too small"));
    const ByteReader r(stream);
    if (r.u32(0).value_or(0) != 0xFFFFFFFFu)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "invalid DBI stream signature"));
    const std::uint32_t version = r.u32(4).value_or(0);
    if (version != 19990903u && version != 20091201u)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "unsupported DBI stream version"));

    DbiInfo dbi_info;
    dbi_info.age = r.u32(8).value_or(0);
    dbi_info.global_stream_index = r.u16(12).value_or(0xFFFF);
    dbi_info.public_stream_index = r.u16(16).value_or(0xFFFF);
    dbi_info.symbol_record_stream_index = r.u16(20).value_or(0xFFFF);
    dbi_info.module_info_size = r.u32(24).value_or(0);
    dbi_info.section_contribution_size = r.u32(28).value_or(0);
    dbi_info.section_map_size = r.u32(32).value_or(0);
    dbi_info.source_info_size = r.u32(36).value_or(0);
    dbi_info.type_server_map_size = r.u32(40).value_or(0);
    dbi_info.ec_size = r.u32(52).value_or(0);
    dbi_info.optional_debug_header_size = r.u32(48).value_or(0);
    dbi_info.machine = r.u16(58).value_or(0);

    std::uint64_t total = 64;
    total += dbi_info.module_info_size;
    total += dbi_info.section_contribution_size;
    total += dbi_info.section_map_size;
    total += dbi_info.source_info_size;
    total += dbi_info.type_server_map_size;
    total += dbi_info.ec_size;
    if (total > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "DBI substreams exceed the DBI stream"));
    dbi_info.debug_header_offset = static_cast<std::uint32_t>(total);
    if (dbi_info.optional_debug_header_size != 0)
    {
        if (dbi_info.optional_debug_header_size < 22 ||
            static_cast<std::uint64_t>(dbi_info.debug_header_offset) + dbi_info.optional_debug_header_size > stream.size())
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "DBI debug header substream is invalid"));
    }
    return dbi_info;
}

Status PdbView::Impl::load_image_sections()
{
    image_section_rvas.clear();
    if (dbi.optional_debug_header_size == 0)
        return {};
    auto dbi_bytes = read_stream(kDbiStreamIndex);
    if (!dbi_bytes)
        return std::unexpected(dbi_bytes.error());
    const ByteReader dbi_reader(*dbi_bytes);
    const std::uint16_t section_stream = dbi_reader.u16(dbi.debug_header_offset + 10).value_or(0xFFFF);
    if (section_stream == 0xFFFF || section_stream >= msf.stream_count)
        return {};
    if (msf.stream_sizes[section_stream] == 0 || msf.stream_sizes[section_stream] % 40 != 0)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "DBI image section stream is invalid"));
    auto section_bytes = read_stream(section_stream);
    if (!section_bytes)
        return std::unexpected(section_bytes.error());
    const ByteReader sections(*section_bytes);
    const std::size_t count = sections.size() / 40;
    image_section_rvas.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        image_section_rvas.push_back(sections.u32(i * 40 + 12).value_or(0));
    return {};
}

Result<std::optional<std::uint32_t>> PdbView::Impl::section_offset_to_rva(std::uint16_t section, std::uint32_t offset) const
{
    if (image_section_rvas.empty())
        return std::optional<std::uint32_t>{};
    if (section == 0 || section > image_section_rvas.size())
        return std::optional<std::uint32_t>{};
    const std::uint64_t rva = static_cast<std::uint64_t>(image_section_rvas[section - 1]) + offset;
    if (rva > std::numeric_limits<std::uint32_t>::max())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "symbol RVA overflow"));
    return std::optional<std::uint32_t>(static_cast<std::uint32_t>(rva));
}

Result<std::vector<ModuleInfo>> PdbView::Impl::load_modules() const
{
    auto dbi_bytes = read_stream(kDbiStreamIndex);
    if (!dbi_bytes)
        return std::unexpected(dbi_bytes.error());
    const std::vector<std::byte>& stream = *dbi_bytes;
    const ByteReader r(stream);
    const std::size_t start = 64;
    const std::size_t end = start + dbi.module_info_size;
    if (end > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "DBI module info substream exceeds bounds"));

    std::vector<ModuleInfo> result;
    std::size_t cursor = start;
    while (cursor + 64 <= end)
    {
        const std::size_t record = cursor;
        ModuleInfo module;
        module.symbol_stream_index = r.u16(record + 34).value_or(0xFFFF);
        module.symbol_size = r.u32(record + 36).value_or(0);
        module.c11_size = r.u32(record + 40).value_or(0);
        module.c13_size = r.u32(record + 44).value_or(0);
        module.source_file_count = r.u16(record + 48).value_or(0);
        cursor += 64;
        const auto name = r.cstring(cursor, end - cursor);
        if (!name)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "module name is not terminated"));
        module.name = std::string(*name);
        cursor += name->size() + 1;
        const auto object_name = r.cstring(cursor, end - cursor);
        if (!object_name)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "module object name is not terminated"));
        module.object_name = std::string(*object_name);
        cursor += object_name->size() + 1;
        cursor = (cursor + 3) & ~std::size_t(3);
        if (cursor > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "module info record exceeds substream"));
        result.push_back(std::move(module));
    }
    if (cursor != end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "trailing bytes in module info substream"));
    return result;
}

Status PdbView::Impl::load_types()
{
    auto bytes = read_stream(kTpiStreamIndex);
    if (!bytes)
        return std::unexpected(bytes.error());
    type_stream = std::move(*bytes);
    const std::vector<std::byte>& stream = type_stream;
    if (stream.size() < 56)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "TPI stream is too small"));
    const ByteReader r(stream);
    const std::uint32_t version = r.u32(0).value_or(0);
    if (version != 20040203u)
        return std::unexpected(make_error(ErrorCode::unsupported, "unsupported TPI stream version"));
    const std::uint32_t header_size = r.u32(4).value_or(0);
    const std::uint32_t first_index = r.u32(8).value_or(0);
    const std::uint32_t last_index = r.u32(12).value_or(0);
    const std::uint32_t record_bytes = r.u32(16).value_or(0);
    if (header_size < 56 || header_size > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "invalid TPI header size"));
    if (last_index < first_index)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "invalid TPI type index range"));
    const std::uint64_t record_end = static_cast<std::uint64_t>(header_size) + record_bytes;
    if (record_end > stream.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI type records exceed the stream"));
    const std::uint64_t expected_count = static_cast<std::uint64_t>(last_index) - first_index;
    if (expected_count > record_bytes / 4)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI type index count is inconsistent with record bytes"));

    TypeTable table;
    table.first_index = first_index;
    table.last_index = last_index;
    table.records.reserve(static_cast<std::size_t>(expected_count));
    std::size_t cursor = header_size;
    const std::size_t end = static_cast<std::size_t>(record_end);
    while (cursor < end)
    {
        if (cursor + 4 > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI record header is truncated"));
        const std::uint16_t rec_size = r.u16(cursor).value_or(0);
        const std::uint16_t kind = r.u16(cursor + 2).value_or(0);
        if (rec_size < 2)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI record size is invalid"));
        const std::uint64_t rec_end = static_cast<std::uint64_t>(cursor) + 2 + rec_size;
        if (rec_end > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI record exceeds the record bytes"));
        table.records.push_back(TypeRecordRef{static_cast<std::uint32_t>(cursor), rec_size, kind});
        cursor = static_cast<std::size_t>(rec_end);
    }
    if (cursor != end || table.records.size() != expected_count)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "TPI record count does not match type index range"));
    types = std::move(table);
    return {};
}

namespace
{
constexpr std::uint32_t kHashSignature = 0xFFFFFFFFu;
constexpr std::uint32_t kHashVersion = 0xEFFE0000u + 19990810u;

struct RecordSpan
{
    std::uint16_t kind{0};
    std::size_t data_offset{0};
    std::size_t data_end{0};
};

Result<RecordSpan> read_record(const ByteReader& reader, std::size_t offset)
{
    const auto size = reader.u16(offset);
    const auto kind = reader.u16(offset + 2);
    if (!size || !kind || *size < 2)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "symbol/type record header is truncated"));
    const std::uint64_t end = static_cast<std::uint64_t>(offset) + 2 + *size;
    if (end > reader.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "record exceeds the stream bounds"));
    return RecordSpan{*kind, offset + 4, static_cast<std::size_t>(end)};
}

Result<std::string> record_name(const ByteReader& reader, std::size_t offset, std::size_t end)
{
    if (offset > end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "record name offset is out of bounds"));
    const auto text = reader.cstring(offset, end - offset);
    if (!text)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "record name is not terminated"));
    return std::string(*text);
}

Result<std::pair<std::size_t, std::uint32_t>> hash_records_view(const ByteReader& reader, std::size_t header_offset)
{
    if (header_offset + 16 > reader.size())
        return std::unexpected(make_error(ErrorCode::invalid_stream, "hash table header is truncated"));
    const std::uint32_t signature = reader.u32(header_offset).value_or(0);
    const std::uint32_t version = reader.u32(header_offset + 4).value_or(0);
    const std::uint32_t size = reader.u32(header_offset + 8).value_or(0);
    if (signature != kHashSignature || version != kHashVersion)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "invalid hash table signature or version"));
    if (size % 8 != 0)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "hash table size is not a multiple of a hash record"));
    const std::size_t records_offset = header_offset + 16;
    if (records_offset + size > reader.size())
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "hash table records exceed the stream"));
    return std::pair{records_offset, size / 8};
}

} // namespace

Result<std::vector<Symbol>> PdbView::Impl::parse_public_symbols() const
{
    std::vector<Symbol> result;
    if (dbi.public_stream_index == 0xFFFF || dbi.symbol_record_stream_index == 0xFFFF)
        return result;
    auto public_bytes = read_stream(dbi.public_stream_index);
    if (!public_bytes)
        return std::unexpected(public_bytes.error());
    auto symbol_bytes = read_stream(dbi.symbol_record_stream_index);
    if (!symbol_bytes)
        return std::unexpected(symbol_bytes.error());
    if (public_bytes->size() < 44)
        return std::unexpected(make_error(ErrorCode::invalid_stream, "public symbol stream is too small"));
    const ByteReader pub(*public_bytes);
    const ByteReader sym(*symbol_bytes);
    auto table = hash_records_view(pub, 28);
    if (!table)
        return std::unexpected(table.error());
    const std::size_t records_offset = table->first;
    const std::uint32_t count = table->second;
    for (std::uint32_t i = 0; i < count; ++i)
    {
        const std::uint32_t raw_offset = pub.u32(records_offset + static_cast<std::size_t>(i) * 8).value_or(0);
        if (raw_offset == 0)
            continue;
        const std::size_t record_offset = raw_offset - 1u;
        auto span = read_record(sym, record_offset);
        if (!span)
            return std::unexpected(span.error());
        if (span->kind != kSPub32)
            continue;
        if (span->data_end - span->data_offset < 10)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "S_PUB32 record is truncated"));
        const std::uint32_t offset = sym.u32(span->data_offset + 4).value_or(0);
        const std::uint16_t section = sym.u16(span->data_offset + 8).value_or(0);
        auto name = record_name(sym, span->data_offset + 10, span->data_end);
        if (!name)
            return std::unexpected(name.error());
        auto rva = section_offset_to_rva(section, offset);
        if (!rva)
            return std::unexpected(rva.error());
        Symbol symbol;
        symbol.name = std::move(*name);
        symbol.kind = SymbolKind::public_symbol;
        symbol.rva = *rva;
        symbol.section = section;
        symbol.offset = offset;
        result.push_back(std::move(symbol));
    }
    return result;
}

Result<std::vector<Symbol>> PdbView::Impl::parse_global_symbols() const
{
    std::vector<Symbol> result;
    if (dbi.global_stream_index == 0xFFFF || dbi.symbol_record_stream_index == 0xFFFF)
        return result;
    auto global_bytes = read_stream(dbi.global_stream_index);
    if (!global_bytes)
        return std::unexpected(global_bytes.error());
    auto symbol_bytes = read_stream(dbi.symbol_record_stream_index);
    if (!symbol_bytes)
        return std::unexpected(symbol_bytes.error());
    const ByteReader glob(*global_bytes);
    const ByteReader sym(*symbol_bytes);
    auto table = hash_records_view(glob, 0);
    if (!table)
        return std::unexpected(table.error());
    const std::size_t records_offset = table->first;
    const std::uint32_t count = table->second;
    for (std::uint32_t i = 0; i < count; ++i)
    {
        const std::uint32_t raw_offset = glob.u32(records_offset + static_cast<std::size_t>(i) * 8).value_or(0);
        if (raw_offset == 0)
            continue;
        auto span = read_record(sym, raw_offset - 1u);
        if (!span)
            return std::unexpected(span.error());
        const std::size_t len = span->data_end - span->data_offset;
        Symbol symbol;
        if (span->kind == kSGData32 || span->kind == kSLData32 ||
            span->kind == kSGThread32 || span->kind == kSLThread32)
        {
            if (len < 10)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "data symbol record is truncated"));
            const std::uint32_t type_index = sym.u32(span->data_offset).value_or(0);
            const std::uint32_t offset = sym.u32(span->data_offset + 4).value_or(0);
            const std::uint16_t section = sym.u16(span->data_offset + 8).value_or(0);
            auto name = record_name(sym, span->data_offset + 10, span->data_end);
            if (!name)
                return std::unexpected(name.error());
            symbol.name = std::move(*name);
            symbol.kind = (span->kind == kSGData32) ? SymbolKind::global_data
                : (span->kind == kSLData32) ? SymbolKind::local_data
                : SymbolKind::thread_local_data;
            symbol.type_index = type_index;
            symbol.section = section;
            symbol.offset = offset;
            auto rva = section_offset_to_rva(section, offset);
            if (!rva)
                return std::unexpected(rva.error());
            symbol.rva = *rva;
        }
        else if (span->kind == kSUdt || span->kind == kSUdtSt)
        {
            if (len < 4)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "S_UDT record is truncated"));
            auto name = record_name(sym, span->data_offset + 4, span->data_end);
            if (!name)
                return std::unexpected(name.error());
            symbol.name = std::move(*name);
            symbol.kind = SymbolKind::user_defined_type;
            symbol.type_index = sym.u32(span->data_offset).value_or(0);
        }
        else
        {
            continue;
        }
        result.push_back(std::move(symbol));
    }
    return result;
}

Result<std::vector<Symbol>> PdbView::Impl::parse_module_symbols() const
{
    std::vector<Symbol> result;
    for (std::uint32_t module_index = 0; module_index < modules.size(); ++module_index)
    {
        const ModuleInfo& module = modules[module_index];
        if (module.symbol_stream_index == 0xFFFF || module.symbol_size == 0)
            continue;
        if (module.symbol_stream_index >= msf.stream_count)
            return std::unexpected(make_error(ErrorCode::missing_stream, "module symbol stream index is out of range"));
        auto symbol_bytes = read_stream(module.symbol_stream_index, module.symbol_size);
        if (!symbol_bytes)
            return std::unexpected(symbol_bytes.error());
        if (symbol_bytes->size() < 4)
            return std::unexpected(make_error(ErrorCode::invalid_stream, "module symbol stream is too small"));
        const ByteReader sym(*symbol_bytes);
        std::size_t offset = 4;
        while (offset < sym.size())
        {
            if (offset + 4 > sym.size())
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "module symbol header is truncated"));
            auto span = read_record(sym, offset);
            if (!span)
                return std::unexpected(span.error());
            const std::size_t len = span->data_end - span->data_offset;
            Symbol symbol;
            symbol.module_index = module_index;
            bool keep = false;

            if (span->kind == kSGProc32 || span->kind == kSLProc32 ||
                span->kind == kSGProc32Id || span->kind == kSLProc32Id)
            {
                if (len < 35)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "procedure symbol record is truncated"));
                symbol.type_index = sym.u32(span->data_offset + 24).value_or(0);
                symbol.offset = sym.u32(span->data_offset + 28).value_or(0);
                symbol.section = sym.u16(span->data_offset + 32).value_or(0);
                auto name = record_name(sym, span->data_offset + 35, span->data_end);
                if (!name)
                    return std::unexpected(name.error());
                symbol.name = std::move(*name);
                symbol.kind = SymbolKind::function;
                auto rva = section_offset_to_rva(symbol.section, symbol.offset);
                if (!rva)
                    return std::unexpected(rva.error());
                symbol.rva = *rva;
                keep = true;
            }
            else if (span->kind == kSThunk32)
            {
                if (len < 21)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "thunk symbol record is truncated"));
                symbol.offset = sym.u32(span->data_offset + 12).value_or(0);
                symbol.section = sym.u16(span->data_offset + 16).value_or(0);
                const std::uint8_t thunk_ordinal = sym.u8(span->data_offset + 20).value_or(0);
                auto name = record_name(sym, span->data_offset + 21, span->data_end);
                if (!name)
                    return std::unexpected(name.error());
                symbol.name = name->empty() && thunk_ordinal == 5 ? std::string("ILT") : std::move(*name);
                symbol.kind = SymbolKind::thunk;
                auto rva = section_offset_to_rva(symbol.section, symbol.offset);
                if (!rva)
                    return std::unexpected(rva.error());
                symbol.rva = *rva;
                keep = true;
            }
            else if (span->kind == kSTrampoline)
            {
                if (len < 16)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "trampoline symbol record is truncated"));
                symbol.offset = sym.u32(span->data_offset + 4).value_or(0);
                symbol.section = sym.u16(span->data_offset + 12).value_or(0);
                auto rva = section_offset_to_rva(symbol.section, symbol.offset);
                if (!rva)
                    return std::unexpected(rva.error());
                symbol.name = "ILT";
                symbol.kind = SymbolKind::thunk;
                symbol.rva = *rva;
                keep = true;
            }
            else if (span->kind == kSLData32 || span->kind == kSGData32 ||
                     span->kind == kSLThread32 || span->kind == kSGThread32)
            {
                if (len < 10)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "module data symbol record is truncated"));
                symbol.type_index = sym.u32(span->data_offset).value_or(0);
                symbol.offset = sym.u32(span->data_offset + 4).value_or(0);
                symbol.section = sym.u16(span->data_offset + 8).value_or(0);
                auto name = record_name(sym, span->data_offset + 10, span->data_end);
                if (!name)
                    return std::unexpected(name.error());
                symbol.name = std::move(*name);
                symbol.kind = span->kind == kSGData32 ? SymbolKind::global_data
                    : span->kind == kSLData32 ? SymbolKind::local_data
                    : SymbolKind::thread_local_data;
                auto rva = section_offset_to_rva(symbol.section, symbol.offset);
                if (!rva)
                    return std::unexpected(rva.error());
                symbol.rva = *rva;
                keep = true;
            }
            else if (span->kind == kSUdt || span->kind == kSUdtSt)
            {
                if (len < 4)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "module S_UDT record is truncated"));
                symbol.type_index = sym.u32(span->data_offset).value_or(0);
                auto name = record_name(sym, span->data_offset + 4, span->data_end);
                if (!name)
                    return std::unexpected(name.error());
                symbol.name = std::move(*name);
                symbol.kind = SymbolKind::user_defined_type;
                keep = true;
            }

            if (keep)
                result.push_back(std::move(symbol));

            const std::size_t next = (span->data_end + 3) & ~std::size_t(3);
            if (next <= offset)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "module symbol offset did not advance"));
            if (next > sym.size())
            {
                if (next - sym.size() >= 4)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "module symbol padding exceeds the stream"));
                offset = sym.size();
                break;
            }
            offset = next;
        }
    }
    return result;
}

Result<std::vector<Symbol>> PdbView::Impl::parse_symbols() const
{
    std::vector<Symbol> result;
    auto append = [&result](Result<std::vector<Symbol>> part) -> Status {
        if (!part)
            return std::unexpected(part.error());
        result.insert(result.end(), std::make_move_iterator(part->begin()), std::make_move_iterator(part->end()));
        return {};
    };
    Status status = append(parse_public_symbols());
    if (!status) return std::unexpected(status.error());
    status = append(parse_global_symbols());
    if (!status) return std::unexpected(status.error());
    status = append(parse_module_symbols());
    if (!status) return std::unexpected(status.error());
    return result;
}

namespace
{
const TypeRecordRef* find_record(const TypeTable& table, std::uint32_t index) noexcept
{
    if (index < table.first_index || index >= table.last_index)
        return nullptr;
    const std::size_t i = static_cast<std::size_t>(index - table.first_index);
    if (i >= table.records.size())
        return nullptr;
    return &table.records[i];
}

struct AggregateRecord
{
    std::uint16_t property{0};
    std::uint32_t field_index{0};
    std::optional<std::uint64_t> size;
    std::string name;
};

Result<AggregateRecord> parse_aggregate_record(const ByteReader& reader, const TypeRecordRef& ref)
{
    const std::size_t data = static_cast<std::size_t>(ref.offset) + 4;
    const std::size_t end = static_cast<std::size_t>(ref.offset) + 2 + ref.size;
    if (data > end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "type record bounds are invalid"));
    auto has = [data, end](std::size_t at, std::size_t len) noexcept {
        return at >= data && at <= end && len <= end - at;
    };

    AggregateRecord out;
    auto read_aggregate = [&](std::size_t property_rel, std::size_t field_rel,
                              std::size_t leaf_rel, bool wide_property) -> Result<AggregateRecord>
    {
        if (!has(data, leaf_rel))
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "aggregate type record is truncated"));
        const std::size_t property_offset = data + property_rel;
        const std::size_t field_offset = data + field_rel;
        const std::size_t leaf_offset = data + leaf_rel;
        const std::uint32_t raw_property = wide_property
            ? reader.u32(property_offset).value_or(0)
            : reader.u16(property_offset).value_or(0);
        out.property = static_cast<std::uint16_t>(raw_property & 0xFFFFu);
        out.field_index = reader.u32(field_offset).value_or(0);
        // Even forward declarations carry a numeric leaf (typically 0) before
        // the name, so parse the leaf unconditionally.
        auto leaf = read_numeric_leaf(reader, leaf_offset, end);
        if (!leaf)
            return std::unexpected(leaf.error());
        out.size = leaf->unsigned_value;
        auto name = record_name(reader, leaf->next_offset, end);
        if (!name)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "aggregate name is invalid"));
        out.name = std::move(*name);
        return out;
    };
    if (ref.kind == kLfClass || ref.kind == kLfStructure)
        return read_aggregate(2, 4, 16, false);
    if (ref.kind == kLfClass2 || ref.kind == kLfStructure2)
        return read_aggregate(2, 6, 18, true);
    if (ref.kind == kLfUnion)
        return read_aggregate(2, 4, 8, false);
    return std::unexpected(make_error(ErrorCode::malformed_pdb, "not an aggregate type record"));
}

} // namespace

Result<std::string> PdbView::Impl::type_name(const TypeTable& table, std::uint32_t type_index, int depth) const
{
    if (depth > 16)
        return std::string("unknown_type");
    if (type_index < table.first_index)
    {
        const PrimitiveInfo info = primitive_info(static_cast<std::uint16_t>(type_index));
        std::string name = info.name ? info.name : "unknown_type";
        if (info.is_pointer)
            name += "*";
        return name;
    }
    const TypeRecordRef* ref = find_record(table, type_index);
    if (!ref)
        return std::string("unknown_type");
    const ByteReader reader(type_stream);
    const std::size_t data = static_cast<std::size_t>(ref->offset) + 4;
    const std::size_t end = static_cast<std::size_t>(ref->offset) + 2 + ref->size;
    if (data > end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "type record bounds are invalid"));

    switch (ref->kind)
    {
    case kLfModifier:
    {
        const auto base = reader.u32(data);
        if (!base || end - data < 6)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_MODIFIER record is truncated"));
        const std::uint16_t attr = reader.u16(data + 4).value_or(0);
        auto inner = type_name(table, *base, depth + 1);
        if (!inner)
            return std::unexpected(inner.error());
        std::string prefix;
        if (attr & 1u) prefix += "const ";
        if (attr & 2u) prefix += "volatile ";
        if (attr & 4u) prefix += "unaligned ";
        return prefix + *inner;
    }
    case kLfPointer:
    {
        const auto base = reader.u32(data);
        if (!base || end - data < 4)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_POINTER record is truncated"));
        auto inner = type_name(table, *base, depth + 1);
        if (!inner)
            return std::unexpected(inner.error());
        return *inner + "*";
    }
    case kLfArray:
    {
        const auto elem = reader.u32(data);
        if (!elem || end - data < 8)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_ARRAY record is truncated"));
        auto inner = type_name(table, *elem, depth + 1);
        if (!inner)
            return std::unexpected(inner.error());
        return *inner + "[]";
    }
    case kLfBitfield:
    {
        const auto base = reader.u32(data);
        if (!base || end - data < 6)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_BITFIELD record is truncated"));
        return type_name(table, *base, depth + 1);
    }
    case kLfProcedure:
    case kLfMFunction:
        return std::string("function");
    case kLfFieldList:
        return std::string("field_list");
    case kLfArgList:
        return std::string("arg_list");
    case kLfClass:
    case kLfStructure:
    case kLfUnion:
    case kLfClass2:
    case kLfStructure2:
    {
        auto agg = parse_aggregate_record(reader, *ref);
        if (!agg)
            return std::unexpected(agg.error());
        return std::move(agg->name);
    }
    case kLfEnum:
    {
        if (end - data < 12)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_ENUM record is truncated"));
        auto name = record_name(reader, data + 12, end);
        if (!name)
            return std::unexpected(name.error());
        return std::string(*name);
    }
    case kLfAlias:
    {
        if (end - data < 4)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_ALIAS record is truncated"));
        auto name = record_name(reader, data + 4, end);
        if (!name)
            return std::unexpected(name.error());
        if (!name->empty())
            return std::string(*name);
        const auto base = reader.u32(data);
        if (!base)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_ALIAS record is truncated"));
        return type_name(table, *base, depth + 1);
    }
    default:
        return std::string("unknown_type");
    }
}

Result<void> PdbView::Impl::collect_fields(const ByteReader& reader, const TypeRecordRef& ref,
                                           std::uint32_t field_list_index, std::vector<Field>& out,
                                           std::unordered_set<std::uint32_t>& visited, int depth) const
{
    if (depth > 16)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list nesting is too deep"));
    if (!visited.insert(field_list_index).second)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list cycle detected"));
    if (ref.kind != kLfFieldList)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "member type is not an LF_FIELDLIST"));
    const std::size_t end = static_cast<std::size_t>(ref.offset) + 2 + ref.size;
    std::size_t offset = static_cast<std::size_t>(ref.offset) + 4;
    if (offset > end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list bounds are invalid"));

    auto read_name_at = [&](std::size_t at) -> Result<std::string> {
        auto name = record_name(reader, at, end);
        if (!name)
            return std::unexpected(name.error());
        return std::string(*name);
    };

    while (offset < end)
    {
        const auto first = reader.u8(offset);
        if (!first)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list is truncated"));
        if (*first >= 0xF0u)
        {
            // LF_PADn is encoded as a descending sequence: LF_PAD3 LF_PAD2 LF_PAD1
            // for three padding bytes. The low nibble of the first byte is the
            // total number of padding bytes in the sequence.
            std::size_t skip = *first & 0x0Fu;
            if (skip == 0)
                skip = 1;
            if (skip > end - offset)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list padding is out of bounds"));
            offset += skip;
            continue;
        }
        if (offset + 2 > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list leaf kind is truncated"));
        const std::uint16_t kind = reader.u16(offset).value_or(0);
        offset += 2;
        if (!kind)
        {
            // Trailing zero padding at the end of a field list record.
            bool all_zero = true;
            for (std::size_t i = offset; i < end; ++i)
            {
                if (reader.u8(i).value_or(1) != 0)
                {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero)
                break;
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "invalid zero leaf in field list"));
        }

        auto read_leaf_at = [&](std::size_t at) -> Result<NumericLeaf> {
            return read_numeric_leaf(reader, at, end);
        };

        if (kind == kLfMember || kind == kLfMemberSt || kind == kLfSTMember || kind == kLfSTMemberSt)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "member record is truncated"));
            const std::uint32_t index = reader.u32(offset + 2).value_or(0);
            offset += 6;
            Field field;
            field.type_index = index;
            if (kind == kLfMember || kind == kLfMemberSt)
            {
                auto leaf = read_leaf_at(offset);
                if (!leaf)
                    return std::unexpected(leaf.error());
                field.offset = leaf->unsigned_value;
                offset = leaf->next_offset;
            }
            else
            {
                field.is_static = true;
            }
            auto field_name = read_name_at(offset);
            if (!field_name)
                return std::unexpected(field_name.error());
            field.name = std::move(*field_name);
            offset += field.name.size() + 1;

            // Resolve the member type, including bitfields.
            const TypeRecordRef* member_type = find_record(types, index);
            if (member_type && member_type->kind == kLfBitfield)
            {
                const std::size_t data = static_cast<std::size_t>(member_type->offset) + 4;
                if (member_type->size < 2 + 6)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "bitfield record is truncated"));
                const std::uint32_t base = reader.u32(data).value_or(0);
                field.bitfield = Bitfield{reader.u8(data + 4).value_or(0), reader.u8(data + 5).value_or(0)};
                auto name = type_name(types, base, 0);
                if (!name)
                    return std::unexpected(name.error());
                field.type_name = std::move(*name);
            }
            else
            {
                auto name = type_name(types, index, 0);
                if (!name)
                    return std::unexpected(name.error());
                field.type_name = std::move(*name);
            }
            out.push_back(std::move(field));
        }
        else if (kind == kLfEnumerate)
        {
            if (offset + 2 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enumerator record is truncated"));
            offset += 2;
            auto leaf = read_leaf_at(offset);
            if (!leaf)
                return std::unexpected(leaf.error());
            offset = leaf->next_offset;
            auto name = read_name_at(offset);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
        }
        else if (kind == kLfIndex)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list index is truncated"));
            const std::uint32_t index = reader.u32(offset + 2).value_or(0);
            offset += 6;
            const TypeRecordRef* nested = find_record(types, index);
            if (!nested)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list index is out of range"));
            Status status = collect_fields(reader, *nested, index, out, visited, depth + 1);
            if (!status)
                return std::unexpected(status.error());
        }
        else if (kind == kLfBClass || kind == kLfBInterface)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "base class record is truncated"));
            offset += 6;
            auto leaf = read_leaf_at(offset);
            if (!leaf)
                return std::unexpected(leaf.error());
            offset = leaf->next_offset;
        }
        else if (kind == kLfVBClass || kind == kLfIVBClass)
        {
            if (offset + 10 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "virtual base class record is truncated"));
            offset += 10;
            auto vbp_leaf = read_leaf_at(offset);
            if (!vbp_leaf)
                return std::unexpected(vbp_leaf.error());
            offset = vbp_leaf->next_offset;
            auto vbt_leaf = read_leaf_at(offset);
            if (!vbt_leaf)
                return std::unexpected(vbt_leaf.error());
            offset = vbt_leaf->next_offset;
        }
        else if (kind == kLfVFuncTab || kind == kLfFriendCls)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list leaf is truncated"));
            offset += 6;
        }
        else if (kind == kLfNestType || kind == kLfNestTypeSt || kind == kLfMethod || kind == kLfMethodSt)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "nested type/method record is truncated"));
            offset += 6;
            auto name = read_name_at(offset);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
        }
        else if (kind == kLfNestTypeEx || kind == kLfNestTypeExSt ||
                 kind == kLfMemberModify || kind == kLfMemberModifySt ||
                 kind == kLfFriendFcn || kind == kLfFriendFcnSt)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list record is truncated"));
            offset += 6;
            auto name = read_name_at(offset);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
        }
        else if (kind == kLfManaged || kind == kLfManagedSt)
        {
            auto name = read_name_at(offset);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
        }
        else if (kind == kLfOneMethod || kind == kLfOneMethodSt)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "one-method record is truncated"));
            const std::uint16_t attr = reader.u16(offset).value_or(0);
            offset += 6;
            const std::uint16_t mprop = static_cast<std::uint16_t>((attr >> 2) & 7u);
            if (mprop == 4u || mprop == 5u || mprop == 6u)
            {
                if (offset + 4 > end)
                    return std::unexpected(make_error(ErrorCode::malformed_pdb, "one-method vbase offset is truncated"));
                offset += 4;
            }
            auto name = read_name_at(offset);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
        }
        else if (kind == kLfVFuncOff)
        {
            if (offset + 10 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "vfunc offset record is truncated"));
            offset += 10;
        }
        else
        {
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "unsupported field list leaf kind"));
        }
        if (offset > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "field list leaf exceeds the record"));
    }
    return {};
}

Result<void> PdbView::Impl::collect_enumerates(const ByteReader& reader, const TypeRecordRef& ref,
                                               std::uint32_t field_list_index, std::vector<EnumValue>& out,
                                               std::unordered_set<std::uint32_t>& visited, int depth) const
{
    if (depth > 16)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list nesting is too deep"));
    if (!visited.insert(field_list_index).second)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list cycle detected"));
    if (ref.kind != kLfFieldList)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field is not an LF_FIELDLIST"));
    const std::size_t end = static_cast<std::size_t>(ref.offset) + 2 + ref.size;
    std::size_t offset = static_cast<std::size_t>(ref.offset) + 4;
    if (offset > end)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list bounds are invalid"));

    while (offset < end)
    {
        const auto first = reader.u8(offset);
        if (!first)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list is truncated"));
        if (*first >= 0xF0u)
        {
            std::size_t skip = *first & 0x0Fu;
            if (skip == 0)
                skip = 1;
            if (skip > end - offset)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list padding is out of bounds"));
            offset += skip;
            continue;
        }
        if (offset + 2 > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list kind is truncated"));
        const std::uint16_t kind = reader.u16(offset).value_or(0);
        offset += 2;
        if (!kind)
        {
            bool all_zero = true;
            for (std::size_t i = offset; i < end; ++i)
            {
                if (reader.u8(i).value_or(1) != 0)
                {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero)
                break;
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "invalid zero leaf in enum field list"));
        }
        if (kind == kLfEnumerate)
        {
            if (offset + 2 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enumerator record is truncated"));
            offset += 2;
            auto leaf = read_numeric_leaf(reader, offset, end);
            if (!leaf)
                return std::unexpected(leaf.error());
            offset = leaf->next_offset;
            auto name = record_name(reader, offset, end);
            if (!name)
                return std::unexpected(name.error());
            offset += name->size() + 1;
            EnumValue value;
            value.name = std::string(*name);
            value.signed_value = leaf->signed_value;
            value.unsigned_value = leaf->unsigned_value;
            out.push_back(std::move(value));
        }
        else if (kind == kLfIndex)
        {
            if (offset + 6 > end)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list index is truncated"));
            const std::uint32_t index = reader.u32(offset + 2).value_or(0);
            offset += 6;
            const TypeRecordRef* nested = find_record(types, index);
            if (!nested)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list index is out of range"));
            Status status = collect_enumerates(reader, *nested, index, out, visited, depth + 1);
            if (!status)
                return std::unexpected(status.error());
        }
        else
        {
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "unsupported enum field list leaf kind"));
        }
        if (offset > end)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list leaf exceeds the record"));
    }
    return {};
}

Result<UnderlyingType> PdbView::Impl::enum_underlying(const TypeTable& table, std::uint32_t type_index, int depth) const
{
    if (depth > 16)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum underlying type chain is too deep"));
    if (type_index < table.first_index)
    {
        const PrimitiveInfo info = primitive_info(static_cast<std::uint16_t>(type_index));
        UnderlyingType result;
        result.name = info.name ? info.name : "unknown";
        result.size = info.size;
        result.is_signed = info.is_signed;
        return result;
    }
    const TypeRecordRef* ref = find_record(table, type_index);
    if (!ref)
        return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum underlying type index is out of range"));
    const ByteReader reader(type_stream);
    if (ref->kind == kLfModifier || ref->kind == kLfBitfield || ref->kind == kLfAlias)
    {
        const auto base = reader.u32(static_cast<std::size_t>(ref->offset) + 4);
        if (!base)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum underlying modifier is truncated"));
        return enum_underlying(table, *base, depth + 1);
    }
    auto name = type_name(table, type_index, 0);
    if (!name)
        return std::unexpected(name.error());
    UnderlyingType result;
    result.name = std::move(*name);
    result.size = 0;
    result.is_signed = false;
    return result;
}

Result<std::vector<StructInfo>> PdbView::Impl::parse_structs() const
{
    const ByteReader reader(type_stream);
    std::vector<StructInfo> result;
    for (std::size_t i = 0; i < types.records.size(); ++i)
    {
        const TypeRecordRef& ref = types.records[i];
        if (ref.kind != kLfClass && ref.kind != kLfStructure && ref.kind != kLfUnion &&
            ref.kind != kLfClass2 && ref.kind != kLfStructure2)
            continue;
        auto agg = parse_aggregate_record(reader, ref);
        if (!agg)
            return std::unexpected(agg.error());
        if ((agg->property & 0x80u) != 0)
            continue; // forward declaration
        StructInfo info;
        info.name = std::move(agg->name);
        info.size = agg->size;
        if (ref.kind == kLfUnion)
            info.kind = AggregateKind::union_type;
        else if (ref.kind == kLfClass || ref.kind == kLfClass2)
            info.kind = AggregateKind::class_type;
        else
            info.kind = AggregateKind::structure;

        if (agg->field_index != 0)
        {
            const TypeRecordRef* field_ref = find_record(types, agg->field_index);
            if (!field_ref)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "structure field list index is out of range"));
            std::unordered_set<std::uint32_t> visited;
            Status status = collect_fields(reader, *field_ref, agg->field_index, info.fields, visited, 0);
            if (!status)
                return std::unexpected(status.error());
        }
        result.push_back(std::move(info));
    }
    return result;
}

Result<std::vector<EnumInfo>> PdbView::Impl::parse_enums() const
{
    const ByteReader reader(type_stream);
    std::vector<EnumInfo> result;
    for (std::size_t i = 0; i < types.records.size(); ++i)
    {
        const TypeRecordRef& ref = types.records[i];
        if (ref.kind != kLfEnum)
            continue;
        const std::size_t data = static_cast<std::size_t>(ref.offset) + 4;
        const std::size_t end = static_cast<std::size_t>(ref.offset) + 2 + ref.size;
        if (data > end || end - data < 12)
            return std::unexpected(make_error(ErrorCode::malformed_pdb, "LF_ENUM record is truncated"));
        const std::uint16_t property = reader.u16(data + 2).value_or(0);
        if ((property & 0x80u) != 0)
            continue;
        EnumInfo info;
        auto name = record_name(reader, data + 12, end);
        if (!name)
            return std::unexpected(name.error());
        info.name = std::string(*name);
        const std::uint32_t utype = reader.u32(data + 4).value_or(0);
        auto underlying = enum_underlying(types, utype);
        if (!underlying)
            return std::unexpected(underlying.error());
        info.underlying = std::move(*underlying);
        const std::uint32_t field_index = reader.u32(data + 8).value_or(0);
        if (field_index != 0)
        {
            const TypeRecordRef* field_ref = find_record(types, field_index);
            if (!field_ref)
                return std::unexpected(make_error(ErrorCode::malformed_pdb, "enum field list index is out of range"));
            std::unordered_set<std::uint32_t> visited;
            Status status = collect_enumerates(reader, *field_ref, field_index, info.values, visited, 0);
            if (!status)
                return std::unexpected(status.error());
        }
        result.push_back(std::move(info));
    }
    return result;
}

// ---------------------------------------------------------------------------
// Public PdbView implementation
// ---------------------------------------------------------------------------

PdbView::PdbView() noexcept = default;
PdbView::~PdbView() = default;
PdbView::PdbView(const PdbView&) noexcept = default;
PdbView& PdbView::operator=(const PdbView&) noexcept = default;
PdbView::PdbView(PdbView&&) noexcept = default;
PdbView& PdbView::operator=(PdbView&&) noexcept = default;
PdbView::PdbView(std::shared_ptr<const Impl> impl) noexcept : impl_(std::move(impl)) {}

Result<PdbView> PdbView::parse(std::span<const std::byte> data)
{
    auto impl = std::make_shared<Impl>(data);
    Status status = impl->initialize();
    if (!status)
        return std::unexpected(status.error());
    return PdbView(std::move(impl));
}

std::span<const std::byte> PdbView::bytes() const noexcept
{
    return impl_ ? impl_->file_data : std::span<const std::byte>{};
}

const Info& PdbView::info() const noexcept
{
    static const Info empty{};
    return impl_ ? impl_->pdb_info : empty;
}

Result<Stats> PdbView::stats() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    Stats result;
    result.stream_count = impl_->msf.stream_count;
    result.type_count = impl_->types.records.size();
    result.module_count = impl_->modules.size();
    auto pub = impl_->parse_public_symbols();
    if (!pub)
        return std::unexpected(pub.error());
    result.public_symbol_count = pub->size();
    auto global = impl_->parse_global_symbols();
    if (!global)
        return std::unexpected(global.error());
    result.global_symbol_count = global->size();
    auto mod = impl_->parse_module_symbols();
    if (!mod)
        return std::unexpected(mod.error());
    result.module_symbol_count = mod->size();
    return result;
}

Result<std::vector<ModuleInfo>> PdbView::modules() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->modules;
}

Result<std::vector<Symbol>> PdbView::symbols() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_symbols();
}

Result<std::vector<Symbol>> PdbView::public_symbols() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_public_symbols();
}

Result<std::vector<Symbol>> PdbView::global_symbols() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_global_symbols();
}

Result<std::vector<Symbol>> PdbView::module_symbols() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_module_symbols();
}

Result<std::optional<Symbol>> PdbView::find_symbol(std::string_view name) const
{
    auto all = symbols();
    if (!all)
        return std::unexpected(all.error());
    for (Symbol& symbol : *all)
        if (symbol.name == name)
            return std::optional<Symbol>(std::move(symbol));
    return std::optional<Symbol>{};
}

Result<std::vector<StructInfo>> PdbView::structs() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_structs();
}

Result<std::optional<StructInfo>> PdbView::find_struct(std::string_view name) const
{
    auto all = structs();
    if (!all)
        return std::unexpected(all.error());
    for (StructInfo& info : *all)
        if (info.name == name)
            return std::optional<StructInfo>(std::move(info));
    return std::optional<StructInfo>{};
}

Result<std::vector<EnumInfo>> PdbView::enums() const
{
    if (!impl_)
        return std::unexpected(make_error(ErrorCode::unsupported, "empty PDB view"));
    return impl_->parse_enums();
}

Result<std::optional<EnumInfo>> PdbView::find_enum(std::string_view name) const
{
    auto all = enums();
    if (!all)
        return std::unexpected(all.error());
    for (EnumInfo& info : *all)
        if (info.name == name)
            return std::optional<EnumInfo>(std::move(info));
    return std::optional<EnumInfo>{};
}

// ---------------------------------------------------------------------------
// PdbFile
// ---------------------------------------------------------------------------

PdbFile::PdbFile() noexcept = default;
PdbFile::~PdbFile() = default;
PdbFile::PdbFile(const PdbFile&) noexcept = default;
PdbFile& PdbFile::operator=(const PdbFile&) noexcept = default;
PdbFile::PdbFile(PdbFile&&) noexcept = default;
PdbFile& PdbFile::operator=(PdbFile&&) noexcept = default;

Result<PdbFile> PdbFile::open(const std::filesystem::path& path)
{
    std::vector<std::byte> bytes;
    std::string error;
    if (!pepdb::detail::read_file(path, bytes, error))
        return std::unexpected(make_error(ErrorCode::io_error, std::move(error)));
    auto storage = std::make_shared<const std::vector<std::byte>>(std::move(bytes));
    auto view = PdbView::parse(std::span<const std::byte>(storage->data(), storage->size()));
    if (!view)
        return std::unexpected(view.error());
    PdbFile file;
    file.storage_ = std::move(storage);
    file.view_ = std::move(*view);
    file.source_path_ = path;
    return file;
}

Result<PdbFile> PdbFile::from_bytes(std::span<const std::byte> data)
{
    auto storage = std::make_shared<const std::vector<std::byte>>(data.begin(), data.end());
    auto view = PdbView::parse(std::span<const std::byte>(storage->data(), storage->size()));
    if (!view)
        return std::unexpected(view.error());
    PdbFile file;
    file.storage_ = std::move(storage);
    file.view_ = std::move(*view);
    return file;
}

const std::filesystem::path& PdbFile::source_path() const noexcept
{
    return source_path_;
}

std::span<const std::byte> PdbFile::bytes() const noexcept
{
    if (!storage_)
        return {};
    return {storage_->data(), storage_->size()};
}

PdbView PdbFile::view() const noexcept
{
    return view_;
}

} // namespace pdbview
