#include "test_support.hpp"

#include <pdbview/pdbview.hpp>

#include <array>
#include <cstring>
#include <string>
#include <vector>

using namespace pdbview;
using testutil::Writer;

namespace
{
constexpr std::uint32_t kBlockSize = 4096;
constexpr std::uint16_t kLfModifier = 0x1001;
constexpr std::uint16_t kLfPointer = 0x1002;
constexpr std::uint16_t kLfFieldList = 0x1203;
constexpr std::uint16_t kLfBitfield = 0x1205;
constexpr std::uint16_t kLfBClass = 0x1400;
constexpr std::uint16_t kLfVBClass = 0x1401;
constexpr std::uint16_t kLfMemberSt = 0x1405;
constexpr std::uint16_t kLfEnumerate = 0x1502;
constexpr std::uint16_t kLfClass = 0x1504;
constexpr std::uint16_t kLfStructure = 0x1505;
constexpr std::uint16_t kLfUnion = 0x1506;
constexpr std::uint16_t kLfEnum = 0x1507;
constexpr std::uint16_t kLfAlias = 0x150A;
constexpr std::uint16_t kLfMember = 0x150D;
constexpr std::uint16_t kLfOneMethod = 0x1511;

constexpr std::uint16_t kLfShort = 0x8001;
constexpr std::uint16_t kLfLong = 0x8003;

constexpr std::uint16_t kSPub32 = 0x110E;
constexpr std::uint16_t kSLData32 = 0x110C;
constexpr std::uint16_t kSGData32 = 0x110D;
constexpr std::uint16_t kSGProc32 = 0x1110;
constexpr std::uint16_t kSUdt = 0x1108;

constexpr std::uint32_t kHashVersion = 0xEFFE0000u + 19990810u;

struct TypeIndex
{
    static constexpr std::uint32_t field_point = 0x1000;
    static constexpr std::uint32_t struct_point = 0x1001;
    static constexpr std::uint32_t field_color = 0x1002;
    static constexpr std::uint32_t alias_ushort = 0x1003;
    static constexpr std::uint32_t enum_color = 0x1004;
    static constexpr std::uint32_t struct_fwd = 0x1005;
    static constexpr std::uint32_t field_base = 0x1006;
    static constexpr std::uint32_t struct_base = 0x1007;
    static constexpr std::uint32_t field_derived = 0x1008;
    static constexpr std::uint32_t struct_derived = 0x1009;
    static constexpr std::uint32_t bitfield = 0x100A;
    static constexpr std::uint32_t field_bits = 0x100B;
    static constexpr std::uint32_t struct_bits = 0x100C;
    static constexpr std::uint32_t first = field_point;
    static constexpr std::uint32_t last = struct_bits + 1;
};

template <typename Fn>
void append_record(Writer& w, std::uint16_t kind, Fn&& payload)
{
    const std::size_t start = w.size();
    w.u16(0);
    w.u16(kind);
    payload(w);
    const std::size_t total = w.size() - start;
    REQUIRE(total >= 4 && total <= 0xFFFF);
    w.patch_u16(start, static_cast<std::uint16_t>(total - 2));
}

void pad_leaf(Writer& w)
{
    const std::size_t remainder = w.size() % 4;
    if (remainder == 0)
        return;
    const std::size_t padding = 4 - remainder;
    for (std::size_t i = padding; i > 0; --i)
        w.u8(static_cast<std::uint8_t>(0xF0u | i));
}

void write_member(Writer& w, std::uint16_t kind, std::uint16_t attr, std::uint32_t type_index,
                  std::uint16_t offset, std::string_view name)
{
    w.u16(kind);
    w.u16(attr);
    w.u32(type_index);
    if (kind == kLfMember || kind == kLfMemberSt)
        w.u16(offset);
    w.cstr(name);
    pad_leaf(w);
}

void write_enumerate(Writer& w, std::string_view name, bool negative = false, std::int16_t value = 0)
{
    w.u16(kLfEnumerate);
    w.u16(0);
    if (negative)
    {
        w.u16(kLfShort);
        w.u16(static_cast<std::uint16_t>(value));
    }
    else
    {
        w.u16(static_cast<std::uint16_t>(value));
    }
    w.cstr(name);
    pad_leaf(w);
}

std::vector<std::byte> make_tpi_records()
{
    Writer records;

    // Field list for Point { int x @0; int y @4; }.
    append_record(records, kLfFieldList, [&](Writer& r) {
        write_member(r, kLfMember, 0, 0x74, 0, "x");
        write_member(r, kLfMember, 0, 0x74, 4, "y");
    });
    // Point.
    append_record(records, kLfStructure, [&](Writer& r) {
        r.u16(2);
        r.u16(0);
        r.u32(TypeIndex::field_point);
        r.u32(0);
        r.u32(0);
        r.u16(8);
        r.cstr("Point");
    });

    // Field list for Color { Red = 1, Neg = -1 }.
    append_record(records, kLfFieldList, [&](Writer& r) {
        write_enumerate(r, "Red", false, 1);
        write_enumerate(r, "Neg", true, -1);
    });
    // typedef unsigned short MyUShort.
    append_record(records, kLfAlias, [&](Writer& r) {
        r.u32(0x21); // T_USHORT
        r.cstr("MyUShort");
    });
    // enum Color : MyUShort.
    append_record(records, kLfEnum, [&](Writer& r) {
        r.u16(2);
        r.u16(0);
        r.u32(TypeIndex::alias_ushort);
        r.u32(TypeIndex::field_color);
        r.cstr("Color");
    });
    // Forward declaration.
    append_record(records, kLfStructure, [&](Writer& r) {
        r.u16(0);
        r.u16(0x80);
        r.u32(0);
        r.u32(0);
        r.u32(0);
        r.u16(0);
        r.cstr("Forward");
    });

    // Field list for Base { int m; } using the _ST member encoding.
    append_record(records, kLfFieldList, [&](Writer& r) {
        write_member(r, kLfMemberSt, 0, 0x74, 0, "m");
    });
    append_record(records, kLfStructure, [&](Writer& r) {
        r.u16(1);
        r.u16(0);
        r.u32(TypeIndex::field_base);
        r.u32(0);
        r.u32(0);
        r.u16(4);
        r.cstr("Base");
    });

    // Derived field list: base class, virtual base class (two numeric
    // leaves), one method, then real members.
    append_record(records, kLfFieldList, [&](Writer& r) {
        r.u16(kLfBClass);
        r.u16(0);
        r.u32(TypeIndex::struct_base);
        r.u16(0);
        pad_leaf(r);
        r.u16(kLfVBClass);
        r.u16(0);
        r.u32(TypeIndex::struct_base);
        r.u32(0x74);
        r.u16(0);
        r.u16(4);
        pad_leaf(r);
        r.u16(kLfOneMethod);
        r.u16(4u << 2); // intro virtual => vbaseoff follows
        r.u32(0x74);
        r.u32(8);
        r.cstr("vf");
        pad_leaf(r);
        write_member(r, kLfMember, 0, 0x74, 4, "y");
        write_member(r, kLfMember, 0, 0x74, 8, "z");
    });
    append_record(records, kLfStructure, [&](Writer& r) {
        r.u16(2);
        r.u16(0);
        r.u32(TypeIndex::field_derived);
        r.u32(TypeIndex::struct_base);
        r.u32(0);
        r.u16(12);
        r.cstr("Derived");
    });

    // Bitfield definition and struct using it.
    append_record(records, kLfBitfield, [&](Writer& r) {
        r.u32(0x74);
        r.u8(3);
        r.u8(0);
    });
    append_record(records, kLfFieldList, [&](Writer& r) {
        write_member(r, kLfMember, 0, TypeIndex::bitfield, 0, "bits");
    });
    append_record(records, kLfStructure, [&](Writer& r) {
        r.u16(1);
        r.u16(0);
        r.u32(TypeIndex::field_bits);
        r.u32(0);
        r.u32(0);
        r.u16(4);
        r.cstr("BitsOnly");
    });
    return records.data;
}

std::vector<std::byte> make_tpi_stream()
{
    const std::vector<std::byte> records = make_tpi_records();
    Writer tpi;
    tpi.u32(20040203u); // V80
    tpi.u32(56);
    tpi.u32(TypeIndex::first);
    tpi.u32(TypeIndex::last);
    tpi.u32(static_cast<std::uint32_t>(records.size()));
    tpi.zeros(56 - tpi.size());
    tpi.bytes(records);
    return tpi.data;
}

std::vector<std::byte> make_info_stream()
{
    Writer info;
    info.u32(20140508u); // VC140
    info.u32(0x12345678u);
    info.u32(7);
    info.u32(0x11223344u);
    info.u16(0x5566);
    info.u16(0x7788);
    for (std::uint8_t i = 1; i <= 8; ++i)
        info.u8(i);
    info.u32(0); // named stream map
    info.u32(0); // hash table size
    info.u32(0); // hash table capacity
    info.u32(0); // bit vector 1
    info.u32(0); // bit vector 2
    info.u32(20140508u);
    info.u32(20160701u);
    return info.data;
}

struct SymbolStreams
{
    std::vector<std::byte> public_stream;
    std::vector<std::byte> symbol_records;
    std::vector<std::byte> global_stream;
    std::vector<std::byte> module_symbols;
};

SymbolStreams make_symbol_streams()
{
    Writer syms;
    const std::size_t pub_offset = syms.size();
    append_record(syms, kSPub32, [&](Writer& r) {
        r.u32(0);
        r.u32(0x20);
        r.u16(1);
        r.cstr("pub_func");
    });
    syms.align(4, std::byte{0});
    const std::size_t gdata_offset = syms.size();
    append_record(syms, kSGData32, [&](Writer& r) {
        r.u32(TypeIndex::struct_point);
        r.u32(0x10);
        r.u16(1);
        r.cstr("g_data");
    });
    syms.align(4, std::byte{0});
    const std::size_t udt_offset = syms.size();
    append_record(syms, kSUdt, [&](Writer& r) {
        r.u32(TypeIndex::struct_point);
        r.cstr("Point");
    });

    SymbolStreams out;
    out.symbol_records = syms.data;

    Writer pub;
    pub.zeros(28);
    pub.u32(0xFFFFFFFFu);
    pub.u32(kHashVersion);
    pub.u32(8);
    pub.u32(1);
    pub.u32(static_cast<std::uint32_t>(pub_offset + 1));
    pub.u32(1);
    out.public_stream = pub.data;

    Writer glob;
    glob.u32(0xFFFFFFFFu);
    glob.u32(kHashVersion);
    glob.u32(16);
    glob.u32(2);
    glob.u32(static_cast<std::uint32_t>(gdata_offset + 1));
    glob.u32(1);
    glob.u32(static_cast<std::uint32_t>(udt_offset + 1));
    glob.u32(1);
    out.global_stream = glob.data;

    Writer mod;
    mod.u32(4); // CV_SIGNATURE_C13
    append_record(mod, kSGProc32, [&](Writer& r) {
        r.u32(0); // parent
        r.u32(0); // end
        r.u32(0); // next
        r.u32(0x40); // code size
        r.u32(0); // debug start
        r.u32(0); // debug end
        r.u32(TypeIndex::struct_point);
        r.u32(0); // offset
        r.u16(1); // section
        r.u8(0); // flags
        r.cstr("func");
    });
    mod.align(4, std::byte{0});
    append_record(mod, kSLData32, [&](Writer& r) {
        r.u32(0x74);
        r.u32(0x10);
        r.u16(1);
        r.cstr("g_var");
    });
    mod.align(4, std::byte{0});
    append_record(mod, kSUdt, [&](Writer& r) {
        r.u32(TypeIndex::struct_point);
        r.cstr("Point");
    });
    out.module_symbols = mod.data;
    return out;
}

std::vector<std::byte> make_dbi_stream(const SymbolStreams& symbols)
{
    Writer module_info;
    module_info.zeros(64);
    module_info.patch_u16(34, 7); // module symbol stream index
    module_info.patch_u32(36, static_cast<std::uint32_t>(symbols.module_symbols.size()));
    module_info.patch_u32(40, 0); // c11
    module_info.patch_u32(44, 0); // c13
    module_info.patch_u16(48, 1); // source file count
    module_info.cstr("test.obj");
    module_info.cstr("C:\\test.obj");
    module_info.align(4, std::byte{0});

    Writer dbi;
    dbi.zeros(64);
    dbi.patch_u32(0, 0xFFFFFFFFu);
    dbi.patch_u32(4, 20091201u); // V110
    dbi.patch_u32(8, 7);         // age
    dbi.patch_u16(12, 6);        // global stream
    dbi.patch_u16(14, 0);        // toolchain
    dbi.patch_u16(16, 4);        // public stream
    dbi.patch_u16(18, 0);        // pdb dll version
    dbi.patch_u16(20, 5);        // symbol record stream
    dbi.patch_u16(22, 0);        // pdb dll rbld
    dbi.patch_u32(24, static_cast<std::uint32_t>(module_info.size()));
    dbi.patch_u32(28, 0);
    dbi.patch_u32(32, 0);
    dbi.patch_u32(36, 0);
    dbi.patch_u32(40, 0);
    dbi.patch_u32(44, 0);
    dbi.patch_u32(48, 22); // optional debug header size
    dbi.patch_u32(52, 0);  // ec size
    dbi.patch_u16(58, 0x8664);
    dbi.bytes(module_info.data);
    const std::size_t debug_header = dbi.size();
    dbi.zeros(22);
    dbi.patch_u16(debug_header + 10, 8); // image section stream
    return dbi.data;
}

std::vector<std::byte> make_section_stream()
{
    Writer sections;
    sections.zeros(40);
    sections.patch_u32(12, 0x1000);
    return sections.data;
}

std::vector<std::byte> build_valid_pdb()
{
    std::vector<std::vector<std::byte>> streams(9);
    streams[0] = {};
    streams[1] = make_info_stream();
    streams[2] = make_tpi_stream();
    const SymbolStreams symbols = make_symbol_streams();
    streams[3] = make_dbi_stream(symbols);
    streams[4] = symbols.public_stream;
    streams[5] = symbols.symbol_records;
    streams[6] = symbols.global_stream;
    streams[7] = symbols.module_symbols;
    streams[8] = make_section_stream();

    std::vector<std::vector<std::uint32_t>> stream_blocks(streams.size());
    std::uint32_t next_block = 4; // 0 superblock, 1 free map, 2 block map, 3 directory
    for (std::size_t i = 0; i < streams.size(); ++i)
    {
        const std::uint32_t blocks =
            static_cast<std::uint32_t>((streams[i].size() + kBlockSize - 1) / kBlockSize);
        for (std::uint32_t b = 0; b < blocks; ++b)
            stream_blocks[i].push_back(next_block++);
    }
    const std::uint32_t block_count = next_block;

    Writer dir;
    dir.u32(static_cast<std::uint32_t>(streams.size()));
    for (const auto& s : streams)
        dir.u32(static_cast<std::uint32_t>(s.size()));
    for (const auto& blocks : stream_blocks)
        for (std::uint32_t b : blocks)
            dir.u32(b);
    REQUIRE(dir.size() <= kBlockSize);

    Writer file;
    file.zeros(static_cast<std::size_t>(block_count) * kBlockSize);
    static constexpr char kMagic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53";
    for (std::size_t i = 0; i < sizeof(kMagic) - 1; ++i)
        file.data[i] = static_cast<std::byte>(kMagic[i]);
    file.patch_u32(32, kBlockSize);
    file.patch_u32(36, 1); // free block map
    file.patch_u32(40, block_count);
    file.patch_u32(44, static_cast<std::uint32_t>(dir.size()));
    file.patch_u32(48, 0);
    file.patch_u32(52, 2); // directory block map

    file.patch_u32(2 * kBlockSize, 3); // directory lives in block 3
    const std::size_t dir_offset = 3 * kBlockSize;
    std::memcpy(file.data.data() + dir_offset, dir.data.data(), dir.size());

    for (std::size_t i = 0; i < streams.size(); ++i)
    {
        std::size_t written = 0;
        for (std::uint32_t block : stream_blocks[i])
        {
            const std::size_t chunk = std::min<std::size_t>(kBlockSize, streams[i].size() - written);
            std::memcpy(file.data.data() + static_cast<std::size_t>(block) * kBlockSize,
                        streams[i].data() + written, chunk);
            written += chunk;
        }
    }
    return file.data;
}

struct ParsedSynthetic
{
    std::vector<std::byte> bytes;
    PdbView view;
};

ParsedSynthetic parse_valid()
{
    ParsedSynthetic parsed;
    parsed.bytes = build_valid_pdb();
    auto view = PdbView::parse(testutil::as_bytes(parsed.bytes));
    if (!view)
        throw TestFailure("valid synthetic PDB failed to parse: " + view.error().message);
    parsed.view = *view;
    return parsed;
}

} // namespace

TEST(pdbview_empty_and_invalid_inputs)
{
    {
        auto result = PdbView::parse({});
        REQUIRE(testutil::has_error_code(result, ErrorCode::file_too_small));
    }
    {
        std::vector<std::byte> magic_only(56, std::byte{0});
        auto result = PdbView::parse(testutil::as_bytes(magic_only));
        REQUIRE(testutil::has_error_code(result, ErrorCode::invalid_superblock));
    }
    {
        std::vector<std::byte> bytes = build_valid_pdb();
        bytes[0] = std::byte{'X'};
        auto result = PdbView::parse(testutil::as_bytes(bytes));
        REQUIRE(testutil::has_error_code(result, ErrorCode::invalid_superblock));
    }
    {
        std::vector<std::byte> bytes = build_valid_pdb();
        bytes.resize(100);
        auto result = PdbView::parse(testutil::as_bytes(bytes));
        REQUIRE(testutil::has_error_code(result, ErrorCode::malformed_msf));
    }
    {
        std::vector<std::byte> bytes = build_valid_pdb();
        // Claim more blocks than the file contains.
        bytes[40] = static_cast<std::byte>(0xFF);
        bytes[41] = static_cast<std::byte>(0xFF);
        auto result = PdbView::parse(testutil::as_bytes(bytes));
        REQUIRE(testutil::has_error_code(result, ErrorCode::malformed_msf));
    }
    {
        std::vector<std::byte> bytes = build_valid_pdb();
        // Directory size larger than the file, but within the format's
        // maximum: must be rejected without allocating.
        bytes[44] = static_cast<std::byte>(0x00);
        bytes[45] = static_cast<std::byte>(0x00);
        bytes[46] = static_cast<std::byte>(0x01);
        bytes[47] = static_cast<std::byte>(0x00);
        auto result = PdbView::parse(testutil::as_bytes(bytes));
        REQUIRE(testutil::has_error_code(result, ErrorCode::malformed_msf));
    }
    {
        PdbView empty;
        REQUIRE(empty.bytes().empty());
        REQUIRE(!empty.stats().has_value());
        REQUIRE(testutil::has_error_code(empty.stats(), ErrorCode::unsupported));
        REQUIRE(testutil::has_error_code(empty.modules(), ErrorCode::unsupported));
        REQUIRE(testutil::has_error_code(empty.symbols(), ErrorCode::unsupported));
        REQUIRE(testutil::has_error_code(empty.structs(), ErrorCode::unsupported));
        REQUIRE(testutil::has_error_code(empty.enums(), ErrorCode::unsupported));
        REQUIRE(empty.info().age == 0);
    }
}

TEST(pdbview_valid_synthetic_info_stats)
{
    const std::vector<std::byte> bytes = build_valid_pdb();
    auto parsed = PdbView::parse(testutil::as_bytes(bytes));
    REQUIRE(parsed.has_value());
    const PdbView& view = *parsed;

    const Info& info = view.info();
    REQUIRE_EQ(info.version, 20140508u);
    REQUIRE_EQ(info.signature, 0x12345678u);
    REQUIRE_EQ(info.age, 7u);
    REQUIRE(!info.fast_link);
    REQUIRE_EQ(info.guid.data1, 0x11223344u);
    REQUIRE_EQ(info.guid.data2, 0x5566u);
    REQUIRE_EQ(info.guid.data3, 0x7788u);
    for (std::size_t i = 0; i < 8; ++i)
        REQUIRE_EQ(static_cast<unsigned>(info.guid.data4[i]), i + 1);
    REQUIRE_EQ(info.feature_codes.size(), 2u);
    REQUIRE_EQ(info.feature_codes[0], 20140508u);
    REQUIRE_EQ(info.feature_codes[1], 20160701u);

    auto stats = view.stats();
    REQUIRE(stats.has_value());
    REQUIRE_EQ(stats->stream_count, 9u);
    REQUIRE_EQ(stats->type_count, 13u);
    REQUIRE_EQ(stats->module_count, 1u);
    REQUIRE_EQ(stats->public_symbol_count, 1u);
    REQUIRE_EQ(stats->global_symbol_count, 2u);
    REQUIRE_EQ(stats->module_symbol_count, 3u);

    auto modules = view.modules();
    REQUIRE(modules.has_value());
    REQUIRE_EQ(modules->size(), 1u);
    REQUIRE_EQ((*modules)[0].name, std::string("test.obj"));
    REQUIRE_EQ((*modules)[0].object_name, std::string("C:\\test.obj"));
    REQUIRE_EQ((*modules)[0].symbol_stream_index, 7u);
    REQUIRE_EQ((*modules)[0].symbol_size, 82u);
    REQUIRE_EQ((*modules)[0].source_file_count, 1u);
}

TEST(pdbview_valid_synthetic_symbols)
{
    const ParsedSynthetic parsed = parse_valid();
    const PdbView& view = parsed.view;

    auto public_symbols = view.public_symbols();
    REQUIRE(public_symbols.has_value());
    REQUIRE_EQ(public_symbols->size(), 1u);
    const Symbol& pub = (*public_symbols)[0];
    REQUIRE_EQ(pub.name, std::string("pub_func"));
    REQUIRE(pub.kind == SymbolKind::public_symbol);
    REQUIRE(pub.rva.has_value());
    REQUIRE_EQ(*pub.rva, 0x1020u);
    REQUIRE_EQ(pub.section, 1u);
    REQUIRE_EQ(pub.offset, 0x20u);
    REQUIRE(!pub.module_index.has_value());

    auto global_symbols = view.global_symbols();
    REQUIRE(global_symbols.has_value());
    REQUIRE_EQ(global_symbols->size(), 2u);
    REQUIRE_EQ((*global_symbols)[0].name, std::string("g_data"));
    REQUIRE((*global_symbols)[0].kind == SymbolKind::global_data);
    REQUIRE_EQ((*global_symbols)[0].type_index, TypeIndex::struct_point);
    REQUIRE((*global_symbols)[0].rva.has_value());
    REQUIRE_EQ(*(*global_symbols)[0].rva, 0x1010u);
    REQUIRE_EQ((*global_symbols)[1].name, std::string("Point"));
    REQUIRE((*global_symbols)[1].kind == SymbolKind::user_defined_type);
    REQUIRE(!(*global_symbols)[1].rva.has_value());

    auto module_symbols = view.module_symbols();
    REQUIRE(module_symbols.has_value());
    REQUIRE_EQ(module_symbols->size(), 3u);
    REQUIRE_EQ((*module_symbols)[0].name, std::string("func"));
    REQUIRE((*module_symbols)[0].kind == SymbolKind::function);
    REQUIRE((*module_symbols)[0].rva.has_value());
    REQUIRE_EQ(*(*module_symbols)[0].rva, 0x1000u);
    REQUIRE((*module_symbols)[0].module_index.has_value());
    REQUIRE_EQ(*(*module_symbols)[0].module_index, 0u);
    REQUIRE((*module_symbols)[1].kind == SymbolKind::local_data);
    REQUIRE_EQ(*(*module_symbols)[1].rva, 0x1010u);
    REQUIRE((*module_symbols)[2].kind == SymbolKind::user_defined_type);

    auto all = view.symbols();
    REQUIRE(all.has_value());
    REQUIRE_EQ(all->size(), 6u);

    auto found = view.find_symbol("g_data");
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    REQUIRE_EQ(found->value().name, std::string("g_data"));
    auto missing = view.find_symbol("no_such_symbol");
    REQUIRE(missing.has_value());
    REQUIRE(!missing->has_value());
}

TEST(pdbview_valid_synthetic_types)
{
    const ParsedSynthetic parsed = parse_valid();
    const PdbView& view = parsed.view;

    auto structs = view.structs();
    REQUIRE(structs.has_value());
    REQUIRE_EQ(structs->size(), 4u);

    auto point = view.find_struct("Point");
    REQUIRE(point.has_value());
    REQUIRE(point->has_value());
    REQUIRE((*point)->kind == AggregateKind::structure);
    REQUIRE((*point)->size.has_value());
    REQUIRE_EQ(*(*point)->size, 8u);
    REQUIRE_EQ((*point)->fields.size(), 2u);
    REQUIRE_EQ((*point)->fields[0].name, std::string("x"));
    REQUIRE_EQ((*point)->fields[0].type_name, std::string("int"));
    REQUIRE_EQ((*point)->fields[0].offset, 0u);
    REQUIRE_EQ((*point)->fields[1].name, std::string("y"));
    REQUIRE_EQ((*point)->fields[1].offset, 4u);
    REQUIRE(!(*point)->fields[0].bitfield.has_value());

    auto base = view.find_struct("Base");
    REQUIRE(base.has_value() && base->has_value());
    REQUIRE_EQ((*base)->fields.size(), 1u);
    REQUIRE_EQ((*base)->fields[0].name, std::string("m"));
    REQUIRE(!(*base)->fields[0].is_static);

    auto derived = view.find_struct("Derived");
    REQUIRE(derived.has_value() && derived->has_value());
    REQUIRE_EQ((*derived)->fields.size(), 2u);
    REQUIRE_EQ((*derived)->fields[0].name, std::string("y"));
    REQUIRE_EQ((*derived)->fields[0].offset, 4u);
    REQUIRE_EQ((*derived)->fields[1].name, std::string("z"));
    REQUIRE_EQ((*derived)->fields[1].offset, 8u);

    auto bits = view.find_struct("BitsOnly");
    REQUIRE(bits.has_value() && bits->has_value());
    REQUIRE_EQ((*bits)->fields.size(), 1u);
    REQUIRE((*bits)->fields[0].bitfield.has_value());
    REQUIRE_EQ(static_cast<unsigned>((*bits)->fields[0].bitfield->length), 3u);
    REQUIRE_EQ(static_cast<unsigned>((*bits)->fields[0].bitfield->position), 0u);
    REQUIRE_EQ((*bits)->fields[0].type_name, std::string("int"));

    // Forward declarations are not reported as definitions.
    auto fwd = view.find_struct("Forward");
    REQUIRE(fwd.has_value());
    REQUIRE(!fwd->has_value());
    auto missing = view.find_struct("DoesNotExist");
    REQUIRE(missing.has_value());
    REQUIRE(!missing->has_value());

    auto enums = view.enums();
    REQUIRE(enums.has_value());
    REQUIRE_EQ(enums->size(), 1u);
    REQUIRE_EQ((*enums)[0].name, std::string("Color"));
    REQUIRE_EQ((*enums)[0].underlying.name, std::string("unsigned short"));
    REQUIRE_EQ((*enums)[0].underlying.size, 2u);
    REQUIRE(!(*enums)[0].underlying.is_signed);
    REQUIRE_EQ((*enums)[0].values.size(), 2u);
    REQUIRE_EQ((*enums)[0].values[0].name, std::string("Red"));
    REQUIRE_EQ((*enums)[0].values[0].signed_value, std::int64_t{1});
    REQUIRE_EQ((*enums)[0].values[1].name, std::string("Neg"));
    REQUIRE_EQ((*enums)[0].values[1].signed_value, std::int64_t{-1});
    REQUIRE_EQ((*enums)[0].values[1].unsigned_value, std::uint64_t{0xFFFF});

    auto color = view.find_enum("Color");
    REQUIRE(color.has_value() && color->has_value());
    REQUIRE_EQ((*color)->name, std::string("Color"));
    auto missing_enum = view.find_enum("NoSuchEnum");
    REQUIRE(missing_enum.has_value());
    REQUIRE(!missing_enum->has_value());
}

TEST(pdbview_file_wrapper_and_error_paths)
{
    const std::vector<std::byte> bytes = build_valid_pdb();
    auto file = PdbFile::from_bytes(testutil::as_bytes(bytes));
    REQUIRE(file.has_value());
    REQUIRE_EQ(file->bytes().size(), bytes.size());
    REQUIRE(file->source_path().empty());
    PdbView view = file->view();
    REQUIRE(view.info().age == 7u);
    REQUIRE_EQ(view.bytes().size(), bytes.size());

    auto moved = std::move(*file);
    REQUIRE_EQ(moved.bytes().size(), bytes.size());

    auto missing = PdbFile::open("this_path_should_not_exist_pepdb_test.pdb");
    REQUIRE(testutil::has_error_code(missing, ErrorCode::io_error));

    // Fastlink info stream must be rejected with a dedicated error code.
    std::vector<std::byte> fastlink = bytes;
    // Info stream is in block 4. Feature code "MINI" sits at offset 48 of
    // the info stream; rewrite the first feature code.
    fastlink[4 * kBlockSize + 48] = std::byte{'M'};
    fastlink[4 * kBlockSize + 49] = std::byte{'I'};
    fastlink[4 * kBlockSize + 50] = std::byte{'N'};
    fastlink[4 * kBlockSize + 51] = std::byte{'I'};
    auto fast = PdbView::parse(testutil::as_bytes(fastlink));
    REQUIRE(testutil::has_error_code(fast, ErrorCode::fast_link_unsupported));

    // Corrupt the public stream hash signature.
    std::vector<std::byte> bad_hash = bytes;
    // Public stream is stream 4, placed in block 7 (streams 1..8 -> blocks 4..11).
    bad_hash[7 * kBlockSize + 28] = std::byte{0};
    auto bad_pub = PdbView::parse(testutil::as_bytes(bad_hash));
    REQUIRE(bad_pub.has_value());
    REQUIRE(testutil::has_error_code(bad_pub->public_symbols(), ErrorCode::invalid_stream));
}

TEST(pdbview_empty_views)
{
    const PdbView empty;
    REQUIRE(empty.bytes().empty());
    REQUIRE_EQ(empty.info().age, 0u);
    REQUIRE(testutil::has_error_code(empty.stats(), ErrorCode::unsupported));
    REQUIRE(testutil::has_error_code(empty.modules(), ErrorCode::unsupported));
    REQUIRE(testutil::has_error_code(empty.symbols(), ErrorCode::unsupported));
    REQUIRE(testutil::has_error_code(empty.structs(), ErrorCode::unsupported));
    REQUIRE(testutil::has_error_code(empty.enums(), ErrorCode::unsupported));
    REQUIRE(testutil::has_error_code(empty.find_symbol("x"), ErrorCode::unsupported));

    const PdbFile empty_file;
    REQUIRE(empty_file.bytes().empty());
    REQUIRE(empty_file.source_path().empty());
    REQUIRE(testutil::has_error_code(empty_file.view().stats(), ErrorCode::unsupported));
}

TEST(pdbview_truncation_never_crashes)
{
    const std::vector<std::byte> bytes = build_valid_pdb();
    for (std::size_t len = 0; len < 256; ++len)
    {
        auto result = PdbView::parse(std::span<const std::byte>(bytes.data(), len));
        REQUIRE(!result.has_value());
    }
    for (std::size_t len = 256; len < bytes.size(); len += 1021)
    {
        auto result = PdbView::parse(std::span<const std::byte>(bytes.data(), len));
        if (result.has_value())
        {
            (void)result->stats();
            (void)result->symbols();
            (void)result->structs();
            (void)result->enums();
        }
    }
}
