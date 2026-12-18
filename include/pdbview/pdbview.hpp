#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32) && defined(PDBVIEW_SHARED)
#  if defined(PDBVIEW_BUILDING)
#    define PDBVIEW_API __declspec(dllexport)
#  else
#    define PDBVIEW_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && defined(PDBVIEW_SHARED)
#  define PDBVIEW_API __attribute__((visibility("default")))
#else
#  define PDBVIEW_API
#endif

namespace pdbview
{
enum class ErrorCode
{
    io_error,
    file_too_small,
    invalid_superblock,
    unsupported_msf,
    malformed_msf,
    missing_stream,
    invalid_stream,
    fast_link_unsupported,
    malformed_pdb,
    unsupported,
};

struct Error
{
    ErrorCode code{};
    std::string message;
};

template <typename T>
using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

PDBVIEW_API std::string_view to_string(ErrorCode code) noexcept;

struct Guid
{
    std::uint32_t data1{0};
    std::uint16_t data2{0};
    std::uint16_t data3{0};
    std::array<std::uint8_t, 8> data4{};

    bool operator==(const Guid&) const noexcept = default;
};

struct Info
{
    std::uint32_t version{0};
    std::uint32_t signature{0};
    std::uint32_t age{0};
    Guid guid{};
    bool fast_link{false};
    std::vector<std::uint32_t> feature_codes;
};

struct Stats
{
    std::uint32_t stream_count{0};
    std::size_t public_symbol_count{0};
    std::size_t global_symbol_count{0};
    std::size_t module_symbol_count{0};
    std::size_t type_count{0};
    std::size_t module_count{0};
};

enum class SymbolKind
{
    public_symbol,
    global_data,
    local_data,
    thread_local_data,
    function,
    thunk,
    user_defined_type,
};

PDBVIEW_API std::string_view to_string(SymbolKind kind) noexcept;

struct Symbol
{
    std::string name;
    SymbolKind kind{SymbolKind::public_symbol};
    std::optional<std::uint32_t> rva;
    std::uint16_t section{0};
    std::uint32_t offset{0};
    std::uint32_t type_index{0};
    std::optional<std::uint32_t> module_index;
};

enum class AggregateKind
{
    structure,
    class_type,
    union_type,
};

struct Bitfield
{
    std::uint8_t length{0};
    std::uint8_t position{0};
};

struct Field
{
    std::string name;
    std::string type_name;
    std::uint64_t offset{0};
    bool is_static{false};
    std::optional<Bitfield> bitfield;
    std::uint32_t type_index{0};
};

struct StructInfo
{
    std::string name;
    AggregateKind kind{AggregateKind::structure};
    std::optional<std::uint64_t> size;
    std::vector<Field> fields;
};

struct UnderlyingType
{
    std::string name;
    std::uint8_t size{0};
    bool is_signed{false};
};

struct EnumValue
{
    std::string name;
    std::int64_t signed_value{0};
    std::uint64_t unsigned_value{0};
};

struct EnumInfo
{
    std::string name;
    UnderlyingType underlying;
    std::vector<EnumValue> values;
};

struct ModuleInfo
{
    std::string name;
    std::string object_name;
    std::uint16_t symbol_stream_index{0};
    std::uint32_t symbol_size{0};
    std::uint32_t c11_size{0};
    std::uint32_t c13_size{0};
    std::uint32_t source_file_count{0};
};

class PDBVIEW_API PdbView
{
public:
    PdbView() noexcept;
    ~PdbView();
    PdbView(const PdbView&) noexcept;
    PdbView& operator=(const PdbView&) noexcept;
    PdbView(PdbView&&) noexcept;
    PdbView& operator=(PdbView&&) noexcept;

    static Result<PdbView> parse(std::span<const std::byte> data);

    [[nodiscard]] std::span<const std::byte> bytes() const noexcept;
    [[nodiscard]] const Info& info() const noexcept;
    [[nodiscard]] Result<Stats> stats() const;
    [[nodiscard]] Result<std::vector<ModuleInfo>> modules() const;

    [[nodiscard]] Result<std::vector<Symbol>> symbols() const;
    [[nodiscard]] Result<std::vector<Symbol>> public_symbols() const;
    [[nodiscard]] Result<std::vector<Symbol>> global_symbols() const;
    [[nodiscard]] Result<std::vector<Symbol>> module_symbols() const;
    [[nodiscard]] Result<std::optional<Symbol>> find_symbol(std::string_view name) const;

    [[nodiscard]] Result<std::vector<StructInfo>> structs() const;
    [[nodiscard]] Result<std::optional<StructInfo>> find_struct(std::string_view name) const;
    [[nodiscard]] Result<std::vector<EnumInfo>> enums() const;
    [[nodiscard]] Result<std::optional<EnumInfo>> find_enum(std::string_view name) const;

private:
    struct Impl;
    explicit PdbView(std::shared_ptr<const Impl> impl) noexcept;
    std::shared_ptr<const Impl> impl_;
};

class PDBVIEW_API PdbFile
{
public:
    PdbFile() noexcept;
    ~PdbFile();
    PdbFile(const PdbFile&) noexcept;
    PdbFile& operator=(const PdbFile&) noexcept;
    PdbFile(PdbFile&&) noexcept;
    PdbFile& operator=(PdbFile&&) noexcept;

    static Result<PdbFile> open(const std::filesystem::path& path);
    static Result<PdbFile> from_bytes(std::span<const std::byte> data);

    [[nodiscard]] const std::filesystem::path& source_path() const noexcept;
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept;
    [[nodiscard]] PdbView view() const noexcept;

private:
    std::shared_ptr<const std::vector<std::byte>> storage_;
    PdbView view_;
    std::filesystem::path source_path_;
};

} // namespace pdbview
