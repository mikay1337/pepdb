#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace pepdb::detail
{
// Bounds-checked, endian-independent little-endian reader over an immutable
// byte range. Never performs unaligned typed loads.
class ByteReader
{
public:
    explicit ByteReader(std::span<const std::byte> data) noexcept : data_(data) {}

    [[nodiscard]] std::span<const std::byte> data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }

    [[nodiscard]] bool contains(std::size_t offset, std::size_t length) const noexcept
    {
        return offset <= data_.size() && length <= data_.size() - offset;
    }

    [[nodiscard]] std::optional<std::uint8_t> u8(std::size_t offset) const noexcept
    {
        if (!contains(offset, 1))
            return std::nullopt;
        return static_cast<std::uint8_t>(data_[offset]);
    }

    [[nodiscard]] std::optional<std::uint16_t> u16(std::size_t offset) const noexcept
    {
        if (!contains(offset, 2))
            return std::nullopt;
        const auto b0 = std::to_integer<std::uint16_t>(data_[offset]);
        const auto b1 = std::to_integer<std::uint16_t>(data_[offset + 1]);
        return static_cast<std::uint16_t>(b0 | (b1 << 8));
    }

    [[nodiscard]] std::optional<std::uint32_t> u32(std::size_t offset) const noexcept
    {
        if (!contains(offset, 4))
            return std::nullopt;
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i)
            value |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data_[offset + i])) << (8 * i);
        return value;
    }

    [[nodiscard]] std::optional<std::uint64_t> u64(std::size_t offset) const noexcept
    {
        if (!contains(offset, 8))
            return std::nullopt;
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < 8; ++i)
            value |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(data_[offset + i])) << (8 * i);
        return value;
    }

    [[nodiscard]] std::optional<std::span<const std::byte>> slice(std::size_t offset, std::size_t length) const noexcept
    {
        if (!contains(offset, length))
            return std::nullopt;
        return data_.subspan(offset, length);
    }

    // Returns a view of a NUL-terminated string without crossing end or max_length.
    [[nodiscard]] std::optional<std::string_view> cstring(std::size_t offset, std::size_t max_length = 4096) const noexcept
    {
        if (offset >= data_.size())
            return std::nullopt;
        const std::size_t available = data_.size() - offset;
        const std::size_t limit = available < max_length ? available : max_length;
        for (std::size_t i = 0; i < limit; ++i)
        {
            if (data_[offset + i] == std::byte{0})
            {
                const char* begin = reinterpret_cast<const char*>(data_.data() + offset);
                return std::string_view(begin, i);
            }
        }
        return std::nullopt;
    }

private:
    std::span<const std::byte> data_;
};

inline std::string to_hex(std::uint64_t value)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4)
    {
        const auto nibble = static_cast<unsigned>((value >> shift) & 0xFu);
        if (nibble != 0 || started || shift == 0)
        {
            out.push_back(digits[nibble]);
            started = true;
        }
    }
    return out;
}
} // namespace pepdb::detail
