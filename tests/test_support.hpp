#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct TestCase
{
    const char* name;
    void (*fn)();
};

std::vector<TestCase>& test_registry();

struct TestRegistrar
{
    TestRegistrar(const char* name, void (*fn)()) { test_registry().push_back({name, fn}); }
};

#define TEST(name)                                             \
    static void name();                                        \
    static const TestRegistrar test_registrar_##name(#name, name); \
    static void name()

struct TestFailure : std::exception
{
    std::string message;
    explicit TestFailure(std::string m) : message(std::move(m)) {}
    const char* what() const noexcept override { return message.c_str(); }
};

#define REQUIRE(cond)                                                                  \
    do                                                                                 \
    {                                                                                  \
        if (!(cond))                                                                   \
            throw TestFailure(std::string("requirement failed: ") + #cond +            \
                              " at " + __FILE__ + ":" + std::to_string(__LINE__));     \
    } while (0)

#define REQUIRE_EQ(a, b)                                                               \
    do                                                                                 \
    {                                                                                  \
        const auto& va_ = (a);                                                         \
        const auto& vb_ = (b);                                                         \
        if (!(va_ == vb_))                                                             \
            throw TestFailure(std::string("requirement failed: ") + #a + " == " + #b + \
                              " at " + __FILE__ + ":" + std::to_string(__LINE__));     \
    } while (0)

namespace testutil
{
inline std::span<const std::byte> as_bytes(const std::vector<std::byte>& v)
{
    return {v.data(), v.size()};
}

class Writer
{
public:
    std::vector<std::byte> data;

    std::size_t size() const { return data.size(); }
    void clear() { data.clear(); }

    void u8(std::uint8_t v) { data.push_back(static_cast<std::byte>(v)); }
    void u16(std::uint16_t v)
    {
        data.push_back(static_cast<std::byte>(v & 0xFF));
        data.push_back(static_cast<std::byte>((v >> 8) & 0xFF));
    }
    void u32(std::uint32_t v)
    {
        for (int i = 0; i < 4; ++i)
            data.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFF));
    }
    void u64(std::uint64_t v)
    {
        for (int i = 0; i < 8; ++i)
            data.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFF));
    }
    void zeros(std::size_t count)
    {
        for (std::size_t i = 0; i < count; ++i)
            data.push_back(std::byte{0});
    }
    void str(std::string_view s)
    {
        for (char c : s)
            data.push_back(static_cast<std::byte>(c));
    }
    void cstr(std::string_view s)
    {
        str(s);
        u8(0);
    }
    void bytes(std::span<const std::byte> b)
    {
        data.insert(data.end(), b.begin(), b.end());
    }
    void align(std::size_t alignment, std::byte fill = std::byte{0})
    {
        while (data.size() % alignment != 0)
            data.push_back(fill);
    }
    void patch_u8(std::size_t at, std::uint8_t v) { data.at(at) = static_cast<std::byte>(v); }
    void patch_u16(std::size_t at, std::uint16_t v)
    {
        data.at(at) = static_cast<std::byte>(v & 0xFF);
        data.at(at + 1) = static_cast<std::byte>((v >> 8) & 0xFF);
    }
    void patch_u32(std::size_t at, std::uint32_t v)
    {
        for (int i = 0; i < 4; ++i)
            data.at(at + static_cast<std::size_t>(i)) = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
    }
    void patch_u64(std::size_t at, std::uint64_t v)
    {
        for (int i = 0; i < 8; ++i)
            data.at(at + static_cast<std::size_t>(i)) = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
    }
    void set_cstr(std::size_t at, std::string_view s)
    {
        for (std::size_t i = 0; i < s.size(); ++i)
            data.at(at + i) = static_cast<std::byte>(s[i]);
        data.at(at + s.size()) = std::byte{0};
    }
};

inline bool has_error_code(const auto& result, auto expected)
{
    return !result.has_value() && result.error().code == expected;
}
} // namespace testutil
