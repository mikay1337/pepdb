#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace pepdb::detail
{
// Reads an entire file into memory. Uses std::filesystem::path so Windows
// builds open Unicode paths natively. Returns false and fills error on failure.
[[nodiscard]] bool read_file(const std::filesystem::path& path,
                             std::vector<std::byte>& out,
                             std::string& error);
} // namespace pepdb::detail
