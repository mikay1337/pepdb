#include "common/file_io.hpp"

#include <fstream>
#include <limits>
#include <system_error>

namespace pepdb::detail
{
bool read_file(const std::filesystem::path& path,
               std::vector<std::byte>& out,
               std::string& error)
{
    out.clear();
    error.clear();

    std::error_code ec;
    const auto status = std::filesystem::status(path, ec);
    if (ec)
    {
        error = "cannot access '" + path.string() + "': " + ec.message();
        return false;
    }
    if (std::filesystem::is_directory(status))
    {
        error = "'" + path.string() + "' is a directory";
        return false;
    }
    if (!std::filesystem::exists(status))
    {
        error = "'" + path.string() + "' does not exist";
        return false;
    }

    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file)
    {
        error = "cannot open '" + path.string() + "'";
        return false;
    }

    const std::streamoff end = file.tellg();
    if (end < 0)
    {
        error = "cannot determine size of '" + path.string() + "'";
        return false;
    }
    const auto size = static_cast<std::uint64_t>(end);
    if (size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
    {
        error = "file '" + path.string() + "' is too large";
        return false;
    }

    out.resize(static_cast<std::size_t>(size));
    if (size == 0)
        return true;

    file.seekg(0, std::ios::beg);
    file.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (!file || static_cast<std::size_t>(file.gcount()) != out.size())
    {
        out.clear();
        error = "failed to read '" + path.string() + "'";
        return false;
    }
    return true;
}
} // namespace pepdb::detail
