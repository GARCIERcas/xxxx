#include "projectvi.h"

#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {
struct Result {
    pvi_buffer buffer{};
    Result() = default;
    Result(const Result&) = delete;
    Result& operator=(const Result&) = delete;
    ~Result() { pvi_buffer_free(&buffer); }
};

int error(const char* json) {
    std::cerr << json << '\n';
    return 1;
}

#ifdef _WIN32
using Arg = std::wstring_view;
constexpr Arg analyze = L"analyze", disasm = L"disasm", cfg = L"cfg", shader = L"shader", preflight = L"preflight";
#else
using Arg = std::string_view;
constexpr Arg analyze = "analyze", disasm = "disasm", cfg = "cfg", shader = "shader", preflight = "preflight";
#endif

bool parse_hex(Arg input, uint64_t& base) {
    if (input.size() >= 2 && input[0] == '0' && (input[1] == 'x' || input[1] == 'X')) {
        input.remove_prefix(2);
    }
    if (input.empty() || input.size() > 16) return false;
    std::string ascii;
    for (auto c : input) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        ascii.push_back(static_cast<char>(c));
    }
    auto [end, ec] = std::from_chars(ascii.data(), ascii.data() + ascii.size(), base, 16);
    return ec == std::errc{} && end == ascii.data() + ascii.size();
}

template <typename Char>
int run(int argc, Char** argv) {
    if (argc < 3 || argc > 4) {
        return error(R"({"error":"usage: ProjectVI <analyze|disasm|cfg|shader|preflight> PATH [HEX_BASE_ADDRESS]"})");
    }
    const Arg command = Arg(argv[1]);
    const bool decode = command == disasm || command == cfg;
    if ((!decode && command != analyze && command != shader && command != preflight)
        || (!decode && argc != 3)) {
        return error(R"({"error":"unexpected command or arguments"})");
    }
    uint64_t base = 0;
    if (argc == 4 && !parse_hex(argv[3], base)) return error(R"({"error":"invalid hexadecimal base address"})");
    const auto path = std::filesystem::path(argv[2]);
    std::error_code file_error;
    if (!std::filesystem::is_regular_file(path, file_error)) return error(R"({"error":"input is not a readable regular file"})");
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return error(R"({"error":"cannot open input file"})");
    const auto size = file.tellg();
    if (size < 0) return error(R"({"error":"cannot determine input size"})");
    const std::streamoff limit = decode ? 64 * 1024 : 64 * 1024 * 1024;
    if (size > limit) return error(R"({"error":"input exceeds size limit"})");
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    file.seekg(0);
    if (!file || (!bytes.empty() && !file.read(reinterpret_cast<char*>(bytes.data()), size))) {
        return error(R"({"error":"cannot read input file"})");
    }
    Result result;
    const auto* data = bytes.data();
    const auto length = bytes.size();
    const auto status = command == cfg ? pvi_cfg(data, length, base, &result.buffer)
                      : command == disasm ? pvi_disassemble(data, length, base, &result.buffer)
                      : command == shader ? pvi_shader(data, length, &result.buffer)
                      : command == preflight ? pvi_preflight(data, length, &result.buffer)
                      : pvi_analyze(data, length, &result.buffer);
    if (!result.buffer.data) return error(R"({"error":"no result from analysis library"})");
    auto& out = status == 0 ? std::cout : std::cerr;
    out.write(reinterpret_cast<const char*>(result.buffer.data), static_cast<std::streamsize>(result.buffer.len));
    out << '\n';
    return out ? status : 2;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
#else
int main(int argc, char** argv) {
#endif
    try {
        return run(argc, argv);
    } catch (const std::exception&) {
        return error(R"({"error":"could not process input"})");
    }
}
