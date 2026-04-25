#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include <cctype>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr std::string_view kSteamAlphabet = "23456789BCDFGHJKMNPQRTVWXY";

struct Options {
    std::filesystem::path maf_path;
    std::optional<std::uint64_t> unix_time_override;
    bool show_help = false;
};

std::filesystem::path GetExecutablePath() {
    std::wstring buffer(MAX_PATH, L'\0');

    while (true) {
        const DWORD copied = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (copied == 0) {
            throw std::runtime_error("Failed to query the executable path.");
        }

        if (copied < buffer.size() - 1) {
            buffer.resize(copied);
            return std::filesystem::path(buffer);
        }

        buffer.resize(buffer.size() * 2);
    }
}

std::string ReadTextFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Unable to open file: " + path.string());
    }

    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

void SkipWhitespace(std::string_view text, std::size_t& index) {
    while (index < text.size() &&
           std::isspace(static_cast<unsigned char>(text[index])) != 0) {
        ++index;
    }
}

void AppendCodePointUtf8(std::uint32_t code_point, std::string& output) {
    if (code_point <= 0x7F) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7FF) {
        output.push_back(static_cast<char>(0xC0 | ((code_point >> 6) & 0x1F)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else if (code_point <= 0xFFFF) {
        output.push_back(static_cast<char>(0xE0 | ((code_point >> 12) & 0x0F)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else {
        output.push_back(static_cast<char>(0xF0 | ((code_point >> 18) & 0x07)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    }
}

std::uint32_t ParseHexDigit(char digit) {
    if (digit >= '0' && digit <= '9') {
        return static_cast<std::uint32_t>(digit - '0');
    }
    if (digit >= 'a' && digit <= 'f') {
        return static_cast<std::uint32_t>(digit - 'a' + 10);
    }
    if (digit >= 'A' && digit <= 'F') {
        return static_cast<std::uint32_t>(digit - 'A' + 10);
    }

    throw std::runtime_error("Invalid JSON unicode escape.");
}

std::string ParseJsonString(std::string_view text, std::size_t& index) {
    if (index >= text.size() || text[index] != '"') {
        throw std::runtime_error("Expected JSON string.");
    }

    ++index;
    std::string result;

    while (index < text.size()) {
        const char ch = text[index++];
        if (ch == '"') {
            return result;
        }

        if (ch != '\\') {
            result.push_back(ch);
            continue;
        }

        if (index >= text.size()) {
            throw std::runtime_error("Unexpected end of JSON escape.");
        }

        const char escape = text[index++];
        switch (escape) {
        case '"':
        case '\\':
        case '/':
            result.push_back(escape);
            break;
        case 'b':
            result.push_back('\b');
            break;
        case 'f':
            result.push_back('\f');
            break;
        case 'n':
            result.push_back('\n');
            break;
        case 'r':
            result.push_back('\r');
            break;
        case 't':
            result.push_back('\t');
            break;
        case 'u': {
            if (index + 4 > text.size()) {
                throw std::runtime_error("Incomplete JSON unicode escape.");
            }

            std::uint32_t code_point = 0;
            for (int i = 0; i < 4; ++i) {
                code_point = (code_point << 4) | ParseHexDigit(text[index++]);
            }
            AppendCodePointUtf8(code_point, result);
            break;
        }
        default:
            throw std::runtime_error("Unsupported JSON escape sequence.");
        }
    }

    throw std::runtime_error("Unterminated JSON string.");
}

std::optional<std::string> ExtractJsonStringValue(std::string_view json,
                                                  std::string_view key) {
    const std::string quoted_key = "\"" + std::string(key) + "\"";
    std::size_t search_from = 0;

    while (true) {
        const std::size_t key_pos = json.find(quoted_key, search_from);
        if (key_pos == std::string_view::npos) {
            return std::nullopt;
        }

        std::size_t index = key_pos + quoted_key.size();
        SkipWhitespace(json, index);
        if (index >= json.size() || json[index] != ':') {
            search_from = key_pos + quoted_key.size();
            continue;
        }

        ++index;
        SkipWhitespace(json, index);
        if (index >= json.size() || json[index] != '"') {
            return std::nullopt;
        }

        return ParseJsonString(json, index);
    }
}

std::vector<std::uint8_t> DecodeBase64(const std::string& encoded) {
    DWORD output_size = 0;
    if (!CryptStringToBinaryA(encoded.c_str(), 0, CRYPT_STRING_BASE64, nullptr,
                              &output_size, nullptr, nullptr)) {
        throw std::runtime_error("shared_secret is not valid Base64.");
    }

    std::vector<std::uint8_t> decoded(output_size);
    if (!CryptStringToBinaryA(encoded.c_str(), 0, CRYPT_STRING_BASE64,
                              decoded.data(), &output_size, nullptr, nullptr)) {
        throw std::runtime_error("Failed to decode shared_secret.");
    }

    decoded.resize(output_size);
    return decoded;
}

std::vector<std::uint8_t> ComputeHmacSha1(const std::vector<std::uint8_t>& key,
                                          const std::vector<std::uint8_t>& data) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status < 0) {
        throw std::runtime_error("Failed to initialize SHA1 provider.");
    }

    DWORD property_size = 0;
    DWORD object_size = 0;
    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&object_size),
                               sizeof(object_size), &property_size, 0);
    if (status < 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("Failed to query SHA1 object size.");
    }

    DWORD hash_size = 0;
    status = BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                               reinterpret_cast<PUCHAR>(&hash_size),
                               sizeof(hash_size), &property_size, 0);
    if (status < 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("Failed to query SHA1 hash size.");
    }

    std::vector<std::uint8_t> hash_object(object_size);
    std::vector<std::uint8_t> digest(hash_size);

    status = BCryptCreateHash(algorithm, &hash, hash_object.data(), object_size,
                              const_cast<PUCHAR>(key.data()),
                              static_cast<ULONG>(key.size()), 0);
    if (status < 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("Failed to create HMAC object.");
    }

    status = BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                            static_cast<ULONG>(data.size()), 0);
    if (status < 0) {
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("Failed to hash message data.");
    }

    status = BCryptFinishHash(hash, digest.data(), hash_size, 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) {
        throw std::runtime_error("Failed to finish HMAC-SHA1.");
    }

    return digest;
}

std::string GenerateSteamToken(const std::string& shared_secret,
                               std::uint64_t unix_time) {
    const std::vector<std::uint8_t> secret_bytes = DecodeBase64(shared_secret);
    const std::uint64_t counter = unix_time / 30;

    std::vector<std::uint8_t> message(8, 0);
    for (int i = 7; i >= 0; --i) {
        const int shift = (7 - i) * 8;
        message[static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>((counter >> shift) & 0xFF);
    }

    const std::vector<std::uint8_t> digest =
        ComputeHmacSha1(secret_bytes, message);
    const std::size_t offset = static_cast<std::size_t>(digest.back() & 0x0F);
    if (offset + 4 > digest.size()) {
        throw std::runtime_error("Generated HMAC digest is shorter than expected.");
    }

    std::uint32_t code =
        ((static_cast<std::uint32_t>(digest[offset]) & 0x7F) << 24) |
        (static_cast<std::uint32_t>(digest[offset + 1]) << 16) |
        (static_cast<std::uint32_t>(digest[offset + 2]) << 8) |
        static_cast<std::uint32_t>(digest[offset + 3]);

    std::string token;
    token.reserve(5);
    for (int i = 0; i < 5; ++i) {
        token.push_back(kSteamAlphabet[code % kSteamAlphabet.size()]);
        code /= static_cast<std::uint32_t>(kSteamAlphabet.size());
    }

    return token;
}

std::uint64_t ParseUint64(const std::string& value, const char* option_name) {
    std::size_t consumed = 0;
    const unsigned long long parsed = std::stoull(value, &consumed, 10);
    if (consumed != value.size()) {
        throw std::runtime_error(std::string("Invalid numeric value for ") +
                                 option_name + ": " + value);
    }

    return static_cast<std::uint64_t>(parsed);
}

Options ParseOptions(int argc, char* argv[]) {
    Options options;
    options.maf_path = GetExecutablePath().parent_path() / "steam_account.mafile";

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            options.show_help = true;
            continue;
        }

        if (arg == "--timestamp") {
            if (i + 1 >= argc) {
                throw std::runtime_error("Missing value for --timestamp.");
            }
            options.unix_time_override = ParseUint64(argv[++i], "--timestamp");
            continue;
        }

        if (arg.rfind("--timestamp=", 0) == 0) {
            options.unix_time_override =
                ParseUint64(arg.substr(std::string("--timestamp=").size()),
                            "--timestamp");
            continue;
        }

        if (!arg.empty() && arg[0] == '-') {
            throw std::runtime_error("Unknown option: " + arg);
        }

        options.maf_path = std::filesystem::path(arg);
    }

    return options;
}

void PrintUsage(const std::filesystem::path& executable_path) {
    std::cout << "Usage:\n"
              << "  " << executable_path.filename().string()
              << " [path-to-mafile] [--timestamp <unix_time>]\n\n"
              << "Defaults:\n"
              << "  If no file is provided, the program looks for "
              << "\"steam_account.mafile\" next to the exe.\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    try {
        const Options options = ParseOptions(argc, argv);
        const std::filesystem::path executable_path = GetExecutablePath();
        if (options.show_help) {
            PrintUsage(executable_path);
            return 0;
        }

        if (!std::filesystem::exists(options.maf_path)) {
            std::cerr << "Error: .mafile does not exist: "
                      << options.maf_path.string() << '\n';
            return 1;
        }

        const std::string json = ReadTextFile(options.maf_path);
        const std::optional<std::string> shared_secret =
            ExtractJsonStringValue(json, "shared_secret");
        if (!shared_secret.has_value() || shared_secret->empty()) {
            std::cerr << "Error: shared_secret was not found in the .mafile.\n";
            return 1;
        }

        const std::uint64_t unix_time = options.unix_time_override.value_or(
            static_cast<std::uint64_t>(std::time(nullptr)));
        const std::string steam_token =
            GenerateSteamToken(shared_secret.value(), unix_time);
        const std::uint64_t remaining_seconds = 30 - (unix_time % 30);

        std::cout << "Steam token: " << steam_token << '\n'
                  << "Valid for: " << remaining_seconds << " second(s)\n"
                  << "Unix time: " << unix_time << '\n'
                  << "Source: " << options.maf_path.string() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
