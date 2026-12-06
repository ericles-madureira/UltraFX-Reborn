#include "core/Common.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <vector>

namespace ufr {

std::string WideToUtf8(std::wstring_view text) {
    if (text.empty()) return {};
    const int len = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view text) {
    if (text.empty()) return {};
    const int len = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len);
    return out;
}

std::string PathToUtf8(const std::filesystem::path& p) { return WideToUtf8(p.native()); }

std::string Win32ErrorMessage(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD len = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                     nullptr, code, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::string msg;
    if (len && buffer) {
        msg = WideToUtf8(std::wstring_view(buffer, len));
        while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r' || msg.back() == ' ' || msg.back() == '.')) msg.pop_back();
    }
    if (buffer) LocalFree(buffer);
    char code_text[32];
    std::snprintf(code_text, sizeof(code_text), " (Win32 %lu)", static_cast<unsigned long>(code));
    return (msg.empty() ? std::string("Erro desconhecido") : msg) + code_text;
}

std::string DescribeFileError(DWORD code) {
    switch (code) {
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_USER_MAPPED_FILE:
            return "arquivo em uso — feche o jogo/launcher e tente novamente (" + Win32ErrorMessage(code) + ")";
        case ERROR_ACCESS_DENIED:
            return "acesso negado — execute o UltraFX Reborn como Administrador ou verifique se o arquivo está em uso (" +
                   Win32ErrorMessage(code) + ")";
        case ERROR_WRITE_PROTECT:
            return "mídia protegida contra gravação (" + Win32ErrorMessage(code) + ")";
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL:
            return "disco cheio — libere espaço para os backups (" + Win32ErrorMessage(code) + ")";
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
            return "arquivo não encontrado (" + Win32ErrorMessage(code) + ")";
        default:
            return Win32ErrorMessage(code);
    }
}

std::filesystem::path ExecutableDirectory() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (len == 0) return std::filesystem::current_path();
        if (len < buffer.size()) return std::filesystem::path(std::wstring(buffer.data(), len)).parent_path();
        buffer.resize(buffer.size() * 2);
    }
}

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) != FALSE;
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

std::string UtcTimestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_s(&tm, &t);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

std::string RelativeKey(const std::filesystem::path& base, const std::filesystem::path& file) {
    std::error_code ec;
    std::filesystem::path rel = std::filesystem::relative(file, base, ec);
    if (ec || rel.empty()) rel = file.filename();
    return PathToUtf8(rel.generic_wstring());
}

std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

bool IEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

}  // namespace ufr
