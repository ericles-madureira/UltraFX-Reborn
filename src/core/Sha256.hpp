#pragma once
// SHA-256 nativo via BCrypt (CNG) — sem OpenSSL.

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>

namespace ufr {

class Sha256 {
public:
    // Hash hexadecimal minúsculo (64 caracteres). Em erro, retorna nullopt e preenche 'error'.
    static std::optional<std::string> HashFile(const std::filesystem::path& file, std::string* error = nullptr);
    static std::optional<std::string> HashBuffer(const void* data, size_t size, std::string* error = nullptr);
};

}  // namespace ufr
