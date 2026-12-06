#include "core/Sha256.hpp"

#include <windows.h>
#include <bcrypt.h>

#include "core/Common.hpp"

#include <cstdio>
#include <memory>
#include <vector>

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

namespace ufr {
namespace {

class HashContext {
public:
    bool Init(std::string* error) {
        NTSTATUS st = BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (!NT_SUCCESS(st)) return Fail(error, "BCryptOpenAlgorithmProvider", st);
        DWORD object_len = 0, written = 0;
        st = BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_len), sizeof(object_len), &written, 0);
        if (!NT_SUCCESS(st)) return Fail(error, "BCryptGetProperty", st);
        object_.resize(object_len);
        st = BCryptCreateHash(alg_, &hash_, object_.data(), object_len, nullptr, 0, 0);
        if (!NT_SUCCESS(st)) return Fail(error, "BCryptCreateHash", st);
        return true;
    }
    bool Update(const void* data, ULONG size, std::string* error) {
        const NTSTATUS st = BCryptHashData(hash_, static_cast<PUCHAR>(const_cast<void*>(data)), size, 0);
        return NT_SUCCESS(st) || Fail(error, "BCryptHashData", st);
    }
    std::optional<std::string> Finish(std::string* error) {
        unsigned char digest[32];
        const NTSTATUS st = BCryptFinishHash(hash_, digest, sizeof(digest), 0);
        if (!NT_SUCCESS(st)) {
            Fail(error, "BCryptFinishHash", st);
            return std::nullopt;
        }
        static const char* hex = "0123456789abcdef";
        std::string out(64, '0');
        for (int i = 0; i < 32; ++i) {
            out[i * 2] = hex[digest[i] >> 4];
            out[i * 2 + 1] = hex[digest[i] & 0xF];
        }
        return out;
    }
    ~HashContext() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }

private:
    static bool Fail(std::string* error, const char* what, NTSTATUS st) {
        if (error) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "%s falhou (NTSTATUS 0x%08lX)", what, static_cast<unsigned long>(st));
            *error = buf;
        }
        return false;
    }
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<unsigned char> object_;
};

}  // namespace

std::optional<std::string> Sha256::HashBuffer(const void* data, size_t size, std::string* error) {
    HashContext ctx;
    if (!ctx.Init(error)) return std::nullopt;
    const auto* p = static_cast<const unsigned char*>(data);
    while (size > 0) {
        const ULONG chunk = static_cast<ULONG>(size > 0x40000000 ? 0x40000000 : size);
        if (!ctx.Update(p, chunk, error)) return std::nullopt;
        p += chunk;
        size -= chunk;
    }
    return ctx.Finish(error);
}

std::optional<std::string> Sha256::HashFile(const std::filesystem::path& file, std::string* error) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (error) *error = DescribeFileError(GetLastError());
        return std::nullopt;
    }
    std::unique_ptr<void, decltype(&CloseHandle)> guard(h, &CloseHandle);

    HashContext ctx;
    if (!ctx.Init(error)) return std::nullopt;
    std::vector<unsigned char> buffer(4u << 20);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            if (error) *error = DescribeFileError(GetLastError());
            return std::nullopt;
        }
        if (read == 0) break;
        if (!ctx.Update(buffer.data(), read, error)) return std::nullopt;
    }
    return ctx.Finish(error);
}

}  // namespace ufr
