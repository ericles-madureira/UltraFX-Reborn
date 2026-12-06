#pragma once
// Utilitários compartilhados: conversão UTF-8 <-> UTF-16, mensagens de erro Win32, caminhos.

#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace ufr {

constexpr const char* kAppName = "UltraFX Reborn";
constexpr const char* kAppVersion = "2.8";

std::string WideToUtf8(std::wstring_view text);
std::wstring Utf8ToWide(std::string_view text);
std::string PathToUtf8(const std::filesystem::path& p);

// Mensagem legível para um código Win32 (GetLastError()).
std::string Win32ErrorMessage(DWORD code);

// Explicação em português para os erros mais comuns ao mexer em arquivos do jogo.
std::string DescribeFileError(DWORD code);

// Pasta onde está o executável atual (onde ufr_runtime.dll é procurado).
std::filesystem::path ExecutableDirectory();

// true se o processo atual está elevado (administrador).
bool IsProcessElevated();

// Data/hora UTC no formato ISO-8601.
std::string UtcTimestamp();

// Caminho relativo com "/" (formato usado no manifesto).
std::string RelativeKey(const std::filesystem::path& base, const std::filesystem::path& file);

// Comparação de strings ASCII sem diferenciar maiúsculas/minúsculas.
bool IEquals(std::string_view a, std::string_view b);
std::string ToLowerAscii(std::string_view s);

}  // namespace ufr
