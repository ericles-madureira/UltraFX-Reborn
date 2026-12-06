#pragma once
// Leitura segura de cabeçalhos PE (com verificação de limites) + arquivo mapeado em memória.

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace ufr {

// Arquivo mapeado somente-leitura via CreateFileMapping/MapViewOfFile.
class MappedFile {
public:
    MappedFile() = default;
    ~MappedFile();
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    bool Open(const std::filesystem::path& file, std::string& error);
    void Close();
    const uint8_t* Data() const { return data_; }
    size_t Size() const { return size_; }

private:
    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE mapping_ = nullptr;
    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
};

enum class PeArch { Unknown, X86, X64, Other };

// Visão validada de um PE já em memória (arquivo mapeado ou buffer).
struct PeView {
    const uint8_t* data = nullptr;
    size_t size = 0;
    PeArch arch = PeArch::Unknown;
    bool isDll = false;
    bool isManaged = false;  // possui diretório COM/.NET
    uint32_t ntOffset = 0;
    uint32_t sectionTableOffset = 0;
    uint16_t sectionCount = 0;
    const IMAGE_NT_HEADERS64* nt64 = nullptr;  // válido apenas se arch == X64
    const IMAGE_SECTION_HEADER* sections = nullptr;

    // Converte RVA -> offset no arquivo; nullopt se a RVA não estiver em dados brutos.
    std::optional<size_t> RvaToOffset(uint32_t rva) const;
    // Diretório de dados (somente PE32+).
    IMAGE_DATA_DIRECTORY Directory(int index) const;
};

// Valida e interpreta os cabeçalhos. Retorna false com mensagem em 'error' se não for PE válido.
// PE32 (32-bit) é interpretado (arch == X86) para que o chamador possa rejeitar com aviso claro.
bool ParsePe(const uint8_t* data, size_t size, PeView& out, std::string& error);

std::string SectionName(const IMAGE_SECTION_HEADER& s);

}  // namespace ufr
