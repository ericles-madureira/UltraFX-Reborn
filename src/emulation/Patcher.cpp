#include "emulation/Patcher.hpp"

#include <windows.h>

#include "core/BackupManager.hpp"
#include "core/Common.hpp"
#include "core/PeImage.hpp"
#include "core/PeScanner.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <vector>

namespace ufr {
namespace {

using Bytes = std::vector<uint8_t>;

uint32_t AlignUp(uint64_t v, uint32_t a) { return a ? static_cast<uint32_t>((v + a - 1) / a * a) : static_cast<uint32_t>(v); }

bool ReadWholeFile(const std::filesystem::path& file, Bytes& out, std::string& error) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = DescribeFileError(GetLastError());
        return false;
    }
    std::unique_ptr<void, decltype(&CloseHandle)> guard(h, &CloseHandle);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || size.QuadPart > 0x7FFFFFFFLL) {
        error = "tamanho de arquivo inválido (máx. 2 GB)";
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    size_t done = 0;
    while (done < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - done, 64u << 20)), read = 0;
        if (!ReadFile(h, out.data() + done, chunk, &read, nullptr) || read == 0) {
            error = DescribeFileError(GetLastError());
            return false;
        }
        done += read;
    }
    return true;
}

// Detecta cedo se o arquivo está bloqueado por outro processo (jogo aberto).
bool CheckWritable(const std::filesystem::path& file, std::string& error) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = DescribeFileError(GetLastError());
        return false;
    }
    CloseHandle(h);
    return true;
}

bool WriteAndReplace(const std::filesystem::path& file, const Bytes& data, std::string& error) {
    const std::wstring tmp = file.wstring() + L".ufrtmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "não foi possível criar arquivo temporário: " + DescribeFileError(GetLastError());
        return false;
    }
    size_t done = 0;
    bool ok = true;
    while (done < data.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - done, 64u << 20)), written = 0;
        if (!WriteFile(h, data.data() + done, chunk, &written, nullptr) || written == 0) {
            error = "falha de escrita: " + DescribeFileError(GetLastError());
            ok = false;
            break;
        }
        done += written;
    }
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    const DWORD attrs = GetFileAttributesW(file.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(file.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    if (!MoveFileExW(tmp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "não foi possível substituir o arquivo: " + DescribeFileError(GetLastError());
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

// Checksum PE oficial (mesmo algoritmo de CheckSumMappedFile).
uint32_t ComputePeChecksum(const Bytes& d, size_t checksumOffset) {
    uint64_t sum = 0;
    const size_t n = d.size();
    for (size_t i = 0; i < n; i += 2) {
        if (i == checksumOffset || i == checksumOffset + 2) continue;
        uint32_t w = d[i];
        if (i + 1 < n) w |= static_cast<uint32_t>(d[i + 1]) << 8;
        sum += w;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint32_t>(sum + n);
}

template <class T>
T ReadAt(const Bytes& d, size_t off) {
    T v;
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}
template <class T>
void WriteAt(Bytes& d, size_t off, const T& v) {
    std::memcpy(d.data() + off, &v, sizeof(T));
}

struct ImportScan {
    std::vector<IMAGE_IMPORT_DESCRIPTOR> descriptors;
    bool importsRuntime = false;
    bool hasBoundWithoutIlt = false;
};

bool ReadImports(const PeView& pe, ImportScan& out, std::string& error) {
    const IMAGE_DATA_DIRECTORY dir = pe.Directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (dir.VirtualAddress == 0) return true;
    auto off = pe.RvaToOffset(dir.VirtualAddress);
    if (!off) {
        error = "tabela de importação fora dos dados do arquivo";
        return false;
    }
    for (size_t i = 0; i < 8192; ++i) {
        const size_t pos = *off + i * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (pos + sizeof(IMAGE_IMPORT_DESCRIPTOR) > pe.size) {
            error = "tabela de importação truncada";
            return false;
        }
        IMAGE_IMPORT_DESCRIPTOR desc;
        std::memcpy(&desc, pe.data + pos, sizeof(desc));
        if (desc.Name == 0 && desc.FirstThunk == 0) return true;
        if (auto name_off = pe.RvaToOffset(desc.Name)) {
            const char* name = reinterpret_cast<const char*>(pe.data + *name_off);
            const size_t max_len = std::min<size_t>(pe.size - *name_off, 260);
            const std::string_view sv(name, strnlen(name, max_len));
            if (IEquals(sv, Patcher::kRuntimeDllName)) out.importsRuntime = true;
        }
        if (desc.OriginalFirstThunk == 0 && desc.TimeDateStamp != 0) out.hasBoundWithoutIlt = true;
        out.descriptors.push_back(desc);
    }
    error = "tabela de importação sem terminador";
    return false;
}

bool HasUfrSection(const PeView& pe) {
    for (uint16_t i = 0; i < pe.sectionCount; ++i)
        if (SectionName(pe.sections[i]) == Patcher::kSectionName) return true;
    return false;
}


// Confirma que 'rva' é início de instrução real: decodifica linearmente a partir do início da função
// (.pdata) que a contém — ou do fim da função anterior, para funções folha sem .pdata. Evita alterar
// bytes de tabelas de salto/dados dentro de .text que a varredura linear confundiu com código.
class InstructionBoundaryChecker {
public:
    explicit InstructionBoundaryChecker(const PeView& pe) : pe_(pe) {
        ZydisDecoderInit(&decoder_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        const IMAGE_DATA_DIRECTORY dir = pe.Directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION);
        if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) return;
        const auto off = pe.RvaToOffset(dir.VirtualAddress);
        if (!off) return;
        const size_t count = std::min<size_t>(dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY),
                                              (pe.size - *off) / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
        funcs_.resize(count);
        std::memcpy(funcs_.data(), pe.data + *off, count * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
        std::sort(funcs_.begin(), funcs_.end(),
                  [](const auto& a, const auto& b) { return a.BeginAddress < b.BeginAddress; });
    }

    bool IsBoundary(uint32_t rva) const {
        const IMAGE_SECTION_HEADER* sec = SectionOf(rva);
        if (!sec) return false;
        uint32_t start = sec->VirtualAddress;
        auto it = std::upper_bound(funcs_.begin(), funcs_.end(), rva,
                                   [](uint32_t v, const IMAGE_RUNTIME_FUNCTION_ENTRY& f) { return v < f.BeginAddress; });
        if (it != funcs_.begin()) {
            const auto& f = *(it - 1);
            start = rva < f.EndAddress ? f.BeginAddress : f.EndAddress;
        }
        if (start < sec->VirtualAddress || start > rva) start = sec->VirtualAddress;
        if (rva - start > (4u << 20)) return true;  // sem âncora próxima: mantém o comportamento antigo
        const auto base = pe_.RvaToOffset(start);
        if (!base) return false;
        const uint32_t secEnd = sec->VirtualAddress + std::min(sec->SizeOfRawData, sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData);
        uint32_t cur = start;
        ZydisDecodedInstruction ins;
        while (cur < rva) {
            const size_t fileOff = *base + (cur - start);
            if (fileOff >= pe_.size || cur >= secEnd) return false;
            const size_t avail = std::min<size_t>(pe_.size - fileOff, secEnd - cur);
            if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder_, nullptr, pe_.data + fileOff, avail, &ins)))
                cur += ins.length;
            else
                cur += 1;
        }
        return cur == rva;
    }

private:
    const IMAGE_SECTION_HEADER* SectionOf(uint32_t rva) const {
        for (uint16_t i = 0; i < pe_.sectionCount; ++i) {
            const auto& s = pe_.sections[i];
            const uint32_t size = std::max(s.Misc.VirtualSize, s.SizeOfRawData);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size) return &s;
        }
        return nullptr;
    }

    const PeView& pe_;
    ZydisDecoder decoder_{};
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> funcs_;
};

}  // namespace

bool Patcher::IsPatched(const std::filesystem::path& file) {
    MappedFile mf;
    std::string err;
    if (!mf.Open(file, err)) return false;
    PeView pe;
    if (!ParsePe(mf.Data(), mf.Size(), pe, err) || pe.arch != PeArch::X64) return false;
    if (HasUfrSection(pe)) return true;
    ImportScan imports;
    return ReadImports(pe, imports, err) && imports.importsRuntime;
}

PatchResult Patcher::AddRuntimeImport(const std::filesystem::path& file, std::string& message) {
    if (!CheckWritable(file, message)) return PatchResult::Failed;

    Bytes d;
    if (!ReadWholeFile(file, d, message)) return PatchResult::Failed;

    PeView pe;
    if (!ParsePe(d.data(), d.size(), pe, message)) return PatchResult::Failed;
    if (pe.arch == PeArch::X86) {
        message = "binário 32-bit (PE32) não suportado";
        return PatchResult::Failed;
    }
    if (pe.arch != PeArch::X64) {
        message = "arquitetura não suportada (somente x64)";
        return PatchResult::Failed;
    }
    if (pe.isManaged) {
        message = "assembly .NET (gerenciado) — não é alvo do patch";
        return PatchResult::Failed;
    }
    if (HasUfrSection(pe)) {
        message = "já contém a seção .ufr";
        return PatchResult::AlreadyPatched;
    }

    ImportScan imports;
    if (!ReadImports(pe, imports, message)) return PatchResult::Failed;
    if (imports.importsRuntime) {
        message = "já importa ufr_runtime.dll";
        return PatchResult::AlreadyPatched;
    }

    const auto& opt = pe.nt64->OptionalHeader;
    const uint32_t file_align = opt.FileAlignment ? opt.FileAlignment : 0x200;
    const uint32_t sect_align = opt.SectionAlignment ? opt.SectionAlignment : 0x1000;
    const uint32_t size_of_headers = opt.SizeOfHeaders;
    const size_t optional_offset = pe.ntOffset + 4 + sizeof(IMAGE_FILE_HEADER);
    const size_t dirs_offset = optional_offset + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    const size_t checksum_offset = optional_offset + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    const uint32_t dir_count = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    if (dir_count <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        message = "Optional Header sem diretório de importação";
        return PatchResult::Failed;
    }

    // ---- 1. Espaço para mais um cabeçalho de seção ------------------------------------------
    const size_t new_header_off = pe.sectionTableOffset + static_cast<size_t>(pe.sectionCount) * sizeof(IMAGE_SECTION_HEADER);
    uint32_t first_raw = size_of_headers;
    uint32_t image_end = 0;
    for (uint16_t i = 0; i < pe.sectionCount; ++i) {
        const auto& s = pe.sections[i];
        if (s.PointerToRawData && s.SizeOfRawData) first_raw = std::min<uint32_t>(first_raw, s.PointerToRawData);
        image_end = std::max<uint32_t>(image_end, s.VirtualAddress + AlignUp(std::max<uint32_t>(s.Misc.VirtualSize, s.SizeOfRawData), sect_align));
    }
    if (new_header_off + sizeof(IMAGE_SECTION_HEADER) > std::min<uint32_t>(size_of_headers, first_raw)) {
        message = "sem espaço no cabeçalho PE para uma nova seção (binário compactado/protegido?)";
        return PatchResult::Failed;
    }
    const IMAGE_DATA_DIRECTORY bound = dir_count > IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT
                                           ? pe.Directory(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)
                                           : IMAGE_DATA_DIRECTORY{0, 0};
    const bool clear_bound = bound.VirtualAddress != 0 && !imports.hasBoundWithoutIlt;
    for (size_t i = new_header_off; i < new_header_off + sizeof(IMAGE_SECTION_HEADER); ++i) {
        const bool in_bound = bound.VirtualAddress && i >= bound.VirtualAddress && i < bound.VirtualAddress + bound.Size;
        if (d[i] != 0 && !(in_bound && clear_bound)) {
            message = "região após a tabela de seções está ocupada — não é seguro adicionar seção";
            return PatchResult::Failed;
        }
    }

    // ---- 2. Assinatura digital (Authenticode) fica inválida: remove ---------------------------
    std::string warnings;
    if (dir_count > IMAGE_DIRECTORY_ENTRY_SECURITY) {
        const IMAGE_DATA_DIRECTORY sec = pe.Directory(IMAGE_DIRECTORY_ENTRY_SECURITY);
        if (sec.VirtualAddress && sec.Size) {
            const uint64_t cert_end = static_cast<uint64_t>(sec.VirtualAddress) + sec.Size;
            if (cert_end >= d.size() - 8 && sec.VirtualAddress <= d.size()) d.resize(sec.VirtualAddress);  // certificado no fim
            warnings += " Assinatura digital removida (inválida após modificação).";
        }
    }

    // ---- 3. Monta o conteúdo da nova seção -----------------------------------------------------
    const size_t n_old = imports.descriptors.size();
    const uint32_t desc_size = static_cast<uint32_t>((n_old + 2) * sizeof(IMAGE_IMPORT_DESCRIPTOR));
    const uint32_t ilt_off = AlignUp(desc_size, 8);
    const uint32_t iat_off = ilt_off + 16;
    const uint32_t hint_off = iat_off + 16;
    const uint32_t hint_len = 2 + static_cast<uint32_t>(std::strlen(kRuntimeImportName)) + 1;
    const uint32_t name_off = AlignUp(hint_off + hint_len, 2);
    const uint32_t content_size = name_off + static_cast<uint32_t>(std::strlen(kRuntimeDllName)) + 1;

    const uint32_t new_rva = AlignUp(std::max<uint32_t>(image_end, size_of_headers), sect_align);
    const uint32_t raw_size = AlignUp(content_size, file_align);
    const uint32_t raw_ptr = AlignUp(d.size(), file_align);

    Bytes content(raw_size, 0);
    // Nosso descritor vem PRIMEIRO: ufr_runtime.dll é carregada/inicializada antes das demais DLLs do jogo.
    IMAGE_IMPORT_DESCRIPTOR ours{};
    ours.OriginalFirstThunk = new_rva + ilt_off;
    ours.TimeDateStamp = 0;
    ours.ForwarderChain = 0;
    ours.Name = new_rva + name_off;
    ours.FirstThunk = new_rva + iat_off;
    std::memcpy(content.data(), &ours, sizeof(ours));
    for (size_t i = 0; i < n_old; ++i) {
        IMAGE_IMPORT_DESCRIPTOR desc = imports.descriptors[i];
        if (clear_bound && desc.OriginalFirstThunk != 0) {
            desc.TimeDateStamp = 0;  // binding antigo descartado: o loader resolve normalmente via ILT
            desc.ForwarderChain = 0;
        }
        std::memcpy(content.data() + (i + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR), &desc, sizeof(desc));
    }
    const uint64_t thunk = new_rva + hint_off;  // import por nome (bit 63 = 0)
    std::memcpy(content.data() + ilt_off, &thunk, 8);
    std::memcpy(content.data() + iat_off, &thunk, 8);
    std::memcpy(content.data() + hint_off + 2, kRuntimeImportName, std::strlen(kRuntimeImportName));
    std::memcpy(content.data() + name_off, kRuntimeDllName, std::strlen(kRuntimeDllName));

    // ---- 4. Atualiza cabeçalhos ----------------------------------------------------------------
    IMAGE_SECTION_HEADER sh{};
    std::memcpy(sh.Name, kSectionName, std::strlen(kSectionName));
    sh.Misc.VirtualSize = content_size;
    sh.VirtualAddress = new_rva;
    sh.SizeOfRawData = raw_size;
    sh.PointerToRawData = raw_ptr;
    sh.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    WriteAt(d, new_header_off, sh);

    IMAGE_FILE_HEADER fh = ReadAt<IMAGE_FILE_HEADER>(d, pe.ntOffset + 4);
    fh.NumberOfSections++;
    WriteAt(d, pe.ntOffset + 4, fh);

    IMAGE_OPTIONAL_HEADER64 oh = ReadAt<IMAGE_OPTIONAL_HEADER64>(d, optional_offset);
    oh.SizeOfImage = AlignUp(static_cast<uint64_t>(new_rva) + content_size, sect_align);
    oh.SizeOfInitializedData += raw_size;
    oh.DllCharacteristics &= static_cast<WORD>(~IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY);
    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = new_rva;
    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = desc_size;
    if (dir_count > IMAGE_DIRECTORY_ENTRY_SECURITY) oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] = {0, 0};
    if (clear_bound) {
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT] = {0, 0};
        std::fill(d.begin() + bound.VirtualAddress, d.begin() + std::min<size_t>(bound.VirtualAddress + bound.Size, size_of_headers), 0);
    }
    // Escreve apenas os campos até o fim dos diretórios existentes (SizeOfOptionalHeader pode ser menor).
    const size_t oh_bytes = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + dir_count * sizeof(IMAGE_DATA_DIRECTORY);
    std::memcpy(d.data() + optional_offset, &oh, oh_bytes);
    (void)dirs_offset;

    // ---- 5. Anexa a seção e recalcula o checksum ----------------------------------------------
    d.resize(raw_ptr, 0);
    d.insert(d.end(), content.begin(), content.end());
    WriteAt<uint32_t>(d, checksum_offset, ComputePeChecksum(d, checksum_offset));

    if (!WriteAndReplace(file, d, message)) return PatchResult::Failed;
    char buf[160];
    std::snprintf(buf, sizeof(buf), "seção .ufr em RVA 0x%X, %zu importações preservadas.", new_rva, n_old);
    message = buf + warnings;
    return PatchResult::Patched;
}

bool Patcher::ApplyTrapPatches(const std::filesystem::path& file, const std::vector<uint32_t>& cpuidRvas,
                               const std::vector<uint32_t>& bitScanRvas, size_t& patchedCpuid, size_t& patchedLzcnt,
                               std::string& message) {
    patchedCpuid = 0;
    patchedLzcnt = 0;
    if (cpuidRvas.empty() && bitScanRvas.empty()) {
        message = "nenhum trap solicitado.";
        return true;
    }
    if (!CheckWritable(file, message)) return false;

    Bytes d;
    if (!ReadWholeFile(file, d, message)) return false;

    PeView pe;
    if (!ParsePe(d.data(), d.size(), pe, message) || pe.arch != PeArch::X64) {
        if (message.empty()) message = "PE x64 inválido";
        return false;
    }

    // Valida contra a PeView do arquivo ORIGINAL lido (os bytes alterados não mudam limites).
    const InstructionBoundaryChecker boundary(pe);
    size_t rejected = 0;
    std::vector<size_t> cpuidOffsets, bitScanOffsets;
    for (uint32_t rva : cpuidRvas) {
        auto off = pe.RvaToOffset(rva);
        if (!off || *off + 2 > d.size()) continue;
        if (d[*off] == 0x0F && d[*off + 1] == 0xA2) {
            if (!boundary.IsBoundary(rva)) { ++rejected; continue; }
            cpuidOffsets.push_back(*off);
        }
    }
    // LZCNT (F3 0F BD) e TZCNT (F3 0F BC): sem suporte nativo viram BSR/BSF silenciosamente.
    for (uint32_t rva : bitScanRvas) {
        auto off = pe.RvaToOffset(rva);
        if (!off || *off + 4 > d.size()) continue;
        size_t p = *off;
        size_t trapIdx = p;
        if (d[p] == 0xF3) {
            trapIdx = p;
            ++p;
        } else if (d[p] == 0x66 && d[p + 1] == 0xF3) {
            trapIdx = p + 1;
            p += 2;
        } else {
            continue;
        }
        if (p < d.size() && (d[p] & 0xF0) == 0x40) ++p;
        if (p + 1 < d.size() && d[p] == 0x0F && (d[p + 1] == 0xBD || d[p + 1] == 0xBC)) {
            if (!boundary.IsBoundary(rva)) { ++rejected; continue; }
            bitScanOffsets.push_back(trapIdx);
        }
    }
    for (size_t o : cpuidOffsets) { d[o] = 0xCE; ++patchedCpuid; }
    std::sort(bitScanOffsets.begin(), bitScanOffsets.end());
    bitScanOffsets.erase(std::unique(bitScanOffsets.begin(), bitScanOffsets.end()), bitScanOffsets.end());
    for (size_t o : bitScanOffsets) { d[o] = 0xCE; ++patchedLzcnt; }

    if (patchedCpuid + patchedLzcnt == 0) {
        message = "0 traps aplicados.";
        return true;
    }

    const size_t optional_offset = pe.ntOffset + 4 + sizeof(IMAGE_FILE_HEADER);
    const size_t checksum_offset = optional_offset + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    WriteAt<uint32_t>(d, checksum_offset, ComputePeChecksum(d, checksum_offset));
    if (!WriteAndReplace(file, d, message)) return false;

    char buf[160];
    std::snprintf(buf, sizeof(buf), "traps aplicados: CPUID=%zu LZCNT/TZCNT=%zu (%zu candidatos rejeitados: fora de limite de instrução)",
                  patchedCpuid, patchedLzcnt, rejected);
    message = buf;
    return true;
}

bool Patcher::InstallRuntime(const std::filesystem::path& runtimeSource, const std::filesystem::path& destDir,
                             std::string& error) {
    std::error_code ec;
    if (!std::filesystem::exists(runtimeSource, ec)) {
        error = "ufr_runtime.dll não encontrada ao lado do UltraFX Reborn (" + PathToUtf8(runtimeSource) + ")";
        return false;
    }
    if (const DWORD code = CopyFileOverwrite(runtimeSource, destDir / kRuntimeDllName)) {
        error = "falha ao copiar ufr_runtime.dll: " + DescribeFileError(code);
        return false;
    }
    return true;
}

std::vector<std::string> PatchConfig::DefaultExcludeDlls() {
    std::vector<std::string> list = PeScanner::DefaultAudioExcludePatterns();
    const auto& sig = PeScanner::DefaultSignatureExcludePatterns();
    list.insert(list.end(), sig.begin(), sig.end());
    return list;
}

bool Patcher::WriteConfig(const std::filesystem::path& destDir, const PatchConfig& config, std::string& error) {
    const auto path = destDir / kConfigName;
    std::string text;
    text += "; UltraFX Reborn v2.8 - configuracao do emulador (ufr_runtime.dll)\r\n";
    text += "; 1 = emular o grupo quando a CPU nao o suportar; 0 = desativado\r\n";
    text += "[UltraFX]\r\n";
    text += std::string("AVX2=") + (config.avx2 ? "1" : "0") + "\r\n";
    text += std::string("F16C=") + (config.f16c ? "1" : "0") + "\r\n";
    text += std::string("FMA=") + (config.fma ? "1" : "0") + "\r\n";
    text += std::string("BMI1=") + (config.bmi1 ? "1" : "0") + "\r\n";
    text += std::string("BMI2=") + (config.bmi2 ? "1" : "0") + "\r\n";
    text += std::string("LZCNT=") + (config.lzcnt ? "1" : "0") + "\r\n";
    text += std::string("MOVBE=") + (config.movbe ? "1" : "0") + "\r\n";
    text += std::string("CPUID=") + (config.cpuid ? "1" : "0") + "\r\n";
    text += "; HotPatch=1 troca cada instrucao emulada (>= 5 bytes) por um JMP para um stub: evita uma excecao\r\n";
    text += ";   do Windows por execucao (essencial para jogos com AVX2/BMI em lacos quentes, ex. Control)\r\n";
    text += std::string("HotPatch=") + (config.hotPatch ? "1" : "0") + "\r\n";
    text += "; NativeFma=1 executa FMA empacotado como mul+add AVX1 (rapido; arredondamento duplo)\r\n";
    text += std::string("NativeFma=") + (config.nativeFma ? "1" : "0") + "\r\n";
    text += "; RelocateShort=1 tambem patcheia instrucoes de 4 bytes movendo a vizinha para o stub (0 = mais conservador)\r\n";
    text += std::string("RelocateShort=") + (config.relocateShort ? "1" : "0") + "\r\n";
    text += "; Eager=1 (v2.6) instala os stubs de TODAS as instrucoes do .exe ao carregar o jogo (~2 s) e das DLLs da pasta\r\n";
    text += ";   do jogo quando elas carregam: sem excecoes na 1a execucao e sem corrida entre threads (0 = so sob demanda)\r\n";
    text += std::string("Eager=") + (config.eager ? "1" : "0") + "\r\n";
    text += "; AudioProtect=1 (v2.8) threads de audio (MMCSS / HIGHEST) nunca bloqueiam no VEH; threads iniciadas em ABOVE_NORMAL/HIGHEST sobem p/ TIME_CRITICAL\r\n";
    text += std::string("AudioProtect=") + (config.audioProtect ? "1" : "0") + "\r\n";
    text += "; Log=1 grava ufr_runtime.log (estatisticas a cada 5 s e instrucoes nao suportadas)\r\n";
    text += std::string("Log=") + (config.log ? "1" : "0") + "\r\n";
    text += "\r\n[ExcludeDLLs]\r\n";
    text += "; DLLs ignoradas por padrao (1 = excluir do patch/eager-patch, 0 = permitir patch)\r\n";
    text += "; Audio/Media (fallbacks SSE/AVX1 nativos) e Driver/Upscaler/DX12 (preserva assinatura digital)\r\n";
    for (const auto& pat : config.excludeDlls) {
        if (!pat.empty()) text += pat + "=1\r\n";
    }

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "falha ao gravar ufr_config.ini: " + DescribeFileError(GetLastError());
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != text.size()) {
        error = "falha ao gravar ufr_config.ini";
        return false;
    }
    return true;
}

PatchConfig Patcher::ReadConfig(const std::filesystem::path& dir) {
    PatchConfig c;
    const auto path = (dir / kConfigName).wstring();
    c.avx2 = GetPrivateProfileIntW(L"UltraFX", L"AVX2", 1, path.c_str()) != 0;
    c.f16c = GetPrivateProfileIntW(L"UltraFX", L"F16C", 1, path.c_str()) != 0;
    c.fma = GetPrivateProfileIntW(L"UltraFX", L"FMA", 1, path.c_str()) != 0;
    c.bmi1 = GetPrivateProfileIntW(L"UltraFX", L"BMI1", 1, path.c_str()) != 0;
    c.bmi2 = GetPrivateProfileIntW(L"UltraFX", L"BMI2", 1, path.c_str()) != 0;
    c.lzcnt = GetPrivateProfileIntW(L"UltraFX", L"LZCNT", 1, path.c_str()) != 0;
    c.movbe = GetPrivateProfileIntW(L"UltraFX", L"MOVBE", 1, path.c_str()) != 0;
    c.cpuid = GetPrivateProfileIntW(L"UltraFX", L"CPUID", 1, path.c_str()) != 0;
    c.log = GetPrivateProfileIntW(L"UltraFX", L"Log", 1, path.c_str()) != 0;
    c.hotPatch = GetPrivateProfileIntW(L"UltraFX", L"HotPatch", 1, path.c_str()) != 0;
    c.nativeFma = GetPrivateProfileIntW(L"UltraFX", L"NativeFma", 1, path.c_str()) != 0;
    c.relocateShort = GetPrivateProfileIntW(L"UltraFX", L"RelocateShort", 1, path.c_str()) != 0;
    c.eager = GetPrivateProfileIntW(L"UltraFX", L"Eager", 1, path.c_str()) != 0;
    c.audioProtect = GetPrivateProfileIntW(L"UltraFX", L"AudioProtect", 1, path.c_str()) != 0;

    std::vector<wchar_t> secBuf(16384, L'\0');
    const DWORD secLen = GetPrivateProfileSectionW(L"ExcludeDLLs", secBuf.data(), static_cast<DWORD>(secBuf.size()), path.c_str());
    if (secLen > 0) {
        c.excludeDlls.clear();
        const wchar_t* p = secBuf.data();
        while (*p != L'\0') {
            std::wstring entry(p);
            p += entry.size() + 1;
            const size_t eq = entry.find(L'=');
            std::wstring key = (eq == std::wstring::npos) ? entry : entry.substr(0, eq);
            std::wstring val = (eq == std::wstring::npos) ? L"1" : entry.substr(eq + 1);
            auto trim = [](std::wstring& s) {
                while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back();
                size_t i = 0;
                while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i;
                if (i > 0) s.erase(0, i);
            };
            trim(key);
            trim(val);
            if (!key.empty() && val != L"0") {
                c.excludeDlls.push_back(WideToUtf8(key));
            }
        }
    }
    return c;
}

}  // namespace ufr
