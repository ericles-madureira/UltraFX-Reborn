#include "core/PeScanner.hpp"

#include <Zydis/Zydis.h>

#include "core/Common.hpp"
#include "core/Logger.hpp"
#include "core/PeImage.hpp"
#include "core/Sha256.hpp"

#include <algorithm>
#include <mutex>
#include <thread>

namespace ufr {

const char* GroupName(InstrGroup g) {
    switch (g) {
        case InstrGroup::AVX2: return "AVX2";
        case InstrGroup::F16C: return "F16C";
        case InstrGroup::FMA: return "FMA";
        case InstrGroup::BMI1: return "BMI1";
        case InstrGroup::BMI2: return "BMI2";
        case InstrGroup::LZCNT: return "LZCNT";
        case InstrGroup::MOVBE: return "MOVBE";
    }
    return "?";
}

namespace {

constexpr const wchar_t* kBackupFolder = L"_UFR_Backup";

int ClassifyIsa(ZydisISASet isa) {
    switch (isa) {
        case ZYDIS_ISA_SET_AVX2:
        case ZYDIS_ISA_SET_AVX2GATHER: return static_cast<int>(InstrGroup::AVX2);
        case ZYDIS_ISA_SET_F16C: return static_cast<int>(InstrGroup::F16C);
        case ZYDIS_ISA_SET_FMA: return static_cast<int>(InstrGroup::FMA);
        case ZYDIS_ISA_SET_BMI1:
        case ZYDIS_ISA_SET_POPCNT: return static_cast<int>(InstrGroup::BMI1);
        case ZYDIS_ISA_SET_BMI2: return static_cast<int>(InstrGroup::BMI2);
        case ZYDIS_ISA_SET_LZCNT: return static_cast<int>(InstrGroup::LZCNT);
        case ZYDIS_ISA_SET_MOVBE: return static_cast<int>(InstrGroup::MOVBE);
        default: return -1;
    }
}

bool IsUnder(const std::filesystem::path& path, const std::filesystem::path& dir) {
    const auto p = path.lexically_normal().wstring();
    const auto d = dir.lexically_normal().wstring();
    if (p.size() < d.size()) return false;
    return CompareStringOrdinal(p.c_str(), static_cast<int>(d.size()), d.c_str(), static_cast<int>(d.size()), TRUE) == CSTR_EQUAL;
}

}  // namespace

bool PeScanner::IsSystemDll(const std::filesystem::path& file) {
    const std::string name = ToLowerAscii(WideToUtf8(file.filename().wstring()));
    static const char* prefixes[] = {"api-ms-win-", "ext-ms-", "vcruntime", "msvcp", "msvcr", "concrt", "vccorlib",
                                     "mfc", "ucrtbase", "d3dcompiler_", "d3dx", "xinput", "xaudio", "x3daudio",
                                     "steam_api", "ufr_runtime"};
    for (const char* p : prefixes)
        if (name.rfind(p, 0) == 0) return true;
    static const char* exact[] = {"kernel32.dll", "kernelbase.dll", "ntdll.dll",    "user32.dll",   "gdi32.dll",
                                  "advapi32.dll", "ole32.dll",      "oleaut32.dll", "shell32.dll",  "shlwapi.dll",
                                  "ws2_32.dll",   "winmm.dll",      "version.dll",  "dbghelp.dll",  "dbgcore.dll",
                                  "setupapi.dll", "bcrypt.dll",     "crypt32.dll",  "comctl32.dll", "comdlg32.dll",
                                  "uxtheme.dll",  "dwmapi.dll",     "d3d9.dll",     "d3d11.dll",    "d3d12.dll",
                                  "dxgi.dll",     "dinput8.dll",    "imm32.dll",    "hid.dll",      "winhttp.dll",
                                  "wininet.dll",  "iphlpapi.dll",   "secur32.dll",  "psapi.dll",    "opengl32.dll",
                                  "vulkan-1.dll", "dxcore.dll",     "msvcrt.dll"};
    for (const char* e : exact)
        if (name == e) return true;

    // Qualquer coisa dentro de %WINDIR% é do sistema.
    wchar_t windir[MAX_PATH] = {};
    const UINT len = GetWindowsDirectoryW(windir, MAX_PATH);
    if (len > 0 && len < MAX_PATH && IsUnder(file, std::filesystem::path(windir))) return true;
    return false;
}

bool PeScanner::MatchWildcardAscii(std::string_view pattern, std::string_view text) {
    auto lower = [](unsigned char c) -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
    };
    size_t p = 0, t = 0;
    size_t star = std::string_view::npos;
    size_t match = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || lower(static_cast<unsigned char>(pattern[p])) == lower(static_cast<unsigned char>(text[t])))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            match = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++match;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

const std::vector<std::string>& PeScanner::DefaultAudioExcludePatterns() {
    static const std::vector<std::string> kPatterns = {
        "MediaDecoders.WindowsDesktop.dll",
        "audioses.dll",
        "mmdevapi.dll",
        "XAudio2_*.dll",
        "dsound.dll",
        "winmm.dll",
        "AkSoundEngine*.dll",
        "fmod*.dll",
    };
    return kPatterns;
}

const std::vector<std::string>& PeScanner::DefaultSignatureExcludePatterns() {
    static const std::vector<std::string> kPatterns = {
        "nvngx_dlss*.dll",
        "sl.*.dll",
        "amd_fidelityfx_*.dll",
        "D3D12Core.dll",
        "d3d12SDKLayers.dll",
    };
    return kPatterns;
}

bool PeScanner::IsAudioMediaDll(const std::filesystem::path& file) {
    return IsExcludedByList(file, DefaultAudioExcludePatterns());
}

bool PeScanner::IsSignatureSensitiveDll(const std::filesystem::path& file) {
    return IsExcludedByList(file, DefaultSignatureExcludePatterns());
}

bool PeScanner::IsDefaultExcludedDll(const std::filesystem::path& file) {
    return IsAudioMediaDll(file) || IsSignatureSensitiveDll(file);
}

bool PeScanner::IsExcludedByList(const std::filesystem::path& file, const std::vector<std::string>& excludePatterns) {
    const std::string name = WideToUtf8(file.filename().wstring());
    for (const auto& pat : excludePatterns) {
        if (!pat.empty() && MatchWildcardAscii(pat, name)) return true;
    }
    return false;
}

bool PeScanner::CheckPe64(const std::filesystem::path& file, std::string& error) {
    MappedFile mf;
    if (!mf.Open(file, error)) return false;
    PeView pe;
    if (!ParsePe(mf.Data(), mf.Size(), pe, error)) return false;
    if (pe.arch == PeArch::X86) {
        error = "binário 32-bit (PE32) não suportado — o UltraFX Reborn trabalha apenas com executáveis x64 (PE32+)";
        return false;
    }
    if (pe.arch != PeArch::X64) {
        error = "arquitetura não suportada (somente AMD64/x64)";
        return false;
    }
    return true;
}

std::vector<std::filesystem::path> PeScanner::FindLocalDlls(const std::filesystem::path& gameDir,
                                                            std::vector<std::string>* warnings) {
    std::vector<std::filesystem::path> dlls;
    std::error_code ec;
    const auto backup_dir = gameDir / kBackupFolder;
    auto it = std::filesystem::recursive_directory_iterator(
        gameDir, std::filesystem::directory_options::skip_permission_denied, ec);
    if (ec) {
        if (warnings) warnings->push_back("Não foi possível listar a pasta: " + ec.message());
        return dlls;
    }
    for (auto end = std::filesystem::recursive_directory_iterator(); it != end; it.increment(ec)) {
        if (ec) {
            if (warnings) warnings->push_back("Erro ao percorrer subpastas: " + ec.message());
            ec.clear();
            continue;
        }
        const auto& entry = *it;
        if (entry.is_directory(ec)) {
            if (IsUnder(entry.path(), backup_dir)) it.disable_recursion_pending();
            // Evita loops por junctions/links simbólicos.
            if (entry.is_symlink(ec)) it.disable_recursion_pending();
            continue;
        }
        if (!entry.is_regular_file(ec)) continue;
        const auto ext = ToLowerAscii(WideToUtf8(entry.path().extension().wstring()));
        if (ext != ".dll") continue;
        if (IsSystemDll(entry.path())) continue;
        dlls.push_back(entry.path());
    }
    std::sort(dlls.begin(), dlls.end());
    return dlls;
}

bool PeScanner::ScanModule(TargetModule& module, const std::atomic<bool>* cancel, std::atomic<uint64_t>* bytesProgress) {
    module.counts = {};
    for (auto& v : module.rvas) v.clear();
    module.cpuidRvas.clear();
    module.signatureSensitive = IsSignatureSensitiveDll(module.path);
    module.audioMediaSensitive = IsAudioMediaDll(module.path);
    module.scanned = false;
    module.error.clear();

    MappedFile mf;
    std::string err;
    if (!mf.Open(module.path, err)) {
        module.error = err;
        return false;
    }
    module.fileSize = mf.Size();

    PeView pe;
    if (!ParsePe(mf.Data(), mf.Size(), pe, err)) {
        module.error = err;
        return false;
    }
    if (pe.arch == PeArch::X86) {
        module.error = "PE32 (32-bit) — ignorado; apenas binários x64 são suportados";
        return false;
    }
    if (pe.arch != PeArch::X64) {
        module.error = "arquitetura não x64 — ignorado";
        return false;
    }

    if (auto hash = Sha256::HashBuffer(mf.Data(), mf.Size(), &err)) {
        module.sha256 = *hash;
    } else {
        module.error = "SHA-256: " + err;
        return false;
    }

    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        module.error = "falha ao inicializar o Zydis";
        return false;
    }

    for (uint16_t s = 0; s < pe.sectionCount; ++s) {
        const IMAGE_SECTION_HEADER& sec = pe.sections[s];
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        if (sec.PointerToRawData >= mf.Size() || sec.SizeOfRawData == 0) continue;
        size_t len = std::min<size_t>(sec.SizeOfRawData, mf.Size() - sec.PointerToRawData);
        if (sec.Misc.VirtualSize != 0) len = std::min<size_t>(len, sec.Misc.VirtualSize);
        const uint8_t* base = mf.Data() + sec.PointerToRawData;

        // Varredura linear: instruções inválidas (dados no meio do código) avançam 1 byte.
        ZydisDecoderContext ctx;
        ZydisDecodedInstruction ins;
        size_t off = 0, last_report = 0;
        while (off < len) {
            if (off - last_report >= 0x10000) {
                if (cancel && cancel->load(std::memory_order_relaxed)) {
                    module.error = "cancelado";
                    return false;
                }
                if (bytesProgress) bytesProgress->fetch_add(off - last_report, std::memory_order_relaxed);
                last_report = off;
            }
            if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, &ctx, base + off, len - off, &ins))) {
                const int g = ClassifyIsa(ins.meta.isa_set);
                if (g >= 0) {
                    module.counts[g]++;
                    module.rvas[g].push_back(sec.VirtualAddress + static_cast<uint32_t>(off));
                }
                if (ins.mnemonic == ZYDIS_MNEMONIC_CPUID) {
                    module.cpuidRvas.push_back(sec.VirtualAddress + static_cast<uint32_t>(off));
                }
                off += ins.length;
            } else {
                ++off;
            }
        }
        if (bytesProgress) bytesProgress->fetch_add(len - last_report, std::memory_order_relaxed);
        module.bytesDecoded += len;
    }
    module.scanned = true;
    return true;
}

ScanResult PeScanner::ScanGame(const std::filesystem::path& exePath, const ProgressFn& progress,
                               const std::atomic<bool>* cancel) {
    ScanResult result;
    result.exePath = exePath;
    result.gameDir = exePath.parent_path();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(exePath, ec)) {
        result.error = "Arquivo não encontrado: " + PathToUtf8(exePath);
        return result;
    }
    std::string err;
    if (!CheckPe64(exePath, err)) {
        result.error = PathToUtf8(exePath.filename()) + ": " + err;
        return result;
    }

    if (progress) progress(0.0f, "Procurando DLLs locais...");
    std::vector<std::filesystem::path> files{exePath};
    for (auto& dll : FindLocalDlls(result.gameDir, &result.warnings)) files.push_back(dll);

    result.modules.resize(files.size());
    uint64_t total_bytes = 0;
    for (size_t i = 0; i < files.size(); ++i) {
        auto& m = result.modules[i];
        m.path = files[i];
        m.relativePath = RelativeKey(result.gameDir, files[i]);
        m.isMainExe = (i == 0);
        total_bytes += std::filesystem::file_size(files[i], ec);
    }

    // Varredura paralela: um decoder Zydis por thread.
    std::atomic<size_t> next{0};
    std::atomic<size_t> done{0};
    std::atomic<uint64_t> bytes{0};
    std::mutex progress_mutex;
    const unsigned workers = std::max(1u, std::min<unsigned>(std::thread::hardware_concurrency(), static_cast<unsigned>(files.size())));
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < workers; ++w) {
        pool.emplace_back([&] {
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= result.modules.size()) break;
                if (cancel && cancel->load()) break;
                ScanModule(result.modules[i], cancel, &bytes);
                const size_t d = done.fetch_add(1) + 1;
                if (progress) {
                    std::lock_guard lock(progress_mutex);
                    const float f = total_bytes ? std::min(1.0f, static_cast<float>(bytes.load()) / static_cast<float>(total_bytes)) : 1.0f;
                    progress(f, std::to_string(d) + "/" + std::to_string(files.size()) + " " + result.modules[i].relativePath);
                }
            }
        });
    }
    for (auto& t : pool) t.join();

    if (cancel && cancel->load()) {
        result.error = "Varredura cancelada.";
        return result;
    }
    if (!result.modules[0].scanned) {
        result.error = "Falha ao analisar o executável principal: " + result.modules[0].error;
        return result;
    }
    for (const auto& m : result.modules) {
        for (int g = 0; g < kGroupCount; ++g) (m.isMainExe ? result.exeTotals : result.dllTotals)[g] += m.counts[g];
        if (!m.scanned && !m.error.empty()) result.warnings.push_back(m.relativePath + ": " + m.error);
    }
    result.ok = true;
    if (progress) progress(1.0f, "Concluído");
    return result;
}

}  // namespace ufr
