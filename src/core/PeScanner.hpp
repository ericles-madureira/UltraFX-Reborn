#pragma once
// Varredura de .exe + .dll locais com Zydis, contando instruções AVX2 / F16C / FMA3.

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ufr {

enum class InstrGroup : int { AVX2 = 0, F16C = 1, FMA = 2, BMI1 = 3, BMI2 = 4, LZCNT = 5, MOVBE = 6 };
constexpr int kGroupCount = 7;
const char* GroupName(InstrGroup g);

struct TargetModule {
    std::filesystem::path path;      // caminho absoluto
    std::string relativePath;        // relativo à pasta do jogo, com '/'
    bool isMainExe = false;
    bool signatureSensitive = false;
    bool audioMediaSensitive = false;
    uint64_t fileSize = 0;
    std::string sha256;
    std::array<uint64_t, kGroupCount> counts{};             // por InstrGroup
    std::array<std::vector<uint32_t>, kGroupCount> rvas{};  // RVA exata de cada instrução
    std::vector<uint32_t> cpuidRvas;
    uint64_t bytesDecoded = 0;
    bool scanned = false;
    std::string error;  // vazio se OK

    uint64_t Total() const {
        uint64_t t = 0;
        for (uint64_t c : counts) t += c;
        return t;
    }
    uint64_t Count(InstrGroup g) const { return counts[static_cast<int>(g)]; }
};

struct ScanResult {
    bool ok = false;
    std::string error;
    std::filesystem::path exePath;
    std::filesystem::path gameDir;
    std::vector<TargetModule> modules;  // [0] = .exe principal, depois as .dll
    std::array<uint64_t, kGroupCount> exeTotals{};
    std::array<uint64_t, kGroupCount> dllTotals{};
    std::vector<std::string> warnings;
};

class PeScanner {
public:
    // progress: (0..1, texto). cancel pode ser nullptr.
    using ProgressFn = std::function<void(float, const std::string&)>;

    static ScanResult ScanGame(const std::filesystem::path& exePath, const ProgressFn& progress,
                               const std::atomic<bool>* cancel);

    // Decodifica as seções executáveis de um módulo (preenche counts/rvas/sha256).
    static bool ScanModule(TargetModule& module, const std::atomic<bool>* cancel,
                           std::atomic<uint64_t>* bytesProgress = nullptr);

    // Busca recursiva de .dll locais (ignora DLLs de sistema/redistribuíveis e a pasta de backup).
    static std::vector<std::filesystem::path> FindLocalDlls(const std::filesystem::path& gameDir,
                                                            std::vector<std::string>* warnings = nullptr);
    static bool IsSystemDll(const std::filesystem::path& file);
    static bool IsAudioMediaDll(const std::filesystem::path& file);
    static bool IsSignatureSensitiveDll(const std::filesystem::path& file);
    static bool IsDefaultExcludedDll(const std::filesystem::path& file);
    static bool IsExcludedByList(const std::filesystem::path& file, const std::vector<std::string>& excludePatterns);
    static bool MatchWildcardAscii(std::string_view pattern, std::string_view text);
    static const std::vector<std::string>& DefaultAudioExcludePatterns();
    static const std::vector<std::string>& DefaultSignatureExcludePatterns();

    // Verificação rápida: PE32+ x64? (mensagem amigável em 'error' se não)
    static bool CheckPe64(const std::filesystem::path& file, std::string& error);
};

}  // namespace ufr
