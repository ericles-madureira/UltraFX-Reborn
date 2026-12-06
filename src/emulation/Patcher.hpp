#pragma once
// Alvo B — Patcher PE: adiciona a importação de ufr_runtime.dll (nova seção ".ufr") ao .exe/.dll
// para que o loader do Windows carregue o emulador VEH antes do código do jogo executar.

#include <filesystem>
#include <string>
#include <vector>

namespace ufr {

struct PatchConfig {
    bool avx2 = true;
    bool f16c = true;
    bool fma = true;
    bool bmi1 = true;
    bool bmi2 = true;
    bool lzcnt = true;
    bool movbe = true;
    bool cpuid = true;
    bool log = true;  // ufr_runtime.log com estatísticas/instruções não suportadas
    bool hotPatch = true;   // v2.4: JMP para stubs em vez de uma exceção por execução
    bool nativeFma = true;  // v2.4: FMA empacotado como mul+add AVX1
    bool relocateShort = true;  // v2.4: hot-patch também de instruções < 5 bytes (realoca a vizinha)
    bool eager = true;          // v2.6: instala os stubs de todo o .exe/DLLs ao carregar (sem exceção nem corrida)
    bool audioProtect = true;   // v2.7: protege threads de áudio MMCSS / alta prioridade sem yield/locks
    std::vector<std::string> excludeDlls = DefaultExcludeDlls();

    static std::vector<std::string> DefaultExcludeDlls();
};

enum class PatchResult { Patched, AlreadyPatched, Failed };

class Patcher {
public:
    static constexpr const char* kRuntimeDllName = "ufr_runtime.dll";
    static constexpr const char* kRuntimeImportName = "UfrInit";
    static constexpr const char* kConfigName = "ufr_config.ini";
    static constexpr const char* kSectionName = ".ufr";

    // Modifica o arquivo no lugar (escrita em arquivo temporário + substituição atômica).
    // 'message' recebe detalhes (inclusive avisos como remoção da assinatura digital).
    static PatchResult AddRuntimeImport(const std::filesystem::path& file, std::string& message);

    // Substitui CPUID (0F A2 -> CE A2), LZCNT (F3 [REX] 0F BD) e TZCNT (F3 [REX] 0F BC) -> CE ... por
    // traps #UD. 'bitScanRvas' pode conter RVAs de qualquer instrução: só as sequências exatas são alteradas,
    // e só após confirmar (via .pdata) que a RVA é início de instrução.
    static bool ApplyTrapPatches(const std::filesystem::path& file, const std::vector<uint32_t>& cpuidRvas,
                                 const std::vector<uint32_t>& bitScanRvas, size_t& patchedCpuid, size_t& patchedLzcnt,
                                 std::string& message);

    // true se já possui a seção .ufr ou importa ufr_runtime.dll.
    static bool IsPatched(const std::filesystem::path& file);

    static bool InstallRuntime(const std::filesystem::path& runtimeSource, const std::filesystem::path& destDir,
                               std::string& error);
    static bool WriteConfig(const std::filesystem::path& destDir, const PatchConfig& config, std::string& error);
    static PatchConfig ReadConfig(const std::filesystem::path& dir);
};

}  // namespace ufr
