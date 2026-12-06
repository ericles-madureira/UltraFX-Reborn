#pragma once
// Backups .ufrbak + manifesto de integridade (_UFR_Backup/ufr_manifest.json).

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace ufr {

enum class FileState {
    NotTracked,      // fora do manifesto (nunca modificado pelo UFR)
    Original,        // hash == sha256_original
    Patched,         // hash == sha256_patched
    UpdateDetected,  // não bate com nenhum dos dois: o jogo foi atualizado
    Missing,         // listado no manifesto mas não existe mais
};

const char* FileStateLabel(FileState s);

struct ManifestEntry {
    std::string name;            // nome do arquivo
    std::string relativePath;    // relativo à pasta do jogo (com '/')
    std::string backupPath;      // relativo à pasta do jogo (com '/')
    std::string sha256Original;
    std::string sha256Patched;   // vazio = ainda não patcheado
    std::string timestamp;       // UTC ISO-8601 da última alteração
};

class BackupManager {
public:
    static constexpr const wchar_t* kBackupFolder = L"_UFR_Backup";
    static constexpr const wchar_t* kManifestName = L"ufr_manifest.json";
    static constexpr const wchar_t* kBackupExtension = L".ufrbak";

    explicit BackupManager(std::filesystem::path gameDir);

    const std::filesystem::path& GameDir() const { return gameDir_; }
    std::filesystem::path BackupDir() const { return gameDir_ / kBackupFolder; }
    std::filesystem::path ManifestPath() const { return BackupDir() / kManifestName; }

    // Carrega o manifesto (ausente = vazio, não é erro).
    bool Load(std::string& error);
    // Grava de forma atômica (arquivo temporário + MoveFileEx).
    bool Save(std::string& error) const;

    const std::vector<ManifestEntry>& Entries() const { return entries_; }
    const std::vector<std::string>& RuntimeFiles() const { return runtimeFiles_; }
    const ManifestEntry* Find(const std::string& relativePath) const;

    FileState GetState(const std::string& relativePath, const std::string& currentSha) const;

    // Existe pelo menos um backup listado e presente em disco?
    bool HasValidBackup() const;

    // Cria/atualiza o .ufrbak de um arquivo ANTES de modificá-lo. currentSha = hash atual do arquivo.
    // Se o arquivo já está patcheado (estado Patched) não faz nada. Se o jogo foi atualizado,
    // substitui o backup pelo novo original.
    bool BackupFile(const std::filesystem::path& file, const std::string& currentSha, std::string& error);

    void SetPatched(const std::string& relativePath, const std::string& patchedSha);
    void AddRuntimeFile(const std::string& relativePath);

    struct RestoreReport {
        int restored = 0;
        int alreadyOriginal = 0;
        int failed = 0;
        bool ok = false;
    };
    using LogFn = std::function<void(bool isError, const std::string&)>;

    // Verifica os .ufrbak contra sha256_original, sobrescreve os arquivos modificados, remove
    // ufr_runtime.dll / ufr_config.ini e, se tudo der certo, apaga a pasta _UFR_Backup.
    RestoreReport RestoreOriginal(const LogFn& log);

private:
    ManifestEntry* FindMutable(const std::string& relativePath);
    std::filesystem::path Absolute(const std::string& relativePath) const;

    std::filesystem::path gameDir_;
    std::vector<ManifestEntry> entries_;
    std::vector<std::string> runtimeFiles_;
};

// Copia um arquivo garantindo que o destino não esteja somente-leitura. Retorna código Win32 (0 = OK).
unsigned long CopyFileOverwrite(const std::filesystem::path& from, const std::filesystem::path& to);

}  // namespace ufr
