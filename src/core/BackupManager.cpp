#include "core/BackupManager.hpp"

#include <windows.h>

#include <nlohmann/json.hpp>

#include "core/Common.hpp"
#include "core/Sha256.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace ufr {

const char* FileStateLabel(FileState s) {
    switch (s) {
        case FileState::NotTracked: return "Original (sem backup)";
        case FileState::Original: return "Original";
        case FileState::Patched: return "Patcheado";
        case FileState::UpdateDetected: return "ATUALIZAÇÃO DETECTADA";
        case FileState::Missing: return "Ausente";
    }
    return "?";
}

unsigned long CopyFileOverwrite(const std::filesystem::path& from, const std::filesystem::path& to) {
    const DWORD attrs = GetFileAttributesW(to.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(to.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    if (!CopyFileW(from.c_str(), to.c_str(), FALSE)) return GetLastError();
    return 0;
}

BackupManager::BackupManager(std::filesystem::path gameDir) : gameDir_(std::move(gameDir)) {}

std::filesystem::path BackupManager::Absolute(const std::string& relativePath) const {
    return gameDir_ / std::filesystem::path(Utf8ToWide(relativePath)).make_preferred();
}

bool BackupManager::Load(std::string& error) {
    entries_.clear();
    runtimeFiles_.clear();
    std::error_code ec;
    if (!std::filesystem::exists(ManifestPath(), ec)) return true;

    std::ifstream in(ManifestPath(), std::ios::binary);
    if (!in) {
        error = "não foi possível abrir " + PathToUtf8(ManifestPath());
        return false;
    }
    try {
        const nlohmann::json j = nlohmann::json::parse(in);
        for (const auto& f : j.value("files", nlohmann::json::array())) {
            ManifestEntry e;
            e.name = f.value("name", "");
            e.relativePath = f.value("relative_path", "");
            e.backupPath = f.value("backup_path", "");
            e.sha256Original = f.value("sha256_original", "");
            e.sha256Patched = f.value("sha256_patched", "");
            e.timestamp = f.value("timestamp", "");
            if (!e.relativePath.empty()) entries_.push_back(std::move(e));
        }
        for (const auto& r : j.value("runtime_files", nlohmann::json::array()))
            if (r.is_string()) runtimeFiles_.push_back(r.get<std::string>());
    } catch (const std::exception& ex) {
        error = std::string("manifesto corrompido: ") + ex.what();
        entries_.clear();
        runtimeFiles_.clear();
        return false;
    }
    return true;
}

bool BackupManager::Save(std::string& error) const {
    std::error_code ec;
    std::filesystem::create_directories(BackupDir(), ec);
    if (ec) {
        error = "não foi possível criar " + PathToUtf8(BackupDir()) + ": " + ec.message();
        return false;
    }
    nlohmann::json j;
    j["tool"] = std::string(kAppName) + " v" + kAppVersion;
    j["format_version"] = 1;
    j["updated"] = UtcTimestamp();
    j["files"] = nlohmann::json::array();
    for (const auto& e : entries_) {
        j["files"].push_back({{"name", e.name},
                              {"relative_path", e.relativePath},
                              {"backup_path", e.backupPath},
                              {"sha256_original", e.sha256Original},
                              {"sha256_patched", e.sha256Patched},
                              {"timestamp", e.timestamp}});
    }
    j["runtime_files"] = runtimeFiles_;

    const auto tmp = ManifestPath().wstring() + L".tmp";
    {
        std::ofstream out(std::filesystem::path(tmp), std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "não foi possível gravar o manifesto (" + DescribeFileError(GetLastError()) + ")";
            return false;
        }
        out << j.dump(2);
        if (!out.good()) {
            error = "erro ao gravar o manifesto";
            return false;
        }
    }
    if (!MoveFileExW(tmp.c_str(), ManifestPath().c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "não foi possível substituir o manifesto: " + DescribeFileError(GetLastError());
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

const ManifestEntry* BackupManager::Find(const std::string& relativePath) const {
    for (const auto& e : entries_)
        if (IEquals(e.relativePath, relativePath)) return &e;
    return nullptr;
}

ManifestEntry* BackupManager::FindMutable(const std::string& relativePath) {
    return const_cast<ManifestEntry*>(std::as_const(*this).Find(relativePath));
}

FileState BackupManager::GetState(const std::string& relativePath, const std::string& currentSha) const {
    const ManifestEntry* e = Find(relativePath);
    if (!e) return FileState::NotTracked;
    if (currentSha.empty()) return FileState::Missing;
    if (!e->sha256Patched.empty() && currentSha == e->sha256Patched) return FileState::Patched;
    if (currentSha == e->sha256Original) return FileState::Original;
    return FileState::UpdateDetected;
}

bool BackupManager::HasValidBackup() const {
    std::error_code ec;
    for (const auto& e : entries_)
        if (!e.backupPath.empty() && std::filesystem::exists(Absolute(e.backupPath), ec)) return true;
    return false;
}

bool BackupManager::BackupFile(const std::filesystem::path& file, const std::string& currentSha, std::string& error) {
    const std::string rel = RelativeKey(gameDir_, file);
    const std::string backup_rel = PathToUtf8(std::filesystem::path(kBackupFolder).generic_wstring()) + "/" + rel +
                                   PathToUtf8(std::filesystem::path(kBackupExtension).wstring());
    const auto backup_abs = Absolute(backup_rel);

    ManifestEntry* existing = FindMutable(rel);
    if (existing) {
        const FileState st = GetState(rel, currentSha);
        if (st == FileState::Patched) return true;  // já está patcheado: o backup original é mantido
        if (st == FileState::Original) {
            std::string hash_err;
            auto backup_hash = Sha256::HashFile(Absolute(existing->backupPath), &hash_err);
            if (backup_hash && *backup_hash == existing->sha256Original) return true;  // backup íntegro
        }
        // UpdateDetected ou backup danificado: o arquivo atual vira o novo original.
    }

    std::error_code ec;
    std::filesystem::create_directories(backup_abs.parent_path(), ec);
    if (ec) {
        error = "não foi possível criar a pasta de backup: " + ec.message();
        return false;
    }
    if (const DWORD code = CopyFileOverwrite(file, backup_abs)) {
        error = "falha ao copiar para " + backup_rel + ": " + DescribeFileError(code);
        return false;
    }
    std::string hash_err;
    const auto copy_hash = Sha256::HashFile(backup_abs, &hash_err);
    if (!copy_hash || *copy_hash != currentSha) {
        error = "verificação do backup falhou (hash diferente do original) " + hash_err;
        DeleteFileW(backup_abs.c_str());
        return false;
    }

    ManifestEntry entry;
    entry.name = PathToUtf8(file.filename());
    entry.relativePath = rel;
    entry.backupPath = backup_rel;
    entry.sha256Original = currentSha;
    entry.timestamp = UtcTimestamp();
    if (existing)
        *existing = entry;
    else
        entries_.push_back(entry);
    return true;
}

void BackupManager::SetPatched(const std::string& relativePath, const std::string& patchedSha) {
    if (ManifestEntry* e = FindMutable(relativePath)) {
        e->sha256Patched = patchedSha;
        e->timestamp = UtcTimestamp();
    }
}

void BackupManager::AddRuntimeFile(const std::string& relativePath) {
    for (const auto& r : runtimeFiles_)
        if (IEquals(r, relativePath)) return;
    runtimeFiles_.push_back(relativePath);
}

BackupManager::RestoreReport BackupManager::RestoreOriginal(const LogFn& log) {
    RestoreReport report;
    std::vector<ManifestEntry> remaining;

    for (const auto& e : entries_) {
        const auto target = Absolute(e.relativePath);
        const auto backup = Absolute(e.backupPath);
        std::string err;

        const auto backup_hash = Sha256::HashFile(backup, &err);
        if (!backup_hash) {
            log(true, e.relativePath + ": backup ilegível (" + err + ") — arquivo NÃO restaurado");
            report.failed++;
            remaining.push_back(e);
            continue;
        }
        if (*backup_hash != e.sha256Original) {
            log(true, e.relativePath + ": backup corrompido (SHA-256 " + backup_hash->substr(0, 16) + "... != " +
                          e.sha256Original.substr(0, 16) + "...) — arquivo NÃO restaurado");
            report.failed++;
            remaining.push_back(e);
            continue;
        }

        const auto current_hash = Sha256::HashFile(target, nullptr);
        if (current_hash && *current_hash == e.sha256Original) {
            log(false, e.relativePath + ": já está original");
            report.alreadyOriginal++;
            continue;
        }
        if (current_hash && *current_hash != e.sha256Patched) {
            log(true, e.relativePath + ": AVISO — o arquivo atual não é o patcheado pelo UFR (atualização do jogo?). "
                                       "Restaurando o backup mesmo assim.");
        }
        if (const DWORD code = CopyFileOverwrite(backup, target)) {
            log(true, e.relativePath + ": falha ao restaurar — " + DescribeFileError(code));
            report.failed++;
            remaining.push_back(e);
            continue;
        }
        const auto restored_hash = Sha256::HashFile(target, nullptr);
        if (!restored_hash || *restored_hash != e.sha256Original) {
            log(true, e.relativePath + ": hash após restauração não confere!");
            report.failed++;
            remaining.push_back(e);
            continue;
        }
        log(false, e.relativePath + ": restaurado (SHA-256 " + e.sha256Original.substr(0, 16) + "...)");
        report.restored++;
    }

    // Remove ufr_runtime.dll / ufr_config.ini / logs instalados pelo patch.
    std::vector<std::string> runtime_left;
    for (const auto& r : runtimeFiles_) {
        const auto p = Absolute(r);
        std::error_code ec;
        if (!std::filesystem::exists(p, ec)) continue;
        if (!DeleteFileW(p.c_str())) {
            log(true, r + ": não foi possível remover — " + DescribeFileError(GetLastError()));
            runtime_left.push_back(r);
            report.failed++;
        } else {
            log(false, r + ": removido");
        }
    }

    entries_ = std::move(remaining);
    runtimeFiles_ = std::move(runtime_left);
    report.ok = report.failed == 0;

    std::string err;
    if (report.ok) {
        std::error_code ec;
        std::filesystem::remove_all(BackupDir(), ec);
        if (ec)
            log(true, "Não foi possível apagar " + PathToUtf8(BackupDir()) + ": " + ec.message());
        else
            log(false, "Pasta _UFR_Backup removida — jogo no estado original.");
    } else if (!Save(err)) {
        log(true, "Falha ao atualizar o manifesto: " + err);
    }
    return report;
}

}  // namespace ufr
