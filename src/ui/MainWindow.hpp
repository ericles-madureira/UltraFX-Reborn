#pragma once
// Janela principal (Dear ImGui): diagnóstico, arquivos detectados, seleção/ações e console de logs.

#include <windows.h>

#include <atomic>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/BackupManager.hpp"
#include "core/CpuDetector.hpp"
#include "core/PeScanner.hpp"
#include "emulation/Patcher.hpp"
#include "ui/Theme.hpp"

namespace ufr::ui {

class MainWindow {
public:
    MainWindow(HWND hwnd, Fonts fonts);
    ~MainWindow();

    void Render();
    bool WantsExit() const { return wantsExit_; }
    // Seleciona um .exe (botão, linha de comando ou arrastar-e-soltar) e inicia a varredura.
    void OpenTarget(const std::filesystem::path& exe);

private:
    // ---- painéis ----
    void DrawHeader();
    void DrawTargetBar();
    void DrawDiagnosticsPanel(float height);
    void DrawFilesPanel(float height);
    void DrawActionsPanel(float height);
    void DrawConsole(float height);
    void DrawModals();

    // ---- ações ----
    void BrowseForExe();
    void StartScan(const std::filesystem::path& exe);
    void StartApplyPatch();
    void StartRestore();
    void RefreshManifestState();
    void RelaunchAsAdmin();
    void AutoSelectMissing();

    // Executa 'job' numa thread de trabalho; a UI fica bloqueada para novas ações enquanto isso.
    void RunJob(const char* name, std::function<void()> job);
    // Agenda código para rodar na thread da UI (no início do próximo frame).
    void Post(std::function<void()> fn);
    void DrainPosted();
    void ShowError(std::string title, std::string text);

    bool CpuSupports(InstrGroup g) const;
    bool IsModuleExcluded(const TargetModule& m) const;
    bool Busy() const { return busy_.load(); }

    HWND hwnd_;
    Fonts fonts_;
    CpuCapabilities cpu_;
    bool elevated_ = false;
    bool wantsExit_ = false;

    // Alvo / resultado da varredura (somente thread da UI).
    std::filesystem::path exePath_;
    ScanResult scan_;
    bool hasScan_ = false;
    std::vector<char> selected_;          // checkbox por módulo
    std::vector<FileState> states_;       // estado no manifesto por módulo
    bool hasBackup_ = false;
    bool updateDetected_ = false;
    bool emulate_[kGroupCount] = {true, true, true, true, true, true, true};
    bool emulateCpuid_ = true;
    bool audioProtect_ = true;
    std::vector<std::string> excludeDlls_ = PatchConfig::DefaultExcludeDlls();
    bool showAllModules_ = false;

    // Trabalho em segundo plano.
    std::thread worker_;
    std::atomic<bool> busy_{false};
    std::atomic<bool> cancel_{false};
    std::string jobName_;
    std::mutex progressMutex_;
    float progress_ = 0.0f;
    std::string progressText_;

    std::mutex postMutex_;
    std::vector<std::function<void()>> posted_;

    // Console.
    size_t lastLogCount_ = 0;
    bool autoScroll_ = true;

    // Modal de erro.
    bool openModal_ = false;
    std::string modalTitle_;
    std::string modalText_;
};

}  // namespace ufr::ui
