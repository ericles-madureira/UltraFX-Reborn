#include "ui/MainWindow.hpp"

#include <shellapi.h>
#include <shobjidl.h>

#include <imgui.h>

#include "core/Common.hpp"
#include "core/Logger.hpp"
#include "core/Sha256.hpp"
#include "emulation/Patcher.hpp"

#include <algorithm>
#include <cstdio>
#include <set>

namespace ufr::ui {
namespace {

constexpr InstrGroup kGroups[kGroupCount] = {InstrGroup::AVX2, InstrGroup::F16C, InstrGroup::FMA, InstrGroup::BMI1,
                                              InstrGroup::BMI2, InstrGroup::LZCNT, InstrGroup::MOVBE};

std::string FormatCount(uint64_t n) {
    std::string s = std::to_string(n);
    for (int i = static_cast<int>(s.size()) - 3; i > 0; i -= 3) s.insert(static_cast<size_t>(i), ".");
    return s;
}

std::string FormatSize(uint64_t bytes) {
    char buf[32];
    if (bytes >= (1ull << 30)) std::snprintf(buf, sizeof(buf), "%.2f GB", bytes / double(1ull << 30));
    else if (bytes >= (1ull << 20)) std::snprintf(buf, sizeof(buf), "%.1f MB", bytes / double(1ull << 20));
    else std::snprintf(buf, sizeof(buf), "%.0f KB", bytes / 1024.0);
    return buf;
}

bool ColoredButton(const char* label, const ImVec4& base, const ImVec2& size) {
    ImGui::PushStyleColor(ImGuiCol_Button, base);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(base.x * 1.15f, base.y * 1.15f, base.z * 1.15f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(base.x * 0.85f, base.y * 0.85f, base.z * 0.85f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.05f, 0.06f, 0.07f, 1.0f));
    const bool pressed = ImGui::Button(label, size);
    ImGui::PopStyleColor(4);
    return pressed;
}

void SectionTitle(const char* text) {
    ImGui::TextColored(colors::kBlue, "%s", text);
    ImGui::Separator();
}

ImVec4 LogColor(LogLevel level) {
    switch (level) {
        case LogLevel::Success: return colors::kGreen;
        case LogLevel::Warning: return colors::kAmber;
        case LogLevel::Error: return colors::kRed;
        default: return colors::kText;
    }
}

ImVec4 StateColor(FileState s) {
    switch (s) {
        case FileState::Patched: return colors::kGreen;
        case FileState::UpdateDetected: return colors::kAmber;
        case FileState::Missing: return colors::kRed;
        default: return colors::kMuted;
    }
}

}  // namespace

// =============================================================================================
MainWindow::MainWindow(HWND hwnd, Fonts fonts) : hwnd_(hwnd), fonts_(fonts) {
    cpu_ = DetectCpu();
    elevated_ = IsProcessElevated();
    LogInfo("{} v{} iniciado.", kAppName, kAppVersion);
    LogInfo("CPU: {} ({})", cpu_.brand, cpu_.vendor);
    LogInfo("Suporte nativo — AVX: {} | AVX2: {} | F16C: {} | FMA3: {} | BMI1: {} | BMI2: {} | LZCNT: {} | MOVBE: {}{}",
            cpu_.avx ? "sim" : "não", cpu_.avx2 ? "sim" : "não", cpu_.f16c ? "sim" : "não", cpu_.fma ? "sim" : "não",
            cpu_.bmi1 ? "sim" : "não", cpu_.bmi2 ? "sim" : "não", cpu_.lzcnt ? "sim" : "não",
            cpu_.movbe ? "sim" : "não", cpu_.fma4 ? " | FMA4 (AMD): sim" : "");
    if (!cpu_.avx)
        LogWarn("CPU/SO sem AVX: registradores YMM não existem. Apenas formas de 128 bits podem ser emuladas; "
                "jogos que exigem AVX (1) não funcionarão.");
    if (!elevated_) LogInfo("Executando sem privilégios de administrador (necessário para jogos em Program Files).");
    AutoSelectMissing();
}

MainWindow::~MainWindow() {
    cancel_ = true;
    if (worker_.joinable()) worker_.join();
}

bool MainWindow::CpuSupports(InstrGroup g) const {
    switch (g) {
        case InstrGroup::AVX2: return cpu_.avx2;
        case InstrGroup::F16C: return cpu_.f16c;
        case InstrGroup::FMA: return cpu_.fma;
        case InstrGroup::BMI1: return cpu_.bmi1;
        case InstrGroup::BMI2: return cpu_.bmi2;
        case InstrGroup::LZCNT: return cpu_.lzcnt;
        case InstrGroup::MOVBE: return cpu_.movbe;
    }
    return false;
}

bool MainWindow::IsModuleExcluded(const TargetModule& m) const {
    if (m.isMainExe) return false;
    return PeScanner::IsExcludedByList(m.path, excludeDlls_);
}

void MainWindow::AutoSelectMissing() {
    for (int g = 0; g < kGroupCount; ++g) emulate_[g] = !CpuSupports(kGroups[g]);
    emulateCpuid_ = !cpu_.avx2 || !cpu_.fma || !cpu_.f16c || !cpu_.bmi1 || !cpu_.bmi2 || !cpu_.lzcnt;
    if (hasScan_) {
        for (size_t i = 0; i < scan_.modules.size(); ++i) {
            selected_[i] = scan_.modules[i].scanned && scan_.modules[i].Total() > 0 && !IsModuleExcluded(scan_.modules[i]);
        }
    }
}

// =============================================================================================
// Infra de jobs
// =============================================================================================
void MainWindow::RunJob(const char* name, std::function<void()> job) {
    if (worker_.joinable()) worker_.join();
    busy_ = true;
    cancel_ = false;
    jobName_ = name;
    {
        std::lock_guard lock(progressMutex_);
        progress_ = 0.0f;
        progressText_.clear();
    }
    worker_ = std::thread([this, job = std::move(job)] {
        try {
            job();
        } catch (const std::exception& e) {
            LogError("Erro inesperado: {}", e.what());
        } catch (...) {
            LogError("Erro inesperado (exceção desconhecida).");
        }
        busy_ = false;
    });
}

void MainWindow::Post(std::function<void()> fn) {
    std::lock_guard lock(postMutex_);
    posted_.push_back(std::move(fn));
}

void MainWindow::DrainPosted() {
    std::vector<std::function<void()>> items;
    {
        std::lock_guard lock(postMutex_);
        items.swap(posted_);
    }
    for (auto& fn : items) fn();
}

void MainWindow::ShowError(std::string title, std::string text) {
    modalTitle_ = std::move(title);
    modalText_ = std::move(text);
    openModal_ = true;
}

// =============================================================================================
// Ações
// =============================================================================================
void MainWindow::BrowseForExe() {
    IFileOpenDialog* dialog = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)))) {
        ShowError("Erro", "Não foi possível abrir o seletor de arquivos.");
        return;
    }
    const COMDLG_FILTERSPEC filters[] = {{L"Executável do jogo (*.exe)", L"*.exe"}, {L"Todos os arquivos", L"*.*"}};
    dialog->SetFileTypes(2, filters);
    dialog->SetTitle(L"Selecione o executável do jogo (x64)");
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST);
    if (SUCCEEDED(dialog->Show(hwnd_))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dialog->GetResult(&item))) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                OpenTarget(path);
                CoTaskMemFree(path);
            }
            item->Release();
        }
    }
    dialog->Release();
}

void MainWindow::OpenTarget(const std::filesystem::path& exe) {
    if (Busy()) return;
    std::string err;
    if (!PeScanner::CheckPe64(exe, err)) {
        LogError("{}: {}", PathToUtf8(exe.filename()), err);
        ShowError("Executável não suportado", PathToUtf8(exe.filename()) + "\n\n" + err);
        return;
    }
    exePath_ = exe;
    StartScan(exe);
}

void MainWindow::StartScan(const std::filesystem::path& exe) {
    hasScan_ = false;
    scan_ = ScanResult{};
    selected_.clear();
    states_.clear();
    RunJob("Varredura", [this, exe] {
        LogInfo("Analisando {} e DLLs locais...", PathToUtf8(exe));
        const auto start = GetTickCount64();
        ScanResult result = PeScanner::ScanGame(
            exe,
            [this](float f, const std::string& text) {
                std::lock_guard lock(progressMutex_);
                progress_ = f;
                progressText_ = text;
            },
            &cancel_);
        if (!result.ok) {
            LogError("{}", result.error);
            Post([this, e = result.error] { ShowError("Falha na varredura", e); });
            return;
        }
        for (const auto& w : result.warnings) LogWarn("{}", w);
        int with_targets = 0;
        for (const auto& m : result.modules) {
            if (!m.scanned || m.Total() == 0) continue;
            ++with_targets;
            LogInfo("{}: AVX2={} F16C={} FMA={} BMI1={} BMI2={} LZCNT={} MOVBE={} CPUID={} | SHA-256 {}",
                    m.relativePath, FormatCount(m.counts[0]), FormatCount(m.counts[1]), FormatCount(m.counts[2]),
                    FormatCount(m.counts[3]), FormatCount(m.counts[4]), FormatCount(m.counts[5]),
                    FormatCount(m.counts[6]), FormatCount(m.cpuidRvas.size()), m.sha256);
        }
        LogSuccess("Varredura concluída em {:.1f}s: {} binários analisados, {} com instruções alvo.",
                   (GetTickCount64() - start) / 1000.0, result.modules.size(), with_targets);
        Post([this, r = std::move(result)]() mutable {
            scan_ = std::move(r);
            hasScan_ = true;
            // Configuração existente do patch anterior tem prioridade sobre a auto-seleção.
            std::error_code ec;
            if (std::filesystem::exists(scan_.gameDir / Patcher::kConfigName, ec)) {
                const PatchConfig cfg = Patcher::ReadConfig(scan_.gameDir);
                emulate_[0] = cfg.avx2;
                emulate_[1] = cfg.f16c;
                emulate_[2] = cfg.fma;
                emulate_[3] = cfg.bmi1;
                emulate_[4] = cfg.bmi2;
                emulate_[5] = cfg.lzcnt;
                emulate_[6] = cfg.movbe;
                emulateCpuid_ = cfg.cpuid;
                audioProtect_ = cfg.audioProtect;
                excludeDlls_ = cfg.excludeDlls;
            } else {
                audioProtect_ = true;
                excludeDlls_ = PatchConfig::DefaultExcludeDlls();
            }
            selected_.assign(scan_.modules.size(), 0);
            int excludedCount = 0;
            for (size_t i = 0; i < scan_.modules.size(); ++i) {
                const bool hasTargets = scan_.modules[i].scanned && scan_.modules[i].Total() > 0;
                const bool excluded = hasTargets && IsModuleExcluded(scan_.modules[i]);
                if (excluded) ++excludedCount;
                selected_[i] = hasTargets && !excluded;
            }
            if (excludedCount > 0) {
                LogInfo("Auto-seleção ignorou {} módulo(s) via [ExcludeDLLs] (áudio/mídia ou assinatura sensível).", excludedCount);
            }
            RefreshManifestState();
        });
    });
}

void MainWindow::RefreshManifestState() {
    states_.assign(scan_.modules.size(), FileState::NotTracked);
    hasBackup_ = false;
    updateDetected_ = false;
    if (!hasScan_) return;
    BackupManager bm(scan_.gameDir);
    std::string err;
    if (!bm.Load(err)) {
        LogError("Manifesto: {}", err);
        return;
    }
    hasBackup_ = bm.HasValidBackup();
    for (size_t i = 0; i < scan_.modules.size(); ++i) {
        const auto& m = scan_.modules[i];
        states_[i] = bm.GetState(m.relativePath, m.sha256);
        if (states_[i] == FileState::UpdateDetected) {
            updateDetected_ = true;
            LogWarn("ATUALIZAÇÃO DETECTADA: {} não corresponde ao original nem ao patcheado do manifesto. "
                    "Aplique o patch novamente.", m.relativePath);
            if (!IsModuleExcluded(m)) selected_[i] = 1;
        }
    }
    // Arquivos do manifesto que não apareceram na varredura (ex.: DLL removida pela atualização).
    for (const auto& e : bm.Entries()) {
        const bool found = std::any_of(scan_.modules.begin(), scan_.modules.end(),
                                       [&](const TargetModule& m) { return IEquals(m.relativePath, e.relativePath); });
        if (!found) LogWarn("Manifesto lista {} mas o arquivo não foi encontrado na varredura.", e.relativePath);
    }
    if (hasBackup_) LogInfo("Backup válido encontrado em {}", PathToUtf8(bm.BackupDir()));
}

void MainWindow::StartApplyPatch() {
    struct Item {
        std::filesystem::path path;
        std::string rel;
        bool isMainExe = false;
        std::vector<uint32_t> cpuidRvas;
        std::vector<uint32_t> lzcntRvas;
        std::vector<uint32_t> tzcntRvas;  // candidatos BMI1 (o patcher só altera F3 [REX] 0F BC)
    };
    std::vector<Item> items;
    for (size_t i = 0; i < scan_.modules.size(); ++i) {
        if (selected_[i] && scan_.modules[i].scanned) {
            items.push_back({scan_.modules[i].path, scan_.modules[i].relativePath, scan_.modules[i].isMainExe,
                             scan_.modules[i].cpuidRvas, scan_.modules[i].rvas[static_cast<int>(InstrGroup::LZCNT)],
                             scan_.modules[i].rvas[static_cast<int>(InstrGroup::BMI1)]});
        }
    }
    if (items.empty()) {
        ShowError("Nada selecionado", "Marque pelo menos um arquivo no painel \"Arquivos Detectados\".");
        return;
    }
    PatchConfig cfg;
    cfg.avx2 = emulate_[0];
    cfg.f16c = emulate_[1];
    cfg.fma = emulate_[2];
    cfg.bmi1 = emulate_[3];
    cfg.bmi2 = emulate_[4];
    cfg.lzcnt = emulate_[5];
    cfg.movbe = emulate_[6];
    cfg.cpuid = emulateCpuid_;
    {
        // Ajustes avançados do runtime (editados à mão no ini) sobrevivem a um novo patch.
        const PatchConfig previous = Patcher::ReadConfig(scan_.gameDir);
        cfg.hotPatch = previous.hotPatch;
        cfg.nativeFma = previous.nativeFma;
        cfg.relocateShort = previous.relocateShort;
        cfg.eager = previous.eager;
        cfg.audioProtect = previous.audioProtect;
        cfg.excludeDlls = previous.excludeDlls;
    }
    bool anyGroup = cfg.cpuid;
    for (int g = 0; g < kGroupCount; ++g) anyGroup |= emulate_[g];
    if (!anyGroup) {
        ShowError("Nenhum grupo selecionado", "Marque pelo menos um grupo de instruções para emular.");
        return;
    }
    const std::filesystem::path game_dir = scan_.gameDir;
    const std::filesystem::path runtime_src = ExecutableDirectory() / Patcher::kRuntimeDllName;
    const bool elevated = elevated_;

    RunJob("Aplicando patch", [this, items, cfg, game_dir, runtime_src, elevated] {
        LogInfo("=== APLICAR PATCH: {} arquivo(s) | AVX2={} F16C={} FMA={} BMI1={} BMI2={} LZCNT={} MOVBE={} CPUID={} ===",
                items.size(), cfg.avx2, cfg.f16c, cfg.fma, cfg.bmi1, cfg.bmi2, cfg.lzcnt, cfg.movbe, cfg.cpuid);
        std::error_code ec;
        if (!std::filesystem::exists(runtime_src, ec)) {
            LogError("ufr_runtime.dll não encontrada em {}. Recompile o projeto (alvo ufr_runtime).", PathToUtf8(runtime_src));
            Post([this] { ShowError("ufr_runtime.dll ausente", "A DLL do emulador deve estar na mesma pasta do UltraFX Reborn."); });
            return;
        }
        BackupManager bm(game_dir);
        std::string err;
        if (!bm.Load(err)) {
            LogError("Manifesto corrompido ({}). Operação abortada para não perder a referência dos originais.", err);
            Post([this, err] { ShowError("Manifesto corrompido", err); });
            return;
        }

        std::set<std::filesystem::path> runtime_dirs{game_dir};
        std::vector<std::pair<std::string, std::string>> new_hashes;
        int patched = 0, kept = 0, failed = 0;
        bool access_denied = false;
        float step = 0;

        for (const auto& item : items) {
            {
                std::lock_guard lock(progressMutex_);
                progress_ = step++ / static_cast<float>(items.size());
                progressText_ = item.rel;
            }
            LogInfo("Processando {}", item.rel);
            const auto sha = Sha256::HashFile(item.path, &err);
            if (!sha) {
                LogError("  não foi possível ler: {}", err);
                access_denied |= err.find("acesso negado") != std::string::npos;
                ++failed;
                continue;
            }
            LogInfo("  SHA-256 atual: {}", *sha);
            const FileState state = bm.GetState(item.rel, *sha);
            if (state == FileState::Patched) {
                LogInfo("  já patcheado (hash confere com o manifesto) — mantido.");
                runtime_dirs.insert(item.path.parent_path());
                ++kept;
                continue;
            }
            if (state == FileState::NotTracked && Patcher::IsPatched(item.path)) {
                LogError("  já importa ufr_runtime.dll mas não consta no manifesto — ignorado (o original não está disponível).");
                ++failed;
                continue;
            }
            if (state == FileState::UpdateDetected)
                LogWarn("  ATUALIZAÇÃO DETECTADA — o backup será substituído pela nova versão original.");

            if (!bm.BackupFile(item.path, *sha, err)) {
                LogError("  backup falhou: {}", err);
                access_denied |= err.find("acesso negado") != std::string::npos;
                ++failed;
                continue;
            }
            if (!bm.Save(err)) {  // manifesto gravado ANTES de modificar o binário
                LogError("  falha ao gravar o manifesto: {}", err);
                access_denied |= err.find("acesso negado") != std::string::npos;
                ++failed;
                continue;
            }
            LogInfo("  backup criado: {}", bm.Find(item.rel) ? bm.Find(item.rel)->backupPath : "?");

            std::string msg;
            const PatchResult res = Patcher::AddRuntimeImport(item.path, msg);
            if (res == PatchResult::Failed) {
                LogError("  patch falhou: {}", msg);
                access_denied |= msg.find("acesso negado") != std::string::npos;
                ++failed;
                continue;
            }
            // CPUID só no .exe principal; LZCNT/TZCNT em todo binário marcado: numa CPU sem BMI1/LZCNT
            // eles NÃO geram #UD — executam como BSR/BSF (resultado e flags diferentes com entrada 0).
            if ((item.isMainExe && cfg.cpuid) || cfg.lzcnt || cfg.bmi1) {
                size_t nCpuid = 0, nLzcnt = 0;
                std::string trapMsg;
                std::vector<uint32_t> bitScanRvas;
                if (cfg.lzcnt) bitScanRvas = item.lzcntRvas;
                if (cfg.bmi1) bitScanRvas.insert(bitScanRvas.end(), item.tzcntRvas.begin(), item.tzcntRvas.end());
                const std::vector<uint32_t> emptyRvas;
                if (!Patcher::ApplyTrapPatches(item.path, (item.isMainExe && cfg.cpuid) ? item.cpuidRvas : emptyRvas,
                                               bitScanRvas, nCpuid, nLzcnt, trapMsg)) {
                    LogError("  trap patch falhou: {}", trapMsg);
                    ++failed;
                    continue;
                }
                if (nCpuid + nLzcnt > 0) msg += " " + trapMsg;
            }
            const auto patched_sha = Sha256::HashFile(item.path, &err);
            if (!patched_sha) {
                LogError("  arquivo modificado mas ilegível em seguida: {}", err);
                ++failed;
                continue;
            }
            bm.SetPatched(item.rel, *patched_sha);
            if (!bm.Save(err)) LogError("  falha ao gravar o manifesto: {}", err);
            new_hashes.emplace_back(item.rel, *patched_sha);
            runtime_dirs.insert(item.path.parent_path());
            ++patched;
            LogSuccess("  patch aplicado ({}) — SHA-256 patcheado: {}", msg, *patched_sha);
        }

        if (patched + kept > 0) {
            for (const auto& dir : runtime_dirs) {
                if (!Patcher::InstallRuntime(runtime_src, dir, err)) {
                    LogError("{}", err);
                    access_denied |= err.find("acesso negado") != std::string::npos;
                    ++failed;
                    continue;
                }
                if (!Patcher::WriteConfig(dir, cfg, err)) {
                    LogError("{}", err);
                    ++failed;
                    continue;
                }
                bm.AddRuntimeFile(RelativeKey(game_dir, dir / Patcher::kRuntimeDllName));
                bm.AddRuntimeFile(RelativeKey(game_dir, dir / Patcher::kConfigName));
                bm.AddRuntimeFile(RelativeKey(game_dir, dir / "ufr_runtime.log"));
                LogSuccess("ufr_runtime.dll + ufr_config.ini instalados em {}", RelativeKey(game_dir, dir).empty() ? "." : PathToUtf8(dir));
            }
            if (!bm.Save(err)) LogError("Falha ao gravar o manifesto: {}", err);
        }

        if (failed == 0)
            LogSuccess("=== Patch concluído: {} aplicado(s), {} já patcheado(s). ===", patched, kept);
        else
            LogWarn("=== Patch concluído com {} erro(s): {} aplicado(s), {} já patcheado(s). ===", failed, patched, kept);

        Post([this, new_hashes, access_denied, elevated, failed] {
            for (const auto& [rel, sha] : new_hashes)
                for (auto& m : scan_.modules)
                    if (IEquals(m.relativePath, rel)) m.sha256 = sha;
            RefreshManifestState();
            if (access_denied && !elevated)
                ShowError("Permissão necessária",
                          "Alguns arquivos não puderam ser modificados (acesso negado).\n\n"
                          "Feche o jogo/launcher e use \"Reiniciar como Administrador\".");
            else if (failed > 0)
                ShowError("Patch concluído com erros", "Veja o console para detalhes de cada arquivo.");
        });
    });
}

void MainWindow::StartRestore() {
    const std::filesystem::path game_dir = scan_.gameDir;
    const std::filesystem::path exe = exePath_;
    RunJob("Restaurando", [this, game_dir, exe] {
        LogInfo("=== RESTAURAR ORIGINAL ===");
        BackupManager bm(game_dir);
        std::string err;
        if (!bm.Load(err)) {
            LogError("Manifesto corrompido: {}", err);
            Post([this, err] { ShowError("Manifesto corrompido", err); });
            return;
        }
        const auto report = bm.RestoreOriginal([](bool is_error, const std::string& text) {
            if (is_error) LogError("{}", text);
            else LogInfo("{}", text);
        });
        if (report.ok)
            LogSuccess("=== Restauração concluída: {} restaurado(s), {} já original(is). ===", report.restored, report.alreadyOriginal);
        else
            LogError("=== Restauração com {} falha(s) — backups mantidos em _UFR_Backup. ===", report.failed);
        Post([this, exe, ok = report.ok] {
            if (!ok) ShowError("Restauração incompleta", "Alguns arquivos não foram restaurados. Feche o jogo e tente novamente.");
            StartScan(exe);  // re-hash de tudo
        });
    });
}

void MainWindow::RelaunchAsAdmin() {
    const std::wstring self = (ExecutableDirectory() / L"UltraFXReborn.exe").wstring();
    wchar_t module_path[MAX_PATH * 2] = {};
    GetModuleFileNameW(nullptr, module_path, MAX_PATH * 2);
    const std::wstring params = exePath_.empty() ? L"" : L"\"" + exePath_.wstring() + L"\"";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = module_path[0] ? module_path : self.c_str();
    sei.lpParameters = params.empty() ? nullptr : params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    sei.hwnd = hwnd_;
    if (ShellExecuteExW(&sei)) {
        wantsExit_ = true;
    } else if (GetLastError() != ERROR_CANCELLED) {
        ShowError("Falha", "Não foi possível reiniciar como administrador: " + Win32ErrorMessage(GetLastError()));
    }
}

// =============================================================================================
// Renderização
// =============================================================================================
void MainWindow::Render() {
    DrainPosted();

    const ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(io.DisplaySize);
    ImGui::Begin("##ufr_main", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize |
                     ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);

    DrawHeader();
    DrawTargetBar();

    const ImGuiStyle& style = ImGui::GetStyle();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const float console_h = std::max(140.0f, avail.y * 0.24f);
    const float top_h = std::max(200.0f, avail.y - console_h - style.ItemSpacing.y);
    const float left_w = std::max(360.0f, avail.x * 0.42f);

    ImGui::BeginGroup();
    {
        ImGui::BeginChild("##left", ImVec2(left_w, top_h), ImGuiChildFlags_None);
        DrawDiagnosticsPanel(0.0f);  // altura automática pelo conteúdo
        DrawActionsPanel(std::max(120.0f, ImGui::GetContentRegionAvail().y));
        ImGui::EndChild();
    }
    ImGui::EndGroup();
    ImGui::SameLine();
    DrawFilesPanel(top_h);

    DrawConsole(console_h);
    DrawModals();
    ImGui::End();
}

void MainWindow::DrawHeader() {
    ImGui::PushFont(fonts_.title);
    ImGui::TextUnformatted("UltraFX Reborn");
    ImGui::PopFont();
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextColored(colors::kMuted, "v%s  —  emulação AVX2 / F16C / FMA3 / BMI / LZCNT / MOVBE", kAppVersion);

    // Lado direito: privilégios.
    const char* admin_label = elevated_ ? "Administrador" : "Reiniciar como Administrador";
    const float bw = ImGui::CalcTextSize(admin_label).x + ImGui::GetStyle().FramePadding.x * 2;
    ImGui::SameLine(ImGui::GetWindowWidth() - bw - ImGui::GetStyle().WindowPadding.x);
    if (elevated_) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(colors::kGreen, "%s", admin_label);
    } else {
        ImGui::BeginDisabled(Busy());
        if (ImGui::Button(admin_label)) RelaunchAsAdmin();
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Necessário para modificar jogos instalados em pastas protegidas (ex.: Program Files).");
    }

    ImGui::TextColored(colors::kMuted, "CPU detectada:");
    ImGui::SameLine();
    ImGui::TextUnformatted(cpu_.brand.c_str());
    if (!cpu_.avx) {
        ImGui::SameLine();
        ImGui::TextColored(colors::kRed, "  [sem AVX: apenas emulação de 128 bits]");
    }
    ImGui::Spacing();
}

void MainWindow::DrawTargetBar() {
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Executável do jogo:");
    ImGui::SameLine();
    std::string path = exePath_.empty() ? std::string("(nenhum selecionado — clique em Selecionar ou arraste um .exe para a janela)")
                                        : PathToUtf8(exePath_);
    const float buttons_w = 260.0f * (ImGui::GetFontSize() / 17.0f);
    ImGui::SetNextItemWidth(std::max(100.0f, ImGui::GetContentRegionAvail().x - buttons_w));
    ImGui::BeginDisabled(true);
    ImGui::InputText("##exe", path.data(), path.size() + 1, ImGuiInputTextFlags_ReadOnly);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(Busy());
    if (ImGui::Button("Selecionar .exe...")) BrowseForExe();
    ImGui::SameLine();
    ImGui::BeginDisabled(exePath_.empty());
    if (ImGui::Button("Re-escanear")) StartScan(exePath_);
    ImGui::EndDisabled();
    ImGui::EndDisabled();

    if (Busy()) {
        float progress;
        std::string text;
        {
            std::lock_guard lock(progressMutex_);
            progress = progress_;
            text = progressText_;
        }
        char overlay[300];
        std::snprintf(overlay, sizeof(overlay), "%s %.0f%%  %s", jobName_.c_str(), progress * 100.0f, text.c_str());
        ImGui::ProgressBar(progress, ImVec2(ImGui::GetContentRegionAvail().x - 110.0f, 0), overlay);
        ImGui::SameLine();
        ImGui::BeginDisabled(jobName_ != "Varredura");
        if (ImGui::Button("Cancelar", ImVec2(-1, 0))) cancel_ = true;
        ImGui::EndDisabled();
    } else {
        ImGui::Dummy(ImVec2(0, ImGui::GetFrameHeight()));
    }
}

void MainWindow::DrawDiagnosticsPanel(float height) {
    ImGui::BeginChild("##diag", ImVec2(0, height), ImGuiChildFlags_Borders | (height <= 0.0f ? ImGuiChildFlags_AutoResizeY : 0));
    SectionTitle("1. Diagnóstico de Hardware vs. Jogo");

    const ImGuiTableFlags flags = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp;
    if (ImGui::BeginTable("##diagtable", 5, flags)) {
        ImGui::TableSetupColumn("Instrução", ImGuiTableColumnFlags_WidthStretch, 0.8f);
        ImGui::TableSetupColumn("Status na CPU", ImGuiTableColumnFlags_WidthStretch, 1.6f);
        ImGui::TableSetupColumn("No .exe", ImGuiTableColumnFlags_WidthStretch, 0.9f);
        ImGui::TableSetupColumn("Nas DLLs", ImGuiTableColumnFlags_WidthStretch, 0.9f);
        ImGui::TableSetupColumn("Total", ImGuiTableColumnFlags_WidthStretch, 0.9f);
        ImGui::TableHeadersRow();
        for (int g = 0; g < kGroupCount; ++g) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(GroupName(kGroups[g]));
            ImGui::TableNextColumn();
            if (CpuSupports(kGroups[g]))
                ImGui::TextColored(colors::kGreen, "[Suportado]");
            else
                ImGui::TextColored(colors::kRed, "[Ausente - Emular]");
            if (hasScan_) {
                const uint64_t exe = scan_.exeTotals[g], dll = scan_.dllTotals[g];
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(FormatCount(exe).c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(FormatCount(dll).c_str());
                ImGui::TableNextColumn();
                const bool problem = (exe + dll) > 0 && !CpuSupports(kGroups[g]);
                ImGui::TextColored(problem ? colors::kAmber : colors::kText, "%s", FormatCount(exe + dll).c_str());
            } else {
                for (int k = 0; k < 3; ++k) {
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::kMuted, "—");
                }
            }
        }
        ImGui::EndTable();
    }

    if (hasScan_) {
        bool any_missing = false;
        for (int g = 0; g < kGroupCount; ++g)
            any_missing |= (scan_.exeTotals[g] + scan_.dllTotals[g]) > 0 && !CpuSupports(kGroups[g]);
        ImGui::Spacing();
        if (any_missing)
            ImGui::TextColored(colors::kAmber, "O jogo contém instruções que esta CPU não executa nativamente.");
        else
            ImGui::TextColored(colors::kGreen, "Nenhuma instrução incompatível com esta CPU foi encontrada.");
    }
    ImGui::PushStyleColor(ImGuiCol_Text, colors::kMuted);
    ImGui::TextWrapped("Contagem estática: inclui código protegido por CPUID que pode nunca executar.");
    ImGui::PopStyleColor();
    ImGui::EndChild();
}

void MainWindow::DrawFilesPanel(float height) {
    ImGui::BeginChild("##files", ImVec2(0, height), ImGuiChildFlags_Borders);
    SectionTitle("2. Arquivos Detectados (.exe e .dll)");

    if (!hasScan_) {
        ImGui::TextColored(colors::kMuted, Busy() ? "Analisando..." : "Selecione o executável do jogo para começar.");
        ImGui::EndChild();
        return;
    }

    ImGui::BeginDisabled(Busy());
    if (ImGui::SmallButton("Marcar todos")) {
        for (size_t i = 0; i < selected_.size(); ++i) selected_[i] = scan_.modules[i].scanned && scan_.modules[i].Total() > 0;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Desmarcar todos")) std::fill(selected_.begin(), selected_.end(), 0);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::Checkbox("Mostrar binários sem instruções alvo", &showAllModules_);

    const ImGuiTableFlags flags = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingStretchProp | ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##filetable", 2 + kGroupCount + 1, flags, ImVec2(0, ImGui::GetContentRegionAvail().y))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFrameHeight());
        ImGui::TableSetupColumn("Arquivo", ImGuiTableColumnFlags_WidthStretch, 2.8f);
        for (int g = 0; g < kGroupCount; ++g)
            ImGui::TableSetupColumn(GroupName(kGroups[g]), ImGuiTableColumnFlags_WidthStretch, 0.65f);
        ImGui::TableSetupColumn("Estado", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableHeadersRow();

        int shown = 0;
        for (size_t i = 0; i < scan_.modules.size(); ++i) {
            const TargetModule& m = scan_.modules[i];
            const FileState st = i < states_.size() ? states_[i] : FileState::NotTracked;
            const bool relevant = m.Total() > 0 || st != FileState::NotTracked;
            if (!showAllModules_ && !relevant) continue;
            ++shown;
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableNextRow();

            ImGui::TableNextColumn();
            bool checked = selected_[i] != 0;
            ImGui::BeginDisabled(Busy() || !m.scanned);
            if (ImGui::Checkbox("##sel", &checked)) selected_[i] = checked ? 1 : 0;
            ImGui::EndDisabled();

            ImGui::TableNextColumn();
            if (m.isMainExe) ImGui::TextColored(colors::kBlue, "[EXE]");
            else ImGui::TextColored(colors::kMuted, "[DLL]");
            ImGui::SameLine();
            if (m.scanned) ImGui::TextUnformatted(m.relativePath.c_str());
            else ImGui::TextColored(colors::kMuted, "%s", m.relativePath.c_str());
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                ImGui::TextUnformatted(PathToUtf8(m.path).c_str());
                if (!m.error.empty()) ImGui::TextColored(colors::kRed, "%s", m.error.c_str());
                if (m.audioMediaSensitive) {
                    ImGui::TextColored(colors::kAmber, "Excluído por padrão: áudio/mídia (evita stutter; usa fallback SSE/AVX1 nativo)");
                } else if (m.signatureSensitive) {
                    ImGui::TextColored(colors::kAmber, "Excluído por padrão: DLL assinada (DLSS/FSR/D3D12 — preserva assinatura digital)");
                } else if (IsModuleExcluded(m)) {
                    ImGui::TextColored(colors::kAmber, "Excluído via [ExcludeDLLs] no ufr_config.ini");
                }
                if (m.scanned) {
                    ImGui::Text("Tamanho: %s   Código decodificado: %s", FormatSize(m.fileSize).c_str(), FormatSize(m.bytesDecoded).c_str());
                    ImGui::PushFont(fonts_.mono);
                    ImGui::Text("SHA-256: %s", m.sha256.c_str());
                    for (int g = 0; g < kGroupCount; ++g) {
                        if (m.rvas[g].empty()) continue;
                        std::string line = std::string(GroupName(kGroups[g])) + " RVAs:";
                        for (size_t k = 0; k < std::min<size_t>(6, m.rvas[g].size()); ++k) {
                            char buf[16];
                            std::snprintf(buf, sizeof(buf), " 0x%X", m.rvas[g][k]);
                            line += buf;
                        }
                        if (m.rvas[g].size() > 6) line += " ...";
                        ImGui::TextUnformatted(line.c_str());
                    }
                    ImGui::PopFont();
                }
                ImGui::EndTooltip();
            }

            for (int g = 0; g < kGroupCount; ++g) {
                ImGui::TableNextColumn();
                const uint64_t n = m.counts[g];
                if (n == 0) ImGui::TextColored(colors::kMuted, "0");
                else ImGui::TextColored(CpuSupports(kGroups[g]) ? colors::kText : colors::kAmber, "%s", FormatCount(n).c_str());
            }

            ImGui::TableNextColumn();
            if (!m.scanned) ImGui::TextColored(colors::kRed, "Erro");
            else ImGui::TextColored(StateColor(st), "%s", FileStateLabel(st));
            ImGui::PopID();
        }
        if (shown == 0) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::kGreen, "Nenhum binário com instruções alvo.");
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void MainWindow::DrawActionsPanel(float height) {
    ImGui::BeginChild("##actions", ImVec2(0, height), ImGuiChildFlags_Borders);
    SectionTitle("3. Seleção de Instruções & Ações");

    ImGui::BeginDisabled(Busy());
    for (int g = 0; g < kGroupCount; ++g) {
        char label[32];
        std::snprintf(label, sizeof(label), "Emular %s", GroupName(kGroups[g]));
        ImGui::Checkbox(label, &emulate_[g]);
        ImGui::SameLine();
        if (CpuSupports(kGroups[g])) ImGui::TextColored(colors::kMuted, "(nativo na CPU)");
        else ImGui::TextColored(colors::kRed, "(ausente na CPU)");
    }
    ImGui::Checkbox("Emular CPUID/XGETBV", &emulateCpuid_);
    ImGui::SameLine();
    ImGui::TextColored(colors::kMuted, "(spoof ISA)");
    if (ImGui::Button("Auto-Selecionar Ausentes na CPU")) AutoSelectMissing();
    ImGui::EndDisabled();
    ImGui::Spacing();

    size_t selected_count = 0;
    for (char s : selected_) selected_count += s ? 1 : 0;
    bool any_group = emulateCpuid_;
    for (int g = 0; g < kGroupCount; ++g) any_group |= emulate_[g];
    const float bh = 36.0f * (ImGui::GetFontSize() / 17.0f);

    ImGui::BeginDisabled(Busy() || !hasScan_ || selected_count == 0 || !any_group);
    char apply_label[64];
    std::snprintf(apply_label, sizeof(apply_label), "APLICAR PATCH (%zu arquivo%s)", selected_count, selected_count == 1 ? "" : "s");
    if (ColoredButton(apply_label, ImVec4(0.30f, 0.78f, 0.42f, 1.0f), ImVec2(-1, bh))) StartApplyPatch();
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Cria _UFR_Backup/*.ufrbak, grava o manifesto, adiciona ufr_runtime.dll à Import Table\n"
                          "dos binários marcados e instala ufr_runtime.dll + ufr_config.ini na pasta do jogo.");

    ImGui::BeginDisabled(Busy() || !hasBackup_);
    if (ColoredButton("RESTAURAR ORIGINAL", ImVec4(0.93f, 0.55f, 0.22f, 1.0f), ImVec2(-1, bh))) StartRestore();
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip(hasBackup_ ? "Verifica os .ufrbak pelo SHA-256 original e restaura os binários,\n"
                                       "removendo ufr_runtime.dll e ufr_config.ini."
                                     : "Nenhum backup válido em _UFR_Backup.");

    ImGui::Spacing();
    if (updateDetected_) {
        ImGui::TextColored(colors::kAmber, "ATUALIZAÇÃO DETECTADA");
        ImGui::TextWrapped("Um ou mais binários mudaram desde o patch (atualização do jogo). Aplique o patch novamente: "
                           "o backup será atualizado com a nova versão original.");
    } else if (hasBackup_) {
        ImGui::TextColored(colors::kGreen, "Backup válido em _UFR_Backup.");
    } else if (hasScan_) {
        ImGui::TextColored(colors::kMuted, "Nenhum backup — o jogo está no estado original.");
    }
    ImGui::EndChild();
}

void MainWindow::DrawConsole(float height) {
    ImGui::BeginChild("##console_frame", ImVec2(0, height), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::kBlue, "Console");
    ImGui::SameLine();
    if (ImGui::SmallButton("Limpar")) {
        Logger::Get().Clear();
        lastLogCount_ = 0;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Copiar tudo")) ImGui::SetClipboardText(Logger::Get().ToText().c_str());
    ImGui::SameLine();
    ImGui::Checkbox("Auto-rolagem", &autoScroll_);
    ImGui::Separator();

    ImGui::BeginChild("##console", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
    ImGui::PushFont(fonts_.mono);
    const std::vector<LogEntry> entries = Logger::Get().Snapshot();
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(entries.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const LogEntry& e = entries[static_cast<size_t>(i)];
            ImGui::TextColored(colors::kMuted, "[%s]", e.time.c_str());
            ImGui::SameLine();
            ImGui::TextColored(LogColor(e.level), "%s", e.text.c_str());
        }
    }
    ImGui::PopFont();
    if (autoScroll_ && entries.size() != lastLogCount_) ImGui::SetScrollHereY(1.0f);
    lastLogCount_ = entries.size();
    ImGui::EndChild();
    ImGui::EndChild();
}

void MainWindow::DrawModals() {
    if (openModal_) {
        ImGui::OpenPopup("##ufr_modal");
        openModal_ = false;
    }
    const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSizeConstraints(ImVec2(380, 0), ImVec2(640, 600));
    if (ImGui::BeginPopupModal("##ufr_modal", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar)) {
        ImGui::PushFont(fonts_.title);
        ImGui::TextColored(colors::kAmber, "%s", modalTitle_.c_str());
        ImGui::PopFont();
        ImGui::Separator();
        ImGui::PushTextWrapPos(600.0f);
        ImGui::TextUnformatted(modalText_.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Spacing();
        if (ImGui::Button("OK", ImVec2(120, 0)) || ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_Escape))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

}  // namespace ufr::ui
