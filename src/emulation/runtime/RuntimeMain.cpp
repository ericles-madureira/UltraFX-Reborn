// Alvo A — ufr_runtime.dll: registra um Vectored Exception Handler que captura
// EXCEPTION_ILLEGAL_INSTRUCTION (0xC000001D), emula AVX2/F16C/FMA/BMI1/BMI2/LZCNT/MOVBE/CPUID
// e retoma a execução. v2.3: DllMain livre de I/O (Loader Lock safe) + recuperação SafeMemory sem syscall.
// v2.4: hot-patch (JMP para stubs nativos/genéricos) + estatísticas periódicas no log.
// v2.5: correção do crash do "New Game" (temporário x base de memória nos stubs nativos), cavernas para
//       instruções curtas, stubs nativos AVX1 para AVX2 inteiro de 256 bits, FMA escalar e BLS* com memória.
// v2.7: proteção de threads de áudio MMCSS / tempo real (zero-yield, lock-free) + exclusão inteligente de DLLs.
// v2.8: REMOVE a regressão de FPS da v2.7 (classificação de thread por syscall a cada #UD / tick do stub genérico;
//       sites frios de threads de áudio nunca patcheados). Classificação agora em cache por thread (1 consulta
//       a cada 256 entradas do VEH, jamais no stub), fila lock-free + thread patcher, boost em DLL_THREAD_ATTACH.

#include <windows.h>
#include <emmintrin.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include <Zydis/Zydis.h>

#include "emulation/ContextBridge.hpp"
#include "emulation/Emulator.hpp"
#include "emulation/HotPatch.hpp"
#include "emulation/SafeMemory.hpp"

using namespace ufr::emu;

namespace {

constexpr int kRuntimeGroupCount = 8;

HMODULE g_module = nullptr;
PVOID g_vehHandle = nullptr;
HANDLE g_instanceMutex = nullptr;
INIT_ONCE g_initOnce = INIT_ONCE_STATIC_INIT;
std::atomic<bool> g_initialized{false};
std::atomic<bool> g_duplicateInstance{false};

uint32_t g_enabledGroups = kGroupAll;
bool g_logEnabled = true;
bool g_hotPatchEnabled = true;
bool g_nativeFma = true;
bool g_relocateShort = true;
bool g_eagerEnabled = true;     // v2.6: patch antecipado do .exe e das DLLs do jogo
bool g_audioProtectEnabled = true;  // v2.7: proteção MMCSS / THREAD_PRIORITY_HIGHEST
wchar_t g_gameDir[MAX_PATH * 2] = {};
size_t g_gameDirLen = 0;
uintptr_t g_exeBase = 0;
uintptr_t g_exeEnd = 0;
std::atomic<uint64_t> g_lastStatsTick{0};
std::atomic<uint64_t> g_statsLastTraps{0};
std::atomic<uint64_t> g_statsLastGeneric{0};
std::atomic<uint64_t> g_trapTotal{0};  // exceções #UD efetivamente emuladas (caminho lento)
std::atomic<uint64_t> g_rtAudioFastPathHits{0};
std::atomic<uint64_t> g_rtAudioYieldsAvoided{0};
std::atomic<uint64_t> g_eagerExcludedDlls{0};
std::atomic<bool> g_watchdogRunning{false};
uint64_t g_startTick = 0;
wchar_t g_logPath[MAX_PATH * 2] = {};
SRWLOCK g_logLock = SRWLOCK_INIT;

constexpr size_t kMaxExcludePatterns = 64;
constexpr size_t kMaxExcludePatternLen = 96;
char g_excludePatterns[kMaxExcludePatterns][kMaxExcludePatternLen]{};
size_t g_excludeCount = 0;

struct ThreadBasicInfo {
    LONG ExitStatus;
    PVOID TebBaseAddress;
    PVOID UniqueProcess;
    PVOID UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
};
static_assert(sizeof(ThreadBasicInfo) == 48);
using NtQueryInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
std::atomic<NtQueryInfoThreadFn> g_ntQueryInfoThread{nullptr};
thread_local uint64_t t_rtQueryCount = 0;    // v2.8: nº de consultas ao kernel DESTA thread (GetThreadPriority/NtQuery) - teste "zero syscall"
std::atomic<uint64_t> g_rtBoostCount{0};     // v2.8: threads elevadas a TIME_CRITICAL em DLL_THREAD_ATTACH

std::atomic<uint64_t> g_emulatedTotal{0};
std::atomic<uint64_t> g_emulatedByGroup[kRuntimeGroupCount]{};
std::atomic<uint64_t> g_failures{0};
std::atomic<uint64_t> g_mnemonicCounts[ZYDIS_MNEMONIC_MAX_VALUE + 1]{};
std::atomic<uint32_t> g_failureLogBudget{64};

thread_local bool t_inHandler = false;
thread_local uint64_t t_retryRip = 0;
thread_local uint32_t t_retryCount = 0;
thread_local int8_t t_rtState = 0;       // v2.8: cache por thread: 0 = desconhecido, 1 = normal, 2 = áudio tempo real
thread_local uint32_t t_rtAge = 0;       // entradas do VEH desde a última consulta

bool BuildSiblingPath(wchar_t* out, size_t cap, const wchar_t* filename) {
    if (!g_module || !out || cap == 0) return false;
    const DWORD len = GetModuleFileNameW(g_module, out, static_cast<DWORD>(cap));
    if (len == 0 || len >= cap) return false;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (!slash) return false;
    wchar_t* dst = slash + 1;
    const size_t rem = cap - static_cast<size_t>(dst - out);
    const size_t fnLen = wcslen(filename);
    if (fnLen + 1 > rem) return false;
    std::memcpy(dst, filename, (fnLen + 1) * sizeof(wchar_t));
    return true;
}

void LogLine(const char* text) {
    if (!g_logEnabled || !g_logPath[0]) return;
    AcquireSRWLockExclusive(&g_logLock);
    HANDLE h = CreateFileW(g_logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[640];
        const int n = std::snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u] [tid %lu] %s\r\n", st.wHour, st.wMinute,
                                    st.wSecond, st.wMilliseconds, GetCurrentThreadId(), text);
        DWORD written = 0;
        if (n > 0) WriteFile(h, line, static_cast<DWORD>(n < static_cast<int>(sizeof(line)) ? n : sizeof(line) - 1), &written, nullptr);
        CloseHandle(h);
    }
    ReleaseSRWLockExclusive(&g_logLock);
}

int GroupIndex(uint32_t group) {
    switch (group) {
        case kGroupAVX2: return 0;
        case kGroupF16C: return 1;
        case kGroupFMA: return 2;
        case kGroupBMI1: return 3;
        case kGroupBMI2: return 4;
        case kGroupLZCNT: return 5;
        case kGroupMOVBE: return 6;
        case kGroupCPUID: return 7;
        default: return -1;
    }
}

bool MatchWildcardAscii(const char* pat, const char* txt) {
    auto lower = [](unsigned char c) -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
    };
    const char* star = nullptr;
    const char* match = nullptr;
    while (*txt) {
        if (*pat == '?' || lower(static_cast<unsigned char>(*pat)) == lower(static_cast<unsigned char>(*txt))) {
            ++pat;
            ++txt;
        } else if (*pat == '*') {
            star = pat++;
            match = txt;
        } else if (star) {
            pat = star + 1;
            txt = ++match;
        } else {
            return false;
        }
    }
    while (*pat == '*') ++pat;
    return *pat == '\0';
}

void LoadDefaultExclusions() {
    static const char* const kDefaults[] = {
        "MediaDecoders.WindowsDesktop.dll",
        "audioses.dll",
        "mmdevapi.dll",
        "XAudio2_*.dll",
        "dsound.dll",
        "winmm.dll",
        "AkSoundEngine*.dll",
        "fmod*.dll",
        "nvngx_dlss*.dll",
        "sl.*.dll",
        "amd_fidelityfx_*.dll",
        "D3D12Core.dll",
        "d3d12SDKLayers.dll",
    };
    g_excludeCount = 0;
    for (const char* pat : kDefaults) {
        if (g_excludeCount >= kMaxExcludePatterns) break;
        std::snprintf(g_excludePatterns[g_excludeCount++], kMaxExcludePatternLen, "%s", pat);
    }
}

bool IsDllExcludedByName(const char* baseName) {
    if (!baseName || !baseName[0]) return false;
    const char* slash = std::strrchr(baseName, '\\');
    const char* fslash = std::strrchr(baseName, '/');
    if (fslash && (!slash || fslash > slash)) slash = fslash;
    const char* file = slash ? slash + 1 : baseName;
    for (size_t i = 0; i < g_excludeCount; ++i) {
        if (MatchWildcardAscii(g_excludePatterns[i], file)) return true;
    }
    return false;
}

bool IsDllExcludedByNameW(const wchar_t* baseName) {
    if (!baseName || !baseName[0]) return false;
    char buf[260] = {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, baseName, -1, buf, static_cast<int>(sizeof(buf)), nullptr, nullptr);
    if (n <= 0) {
        size_t i = 0;
        for (; i + 1 < sizeof(buf) && baseName[i]; ++i) buf[i] = static_cast<char>(baseName[i]);
        buf[i] = '\0';
    }
    return IsDllExcludedByName(buf);
}

NtQueryInfoThreadFn ResolveNtQueryInfoThread() {
    NtQueryInfoThreadFn fn = g_ntQueryInfoThread.load(std::memory_order_acquire);
    if (!fn) {
        if (HMODULE nt = GetModuleHandleW(L"ntdll.dll")) {
            fn = reinterpret_cast<NtQueryInfoThreadFn>(reinterpret_cast<void*>(GetProcAddress(nt, "NtQueryInformationThread")));
            g_ntQueryInfoThread.store(fn, std::memory_order_release);
        }
    }
    return fn;
}

// Consulta o kernel (2 syscalls). NUNCA chamar do stub genérico / caminho quente: só watchdog, VEH (cacheado) e testes.
bool IsRealtimeAudioThreadHandle(HANDLE hThread) {
    if (!g_audioProtectEnabled) return false;
    ++t_rtQueryCount;
    const int prio = GetThreadPriority(hThread);
    if (prio != THREAD_PRIORITY_ERROR_RETURN && prio >= THREAD_PRIORITY_HIGHEST) return true;
    if (const auto ntQuery = ResolveNtQueryInfoThread()) {
        ThreadBasicInfo tbi{};
        if (ntQuery(hThread, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) == 0) {
            if (tbi.Priority >= 15 || tbi.BasePriority >= 15) return true;
        }
    }
    return false;
}

bool IsRealtimeAudioThreadUncached() {
    return IsRealtimeAudioThreadHandle(GetCurrentThread());
}

// v2.8: versão do VEH. Resultado em cache por thread; reconsulta só a cada 256 entradas (o MMCSS/SetThreadPriority
// do Wwise pode acontecer depois da primeira exceção). Custo amortizado ~0 frente aos ~2-20 us de uma exceção.
bool IsRealtimeAudioThread() {
    if (!g_audioProtectEnabled) return false;
    if (t_rtState == 0 || (++t_rtAge & 255u) == 0) t_rtState = IsRealtimeAudioThreadUncached() ? 2 : 1;
    return t_rtState == 2;
}

void LoadConfig() {
    LoadDefaultExclusions();
    wchar_t ini[MAX_PATH * 2] = {};
    if (!BuildSiblingPath(ini, MAX_PATH * 2, L"ufr_config.ini")) return;
    BuildSiblingPath(g_logPath, MAX_PATH * 2, L"ufr_runtime.log");

    uint32_t groups = 0;
    if (GetPrivateProfileIntW(L"UltraFX", L"AVX2", 1, ini)) groups |= kGroupAVX2;
    if (GetPrivateProfileIntW(L"UltraFX", L"F16C", 1, ini)) groups |= kGroupF16C;
    if (GetPrivateProfileIntW(L"UltraFX", L"FMA", 1, ini)) groups |= kGroupFMA;
    if (GetPrivateProfileIntW(L"UltraFX", L"BMI1", 1, ini)) groups |= kGroupBMI1;
    if (GetPrivateProfileIntW(L"UltraFX", L"BMI2", 1, ini)) groups |= kGroupBMI2;
    if (GetPrivateProfileIntW(L"UltraFX", L"LZCNT", 1, ini)) groups |= kGroupLZCNT;
    if (GetPrivateProfileIntW(L"UltraFX", L"MOVBE", 1, ini)) groups |= kGroupMOVBE;
    if (GetPrivateProfileIntW(L"UltraFX", L"CPUID", 1, ini)) groups |= kGroupCPUID;
    g_enabledGroups = groups;
    g_logEnabled = GetPrivateProfileIntW(L"UltraFX", L"Log", 1, ini) != 0;
    g_hotPatchEnabled = GetPrivateProfileIntW(L"UltraFX", L"HotPatch", 1, ini) != 0;
    g_nativeFma = GetPrivateProfileIntW(L"UltraFX", L"NativeFma", 1, ini) != 0;
    g_relocateShort = GetPrivateProfileIntW(L"UltraFX", L"RelocateShort", 1, ini) != 0;
    g_eagerEnabled = GetPrivateProfileIntW(L"UltraFX", L"Eager", 1, ini) != 0;
    g_audioProtectEnabled = GetPrivateProfileIntW(L"UltraFX", L"AudioProtect", 1, ini) != 0;

    static wchar_t secBuf[8192];
    const DWORD secLen = GetPrivateProfileSectionW(L"ExcludeDLLs", secBuf, static_cast<DWORD>(sizeof(secBuf) / sizeof(wchar_t)), ini);
    if (secLen > 0) {
        g_excludeCount = 0;
        const wchar_t* p = secBuf;
        while (*p && g_excludeCount < kMaxExcludePatterns) {
            const size_t len = wcslen(p);
            const wchar_t* eq = wcschr(p, L'=');
            const size_t keyLen = eq ? static_cast<size_t>(eq - p) : len;
            bool enabled = true;
            if (eq) {
                const wchar_t* v = eq + 1;
                while (*v == L' ' || *v == L'\t') ++v;
                if (*v == L'0' && (v[1] == L'\0' || v[1] == L' ' || v[1] == L'\t')) enabled = false;
            }
            if (enabled && keyLen > 0) {
                char keyUtf8[kMaxExcludePatternLen] = {};
                size_t start = 0;
                size_t end = keyLen;
                while (start < end && (p[start] == L' ' || p[start] == L'\t')) ++start;
                while (end > start && (p[end - 1] == L' ' || p[end - 1] == L'\t')) --end;
                if (end > start) {
                    const int n = WideCharToMultiByte(CP_UTF8, 0, p + start, static_cast<int>(end - start),
                                                      keyUtf8, static_cast<int>(kMaxExcludePatternLen - 1), nullptr, nullptr);
                    if (n > 0) {
                        keyUtf8[n] = '\0';
                        std::memcpy(g_excludePatterns[g_excludeCount++], keyUtf8, static_cast<size_t>(n) + 1);
                    }
                }
            }
            p += len + 1;
        }
    }
}

void FormatAddress(char* out, size_t cap, uint64_t rip) {
    if (g_exeBase && rip >= g_exeBase && rip < g_exeEnd)
        std::snprintf(out, cap, "exe+0x%llX", static_cast<unsigned long long>(rip - g_exeBase));
    else
        std::snprintf(out, cap, "0x%016llX", static_cast<unsigned long long>(rip));
}

// Log periódico (a cada 5 s): mostra se o jogo está preso num laço de traps, mesmo que seja
// encerrado à força (DLL_PROCESS_DETACH não roda nesse caso).
bool LogStatsNow() {
    if (!g_logEnabled || !g_initialized.load(std::memory_order_acquire)) return false;
    const uint64_t now = GetTickCount64();
    uint64_t last = g_lastStatsTick.load(std::memory_order_relaxed);
    // A cada 5 s nos primeiros 5 min (carregamento/tela preta), depois a cada 30 s.
    const uint64_t interval = (now - g_startTick) < 300000 ? 5000 : 30000;
    if (now - last < interval) return false;
    if (!g_lastStatsTick.compare_exchange_strong(last, now)) return false;
    const double secs = last ? static_cast<double>(now - last) / 1000.0 : 1.0;

    const uint64_t traps = g_trapTotal.load();
    const hotpatch::Stats hs = hotpatch::GetStats();
    const uint64_t dTraps = traps - g_statsLastTraps.exchange(traps);
    const uint64_t dGeneric = hs.genericCalls - g_statsLastGeneric.exchange(hs.genericCalls);
    char msg[512];
    std::snprintf(msg, sizeof(msg),
                  "[stats] traps(#UD)=%llu (%.0f/s) | stub generico=%llu (%.0f/s) | sites: nativos=%llu genericos=%llu "
                  "(curtos realocados=%llu cavernas=%llu) so-excecao=%llu revertidos=%llu | falhas=%llu",
                  static_cast<unsigned long long>(traps), dTraps / secs, static_cast<unsigned long long>(hs.genericCalls),
                  dGeneric / secs, static_cast<unsigned long long>(hs.nativeSites),
                  static_cast<unsigned long long>(hs.genericSites), static_cast<unsigned long long>(hs.relocatedSites),
                  static_cast<unsigned long long>(hs.caveSites),
                  static_cast<unsigned long long>(hs.unpatchableSites),
                  static_cast<unsigned long long>(hs.revertedSites), static_cast<unsigned long long>(g_failures.load()));
    LogLine(msg);

    hotpatch::HotSite top[20];
    const size_t n = hotpatch::TopSites(top, 20);
    static const char* kKind[] = {"excecao", "nativo", "generico", "revertido"};
    for (size_t i = 0; i < n; ++i) {
        char where[48];
        FormatAddress(where, sizeof(where), top[i].rip);
        std::snprintf(msg, sizeof(msg), "[stats]   quente #%zu %s %-14s %llu execucoes emuladas (%s)", i + 1, where,
                      MnemonicName(top[i].mnemonic), static_cast<unsigned long long>(top[i].hits),
                      kKind[top[i].kind < 4 ? top[i].kind : 0]);
        LogLine(msg);
    }
    return true;
}

void MaybeLogStats() {
    // v2.8: sem consulta de thread (v2.7 fazia 2 syscalls a cada 4096 chamadas do stub genérico). Com Log=1 o
    // watchdog escreve o log; esta rota só roda com Log=1 sem watchdog e usa apenas GetTickCount64 (user-mode).
    if (!g_watchdogRunning.load(std::memory_order_relaxed)) LogStatsNow();
}

// ---------------------------------------------------------------------------------------------
// Watchdog: amostra onde as threads que mais gastam CPU estão (RIP -> módulo+offset). Mostra no log
// um laço infinito mesmo que ele esteja em código nativo/stub, sem nenhuma exceção acontecendo.
// ---------------------------------------------------------------------------------------------
struct ThreadCpu {
    DWORD tid;
    uint64_t cpu100ns;
};
constexpr size_t kMaxTrackedThreads = 1024;
ThreadCpu g_prevCpu[kMaxTrackedThreads];
size_t g_prevCount = 0;

void DescribeAddress(char* out, size_t cap, uint64_t rip) {
    if (hotpatch::IsStubAddress(rip)) {
        std::snprintf(out, cap, "stub UltraFX (0x%016llX)", static_cast<unsigned long long>(rip));
        return;
    }
    HMODULE mod = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(rip), &mod) &&
        mod) {
        wchar_t path[MAX_PATH] = {};
        GetModuleFileNameW(mod, path, MAX_PATH);
        const wchar_t* name = wcsrchr(path, L'\\');
        name = name ? name + 1 : path;
        std::snprintf(out, cap, "%ls+0x%llX", name, static_cast<unsigned long long>(rip - reinterpret_cast<uint64_t>(mod)));
        return;
    }
    std::snprintf(out, cap, "0x%016llX", static_cast<unsigned long long>(rip));
}

void SampleBusyThreads() {
    struct Busy {
        DWORD tid;
        uint64_t delta;
        uint64_t rip;
    };
    Busy busy[5] = {};
    size_t nBusy = 0;
    ThreadCpu cur[kMaxTrackedThreads];
    size_t nCur = 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    const DWORD pid = GetCurrentProcessId(), self = GetCurrentThreadId();
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    for (BOOL ok = Thread32First(snap, &te); ok && nCur < kMaxTrackedThreads; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == self) continue;
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION, FALSE,
                               te.th32ThreadID);
        if (!th) continue;
        if (IsRealtimeAudioThreadHandle(th)) {
            CloseHandle(th);
            continue;
        }
        FILETIME c, e, k, u;
        uint64_t cpu = 0;
        if (GetThreadTimes(th, &c, &e, &k, &u))
            cpu = ((static_cast<uint64_t>(k.dwHighDateTime) << 32) | k.dwLowDateTime) +
                  ((static_cast<uint64_t>(u.dwHighDateTime) << 32) | u.dwLowDateTime);
        cur[nCur++] = {te.th32ThreadID, cpu};
        uint64_t prev = 0;
        for (size_t i = 0; i < g_prevCount; ++i)
            if (g_prevCpu[i].tid == te.th32ThreadID) prev = g_prevCpu[i].cpu100ns;
        const uint64_t delta = cpu > prev ? cpu - prev : 0;
        if (delta < 10000 * 200) {  // < 200 ms de CPU no intervalo: não interessa
            CloseHandle(th);
            continue;
        }
        // Entre Suspend e Resume: só GetThreadContext (nada que possa precisar de um lock da thread parada).
        uint64_t rip = 0;
        if (SuspendThread(th) != static_cast<DWORD>(-1)) {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(th, &ctx)) rip = ctx.Rip;
            ResumeThread(th);
        }
        CloseHandle(th);
        size_t pos = nBusy < 5 ? nBusy++ : 5;
        if (pos == 5) {
            if (delta <= busy[4].delta) continue;
            pos = 4;
        }
        while (pos > 0 && busy[pos - 1].delta < delta) {
            busy[pos] = busy[pos - 1];
            --pos;
        }
        busy[pos] = {te.th32ThreadID, delta, rip};
    }
    CloseHandle(snap);
    std::memcpy(g_prevCpu, cur, nCur * sizeof(ThreadCpu));
    g_prevCount = nCur;

    for (size_t i = 0; i < nBusy; ++i) {
        char where[160];
        DescribeAddress(where, sizeof(where), busy[i].rip);
        char msg[320];
        std::snprintf(msg, sizeof(msg), "[stats]   thread %lu: %llu ms de CPU no intervalo, executando em %s", busy[i].tid,
                      static_cast<unsigned long long>(busy[i].delta / 10000), where);
        LogLine(msg);
    }
}

DWORD WINAPI WatchdogThread(LPVOID) {
    for (;;) {
        Sleep(1000);
        if (LogStatsNow()) SampleBusyThreads();
    }
}

// v2.8: instala os stubs dos sites frios enfileirados por threads de áudio (fora do caminho de áudio).
DWORD WINAPI PatcherThread(LPVOID) {
    for (;;) {
        Sleep(5);
        hotpatch::DrainDeferred();
    }
}

void CountEmulated(uint32_t mnemonic, uint32_t group) {
    g_emulatedTotal.fetch_add(1, std::memory_order_relaxed);
    if (const int gi = GroupIndex(group); gi >= 0) g_emulatedByGroup[gi].fetch_add(1, std::memory_order_relaxed);
    if (mnemonic <= ZYDIS_MNEMONIC_MAX_VALUE) g_mnemonicCounts[mnemonic].fetch_add(1, std::memory_order_relaxed);
}

// Versão do stub genérico (caminho quente, várias threads): contagem aproximada sem LOCK.
inline void BumpApprox(std::atomic<uint64_t>& c) { c.store(c.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed); }
void CountEmulatedApprox(uint32_t mnemonic, uint32_t group) {
    BumpApprox(g_emulatedTotal);
    if (const int gi = GroupIndex(group); gi >= 0) BumpApprox(g_emulatedByGroup[gi]);
    if (mnemonic <= ZYDIS_MNEMONIC_MAX_VALUE) BumpApprox(g_mnemonicCounts[mnemonic]);
}

// ---------------------------------------------------------------------------------------------
// v2.6: patch antecipado. O .exe é varrido no DllMain (o runtime é a 1ª importação: nenhuma thread do jogo
// executou código do .exe ainda). As DLLs do jogo são varridas na notificação de carga (antes de o
// código delas ser usado por outra thread).
// ---------------------------------------------------------------------------------------------
struct LdrUnicode {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
};
struct LdrNotification {
    ULONG Flags;
    const LdrUnicode* FullDllName;
    const LdrUnicode* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};
using LdrNotifyFn = VOID(CALLBACK*)(ULONG, const LdrNotification*, PVOID);

void EagerLog(const char* what, uint64_t sites, uint64_t t0) {
    const hotpatch::Stats hs = hotpatch::GetStats();
    char msg[300];
    std::snprintf(msg, sizeof(msg), "[eager] %s: %llu sites patcheados em %llu ms (total antecipado=%llu, funcoes ignoradas=%llu, nativos=%llu genericos=%llu cavernas=%llu)",
                  what, static_cast<unsigned long long>(sites), static_cast<unsigned long long>(GetTickCount64() - t0),
                  static_cast<unsigned long long>(hs.eagerSites), static_cast<unsigned long long>(hs.eagerSkipped),
                  static_cast<unsigned long long>(hs.nativeSites), static_cast<unsigned long long>(hs.genericSites),
                  static_cast<unsigned long long>(hs.caveSites));
    LogLine(msg);
}

VOID CALLBACK OnDllNotification(ULONG reason, const LdrNotification* n, PVOID) {
    if (reason != 1 /*LDR_DLL_NOTIFICATION_REASON_LOADED*/ || !n || !n->DllBase || !n->FullDllName || !n->FullDllName->Buffer) return;
    if (n->DllBase == reinterpret_cast<PVOID>(g_module)) return;
    const size_t chars = n->FullDllName->Length / sizeof(wchar_t);
    if (g_gameDirLen == 0 || chars <= g_gameDirLen) return;
    if (_wcsnicmp(n->FullDllName->Buffer, g_gameDir, g_gameDirLen) != 0) return;  // só DLLs da pasta do jogo
    wchar_t baseW[128] = {};
    if (n->BaseDllName && n->BaseDllName->Buffer && n->BaseDllName->Length > 0) {
        const size_t nChars = std::min<size_t>(n->BaseDllName->Length / sizeof(wchar_t), 127);
        std::memcpy(baseW, n->BaseDllName->Buffer, nChars * sizeof(wchar_t));
        baseW[nChars] = L'\0';
    } else {
        const size_t fullChars = std::min<size_t>(chars, 511);
        wchar_t fullW[512] = {};
        std::memcpy(fullW, n->FullDllName->Buffer, fullChars * sizeof(wchar_t));
        fullW[fullChars] = L'\0';
        const wchar_t* slash = wcsrchr(fullW, L'\\');
        wcsncpy(baseW, slash ? slash + 1 : fullW, 127);
    }
    if (IsDllExcludedByNameW(baseW)) {
        g_eagerExcludedDlls.fetch_add(1, std::memory_order_relaxed);
        hotpatch::ExcludeRange(reinterpret_cast<uint64_t>(n->DllBase), n->SizeOfImage);
        char name[128] = {};
        for (int i = 0; i < 127 && baseW[i]; ++i) name[i] = static_cast<char>(baseW[i]);
        char msg[220];
        std::snprintf(msg, sizeof(msg), "[eager] ignorado (ExcludeDLLs): %s", name);
        LogLine(msg);
        return;
    }
    const uint64_t t0 = GetTickCount64();
    const size_t sites = hotpatch::EagerPatchModule(n->DllBase);
    if (sites) {
        char name[128] = {};
        for (int i = 0; i < 127 && baseW[i]; ++i) name[i] = static_cast<char>(baseW[i]);
        EagerLog(name, sites, t0);
    }
}

void EagerStart() {
    if (HMODULE exe = GetModuleHandleW(nullptr)) {
        wchar_t path[MAX_PATH * 2] = {};
        const DWORD len = GetModuleFileNameW(exe, path, MAX_PATH * 2);
        if (len > 0 && len < MAX_PATH * 2) {
            if (wchar_t* slash = wcsrchr(path, L'\\')) {
                g_gameDirLen = static_cast<size_t>(slash - path) + 1;
                std::memcpy(g_gameDir, path, g_gameDirLen * sizeof(wchar_t));
            }
        }
        const uint64_t t0 = GetTickCount64();
        const size_t sites = hotpatch::EagerPatchModule(exe);
        EagerLog("CONTROL exe", sites, t0);
    }
    if (HMODULE nt = GetModuleHandleW(L"ntdll.dll")) {
        using RegFn = LONG(NTAPI*)(ULONG, LdrNotifyFn, PVOID, PVOID*);
        if (auto reg = reinterpret_cast<RegFn>(GetProcAddress(nt, "LdrRegisterDllNotification"))) {
            PVOID cookie = nullptr;
            reg(0, reinterpret_cast<LdrNotifyFn>(&OnDllNotification), nullptr, &cookie);
        }
    }
}

BOOL CALLBACK LazyInitCallback(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t name[64] = {};
    std::swprintf(name, 64, L"Local\\UltraFXReborn_Runtime_%lu", GetCurrentProcessId());
    g_instanceMutex = CreateMutexW(nullptr, FALSE, name);
    if (g_instanceMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(g_instanceMutex);
        g_instanceMutex = nullptr;
        g_duplicateInstance.store(true, std::memory_order_release);
        g_initialized.store(true, std::memory_order_release);
        return TRUE;
    }

    ResolveNtQueryInfoThread();
    LoadConfig();
    if (HMODULE exe = GetModuleHandleW(nullptr)) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe);
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<const uint8_t*>(exe) + dos->e_lfanew);
        g_exeBase = reinterpret_cast<uintptr_t>(exe);
        g_exeEnd = g_exeBase + nt->OptionalHeader.SizeOfImage;
    }
    bool hotPatchOk = false;
    if (g_hotPatchEnabled) {
        hotpatch::Options opt;
        opt.nativeFma = g_nativeFma;
        opt.relocateShort = g_relocateShort;
        hotPatchOk = hotpatch::Init(opt, &g_enabledGroups);
        hotpatch::SetCallbacks(&MaybeLogStats, &CountEmulatedApprox);
    }
    char msg[440];
    std::snprintf(msg, sizeof(msg),
                  "UltraFX Reborn runtime v2.8 ativo (pid %lu). Grupos: AVX2=%d F16C=%d FMA=%d BMI1=%d BMI2=%d LZCNT=%d MOVBE=%d CPUID=%d. XSTATE=%s HotPatch=%s NativeFma=%d AudioProtect=%d ExcludeDLLs=%zu",
                  GetCurrentProcessId(),
                  (g_enabledGroups & kGroupAVX2) ? 1 : 0, (g_enabledGroups & kGroupF16C) ? 1 : 0,
                  (g_enabledGroups & kGroupFMA) ? 1 : 0, (g_enabledGroups & kGroupBMI1) ? 1 : 0,
                  (g_enabledGroups & kGroupBMI2) ? 1 : 0, (g_enabledGroups & kGroupLZCNT) ? 1 : 0,
                  (g_enabledGroups & kGroupMOVBE) ? 1 : 0, (g_enabledGroups & kGroupCPUID) ? 1 : 0,
                  XStateApisAvailable() ? "sim" : "NAO (apenas 128 bits)",
                  hotPatchOk ? "sim" : (g_hotPatchEnabled ? "NAO (CPU/SO sem XSAVE+AVX)" : "desligado"),
                  g_nativeFma ? 1 : 0, g_audioProtectEnabled ? 1 : 0, g_excludeCount);
    LogLine(msg);
    g_startTick = GetTickCount64();
    if (hotPatchOk && g_eagerEnabled) EagerStart();
    g_lastStatsTick.store(g_startTick, std::memory_order_relaxed);
    g_initialized.store(true, std::memory_order_release);
    if (hotPatchOk) {
        if (HANDLE t = CreateThread(nullptr, 64 * 1024, &PatcherThread, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr)) {
            SetThreadPriority(t, THREAD_PRIORITY_BELOW_NORMAL);
            CloseHandle(t);
        }
    }
    if (g_logEnabled) {
        // Pode estar sob o Loader Lock (primeira exceção durante o DllMain de outra DLL): só cria, nunca espera.
        g_watchdogRunning.store(true, std::memory_order_relaxed);
        if (HANDLE t = CreateThread(nullptr, 64 * 1024, &WatchdogThread, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr))
            CloseHandle(t);
        else
            g_watchdogRunning.store(false, std::memory_order_relaxed);
    }
    return TRUE;
}

void EnsureRuntimeInitialized() {
    if (!g_initialized.load(std::memory_order_acquire)) {
        InitOnceExecuteOnce(&g_initOnce, LazyInitCallback, nullptr, nullptr);
    }
}

void RetryBackoffStep(uint32_t retryCount, bool rtAudio) {
    if (rtAudio) {
        g_rtAudioYieldsAvoided.fetch_add(1, std::memory_order_relaxed);
        _mm_pause();
        return;
    }
    if (retryCount <= 64) {
        SwitchToThread();
    } else {
        Sleep(1);
    }
}

// Repetição limitada de uma instrução num site que está (ou foi) patcheado:
// - Threads normais: ~64 SwitchToThread() e depois até ~2 s de Sleep(1).
// - Threads de áudio em tempo real (MMCSS / THREAD_PRIORITY_HIGHEST): spin curto via _mm_pause(),
//   sem SwitchToThread() nem Sleep(), caindo logo no caminho lock-free AVX1/SSE4.2.
bool RetryPatchedSite(uint64_t rip, bool rtAudio) {
    if (!hotpatch::ShouldRetry(rip)) {
        t_retryRip = 0;
        t_retryCount = 0;
        return false;
    }
    if (t_retryRip == rip) {
        ++t_retryCount;
    } else {
        t_retryRip = rip;
        t_retryCount = 1;
    }
    if (rtAudio) {
        if (t_retryCount <= 256) {
            RetryBackoffStep(t_retryCount, true);
            return true;
        }
        t_retryRip = 0;
        t_retryCount = 0;
        return false;
    }
    if (t_retryCount <= 2000) {
        RetryBackoffStep(t_retryCount, false);
        return true;
    }
    t_retryRip = 0;
    t_retryCount = 0;
    return false;
}

LONG CALLBACK UfrVectoredHandler(PEXCEPTION_POINTERS info) {
    if (!info || !info->ExceptionRecord || !info->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;

    // Recuperação rápida sem syscall para leituras/escritas internas de SafeMemory.
    if (info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        volatile uint64_t* slot = SafeMemRecoverSlot();
        const uint64_t recover = *slot;
        if (recover != 0) {
            *slot = 0;
            info->ContextRecord->Rip = recover;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const DWORD excCode = info->ExceptionRecord->ExceptionCode;
    if (excCode == EXCEPTION_BREAKPOINT) {
        // int3 temporário do protocolo de hot-patch: outra thread está escrevendo o JMP. Repete.
        const auto addr = reinterpret_cast<uint64_t>(info->ExceptionRecord->ExceptionAddress);
        if (hotpatch::ShouldRetry(addr)) {
            info->ContextRecord->Rip = addr;
            RetryBackoffStep(1, IsRealtimeAudioThread());
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (excCode != EXCEPTION_ILLEGAL_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
    if (t_inHandler) return EXCEPTION_CONTINUE_SEARCH;  // nunca reentra (falha dentro do próprio emulador)

    const bool rtAudio = IsRealtimeAudioThread();

    // #UD num site já patcheado: esta thread buscou bytes antigos/intermediários. Repete (com limite).
    if (RetryPatchedSite(info->ContextRecord->Rip, rtAudio)) return EXCEPTION_CONTINUE_EXECUTION;

    EnsureRuntimeInitialized();
    if (g_duplicateInstance.load(std::memory_order_acquire)) return EXCEPTION_CONTINUE_SEARCH;

    t_inHandler = true;
    CONTEXT* ctx = info->ContextRecord;
    LONG verdict = EXCEPTION_CONTINUE_SEARCH;

    uint8_t code[15];
    const size_t code_size = ReadFaultingCode(code, ctx->Rip, sizeof(code));
    if (code_size > 0) {
        EmuState st;
        LoadState(ctx, st);
        st.enabledGroups = g_enabledGroups;
        const uint64_t faultRip = ctx->Rip;
        const EmuResult r = Emulate(st, code, code_size);
        if (r.status == EmuStatus::Ok) {
            StoreState(ctx, st);
            CountEmulated(r.mnemonic, r.group);
            g_trapTotal.fetch_add(1, std::memory_order_relaxed);
            if (rtAudio) g_rtAudioFastPathHits.fetch_add(1, std::memory_order_relaxed);
            // Próximas execuções deste endereço não passam mais pelo kernel (stub nativo/genérico).
            if (const uint64_t resume = hotpatch::OnEmulated(faultRip, code, code_size, rtAudio)) ctx->Rip = resume;
            verdict = EXCEPTION_CONTINUE_EXECUTION;
        } else if (hotpatch::ShouldRetry(faultRip) && RetryPatchedSite(faultRip, rtAudio)) {
            // v2.6: outra thread concluiu o patch entre o #UD e a leitura dos bytes (o VEH viu um JMP/int3).
            // Na v2.5 isto devolvia CONTINUE_SEARCH e derrubava o jogo (0xC000001D ao apertar ESC).
            verdict = EXCEPTION_CONTINUE_EXECUTION;
        } else {
            g_failures.fetch_add(1, std::memory_order_relaxed);
            if (g_failureLogBudget.load() > 0) {
                g_failureLogBudget.fetch_sub(1);
                char hex[64] = {};
                for (size_t i = 0; i < code_size && i < 15; ++i) std::snprintf(hex + i * 3, 4, "%02X ", code[i]);
                char msg[384];
                std::snprintf(msg, sizeof(msg), "NAO EMULADA em RIP=0x%016llX: %s (%s) bytes=[%s]",
                              static_cast<unsigned long long>(ctx->Rip), MnemonicName(r.mnemonic), StatusName(r.status), hex);
                LogLine(msg);
            }
        }
    }

    if (!rtAudio) MaybeLogStats();
    t_inHandler = false;
    return verdict;
}

void WriteSummary() {
    char msg[320];
    std::snprintf(msg, sizeof(msg),
                  "Encerrando: %llu instrucoes emuladas (AVX2=%llu F16C=%llu FMA=%llu BMI1=%llu BMI2=%llu LZCNT=%llu MOVBE=%llu CPUID=%llu), %llu falhas",
                  static_cast<unsigned long long>(g_emulatedTotal.load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[0].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[1].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[2].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[3].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[4].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[5].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[6].load()),
                  static_cast<unsigned long long>(g_emulatedByGroup[7].load()),
                  static_cast<unsigned long long>(g_failures.load()));
    LogLine(msg);
    LogLine("  (contagens abaixo: so o caminho por excecao; execucoes via stub estao nas linhas [stats] quente #N)");
    for (int m = 0; m <= ZYDIS_MNEMONIC_MAX_VALUE; ++m) {
        const uint64_t n = g_mnemonicCounts[m].load();
        if (!n) continue;
        std::snprintf(msg, sizeof(msg), "  %-16s %llu", MnemonicName(static_cast<uint32_t>(m)), static_cast<unsigned long long>(n));
        LogLine(msg);
    }
}

}  // namespace

extern "C" {

// Importada pelos binários patcheados (a importação força o loader a carregar a DLL cedo).
__declspec(dllexport) int UfrInit() {
    EnsureRuntimeInitialized();
    return g_vehHandle != nullptr ? 1 : 0;
}

__declspec(dllexport) unsigned long long UfrGetEmulatedCount() { return g_emulatedTotal.load(); }

__declspec(dllexport) unsigned long long UfrGetFailureCount() { return g_failures.load(); }

// Ganchos de teste (harness isolado): patch antecipado de um módulo mapeado e estatísticas.
__declspec(dllexport) unsigned long long UfrEagerPatchModule(const void* base) { return hotpatch::EagerPatchModule(base); }
__declspec(dllexport) int UfrSiteKind(unsigned long long rip) { return hotpatch::SiteKindAt(rip); }
__declspec(dllexport) unsigned long long UfrEagerPatchRange(unsigned long long b, unsigned long long e) { return hotpatch::EagerPatchRange(b, e); }
__declspec(dllexport) void UfrGetHotStats(unsigned long long* out6) {
    const hotpatch::Stats hs = hotpatch::GetStats();
    out6[0] = hs.nativeSites; out6[1] = hs.genericSites; out6[2] = hs.unpatchableSites;
    out6[3] = hs.caveSites; out6[4] = hs.relocatedSites; out6[5] = hs.eagerSkipped;
    out6[6] = hs.profTicks[0]; out6[7] = hs.profTicks[1]; out6[8] = hs.profTicks[2];
}

__declspec(dllexport) int UfrIsRealtimeAudioThread() {
    EnsureRuntimeInitialized();
    return IsRealtimeAudioThreadUncached() ? 1 : 0;
}

// v2.8 (testes): classificação em cache usada pelo VEH + contadores de consultas ao kernel / boosts.
__declspec(dllexport) int UfrIsRealtimeAudioThreadCached() {
    EnsureRuntimeInitialized();
    return IsRealtimeAudioThread() ? 1 : 0;
}
__declspec(dllexport) unsigned long long UfrGetRtQueryCount() { return t_rtQueryCount; }  // da thread chamadora
__declspec(dllexport) unsigned long long UfrGetRtBoostCount() { return g_rtBoostCount.load(std::memory_order_relaxed); }
__declspec(dllexport) const void* UfrGetThunkBase() { return hotpatch::ThunkBase(); }
__declspec(dllexport) void UfrExcludeRange(unsigned long long base, unsigned long long size) { hotpatch::ExcludeRange(base, size); }
__declspec(dllexport) unsigned long long UfrDrainDeferred() { return hotpatch::DrainDeferred(); }

__declspec(dllexport) int UfrIsDllExcluded(const char* filename) {
    EnsureRuntimeInitialized();
    return IsDllExcludedByName(filename) ? 1 : 0;
}

__declspec(dllexport) int UfrTestRetryBackoff(int iterations) {
    EnsureRuntimeInitialized();
    const bool rt = IsRealtimeAudioThread();
    const int n = iterations < 1 ? 1 : (iterations > 256 ? 256 : iterations);
    for (int i = 0; i < n; ++i) RetryBackoffStep(static_cast<uint32_t>(i + 1), rt);
    return rt ? 1 : 0;
}

__declspec(dllexport) void UfrGetAudioProtectStats(unsigned long long* out4) {
    if (!out4) return;
    out4[0] = g_rtAudioFastPathHits.load(std::memory_order_relaxed);
    out4[1] = g_rtAudioYieldsAvoided.load(std::memory_order_relaxed);
    out4[2] = g_eagerExcludedDlls.load(std::memory_order_relaxed);
    out4[3] = g_audioProtectEnabled ? 1ull : 0ull;
}

__declspec(dllexport) unsigned int UfrGetVersion() { return 0x00020800u; }

}  // extern "C"

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            g_module = instance;
            // v2.8: sem DisableThreadLibraryCalls: precisamos de DLL_THREAD_ATTACH (boost de threads de áudio).
            g_vehHandle = AddVectoredExceptionHandler(1, UfrVectoredHandler);
            SetSafeMemVehActive(g_vehHandle != nullptr);
            // v2.6: inicializa já aqui (como importação do .exe o DllMain roda antes de qualquer thread do
            // jogo): lê o ini, instala os stubs de TODO o .exe e registra a notificação de carga de DLLs.
            // Só usa kernel32/ntdll (arquivos, VirtualAlloc/Protect): nada que dependa do Loader Lock.
            EnsureRuntimeInitialized();
            break;
        case DLL_PROCESS_DETACH:
            SetSafeMemVehActive(false);
            if (g_vehHandle) {
                if (g_initialized.load(std::memory_order_acquire) && !g_duplicateInstance.load(std::memory_order_acquire)) {
                    WriteSummary();
                }
                if (reserved == nullptr) RemoveVectoredExceptionHandler(g_vehHandle);
            }
            if (g_instanceMutex) CloseHandle(g_instanceMutex);
            break;
        case DLL_THREAD_ATTACH:
            // Uma vez por thread (zero custo no caminho quente). Só pega threads já elevadas antes de iniciarem
            // (CREATE_SUSPENDED + SetThreadPriority, ou herança); quem se eleva depois (MMCSS) é tratado pela
            // classificação em cache no VEH.
            if (g_audioProtectEnabled && g_initialized.load(std::memory_order_acquire)) {
                const int prio = GetThreadPriority(GetCurrentThread());
                if (prio == THREAD_PRIORITY_ABOVE_NORMAL || prio == THREAD_PRIORITY_HIGHEST) {
                    if (SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL))
                        g_rtBoostCount.fetch_add(1, std::memory_order_relaxed);
                }
            }
            break;
        default: break;
    }
    return TRUE;
}
