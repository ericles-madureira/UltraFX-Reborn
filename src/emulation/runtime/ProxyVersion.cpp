// Loader-safe proxy DLL for version.dll (100% export forwarding + lazy ufr_runtime.dll load).
// Rename output ufr_proxy_version.dll -> version.dll alongside target EXE to use without PE patching.

#include <windows.h>

#include <cstring>
#include <cwchar>

namespace {

HMODULE g_self = nullptr;
HMODULE g_realVersion = nullptr;
HMODULE g_ufrRuntime = nullptr;
INIT_ONCE g_proxyInitOnce = INIT_ONCE_STATIC_INIT;

#if defined(__MINGW32__)
using VerStrA = LPSTR;
using VerStrW = LPWSTR;
#else
using VerStrA = LPCSTR;
using VerStrW = LPCWSTR;
#endif

template <class Fn>
Fn Resolve(HMODULE mod, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
}

using FnGetFileVersionInfoA = BOOL(WINAPI*)(LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoByHandle = DWORD(WINAPI*)(DWORD, HANDLE, PVOID*, PDWORD);
using FnGetFileVersionInfoExA = BOOL(WINAPI*)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoExW = BOOL(WINAPI*)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoSizeA = DWORD(WINAPI*)(LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExA = DWORD(WINAPI*)(DWORD, LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExW = DWORD(WINAPI*)(DWORD, LPCWSTR, LPDWORD);
using FnGetFileVersionInfoSizeW = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
using FnGetFileVersionInfoW = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
using FnVerFindFileA = DWORD(WINAPI*)(DWORD, VerStrA, VerStrA, VerStrA, LPSTR, PUINT, LPSTR, PUINT);
using FnVerFindFileW = DWORD(WINAPI*)(DWORD, VerStrW, VerStrW, VerStrW, LPWSTR, PUINT, LPWSTR, PUINT);
using FnVerInstallFileA = DWORD(WINAPI*)(DWORD, VerStrA, VerStrA, VerStrA, VerStrA, VerStrA, LPSTR, PUINT);
using FnVerInstallFileW = DWORD(WINAPI*)(DWORD, VerStrW, VerStrW, VerStrW, VerStrW, VerStrW, LPWSTR, PUINT);
using FnVerLanguageNameA = DWORD(WINAPI*)(DWORD, LPSTR, DWORD);
using FnVerLanguageNameW = DWORD(WINAPI*)(DWORD, LPWSTR, DWORD);
using FnVerQueryValueA = BOOL(WINAPI*)(LPCVOID, LPCSTR, LPVOID*, PUINT);
using FnVerQueryValueW = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

struct VersionApi {
    FnGetFileVersionInfoA pGetFileVersionInfoA;
    FnGetFileVersionInfoByHandle pGetFileVersionInfoByHandle;
    FnGetFileVersionInfoExA pGetFileVersionInfoExA;
    FnGetFileVersionInfoExW pGetFileVersionInfoExW;
    FnGetFileVersionInfoSizeA pGetFileVersionInfoSizeA;
    FnGetFileVersionInfoSizeExA pGetFileVersionInfoSizeExA;
    FnGetFileVersionInfoSizeExW pGetFileVersionInfoSizeExW;
    FnGetFileVersionInfoSizeW pGetFileVersionInfoSizeW;
    FnGetFileVersionInfoW pGetFileVersionInfoW;
    FnVerFindFileA pVerFindFileA;
    FnVerFindFileW pVerFindFileW;
    FnVerInstallFileA pVerInstallFileA;
    FnVerInstallFileW pVerInstallFileW;
    FnVerLanguageNameA pVerLanguageNameA;
    FnVerLanguageNameW pVerLanguageNameW;
    FnVerQueryValueA pVerQueryValueA;
    FnVerQueryValueW pVerQueryValueW;
};

VersionApi g_api{};

BOOL CALLBACK InitProxyCallback(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t sysDir[MAX_PATH * 2] = {};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        wcsncat(sysDir, L"\\version.dll", MAX_PATH * 2 - n - 1);
        g_realVersion = LoadLibraryW(sysDir);
    }
    if (g_realVersion) {
        g_api.pGetFileVersionInfoA = Resolve<FnGetFileVersionInfoA>(g_realVersion, "GetFileVersionInfoA");
        g_api.pGetFileVersionInfoByHandle = Resolve<FnGetFileVersionInfoByHandle>(g_realVersion, "GetFileVersionInfoByHandle");
        g_api.pGetFileVersionInfoExA = Resolve<FnGetFileVersionInfoExA>(g_realVersion, "GetFileVersionInfoExA");
        g_api.pGetFileVersionInfoExW = Resolve<FnGetFileVersionInfoExW>(g_realVersion, "GetFileVersionInfoExW");
        g_api.pGetFileVersionInfoSizeA = Resolve<FnGetFileVersionInfoSizeA>(g_realVersion, "GetFileVersionInfoSizeA");
        g_api.pGetFileVersionInfoSizeExA = Resolve<FnGetFileVersionInfoSizeExA>(g_realVersion, "GetFileVersionInfoSizeExA");
        g_api.pGetFileVersionInfoSizeExW = Resolve<FnGetFileVersionInfoSizeExW>(g_realVersion, "GetFileVersionInfoSizeExW");
        g_api.pGetFileVersionInfoSizeW = Resolve<FnGetFileVersionInfoSizeW>(g_realVersion, "GetFileVersionInfoSizeW");
        g_api.pGetFileVersionInfoW = Resolve<FnGetFileVersionInfoW>(g_realVersion, "GetFileVersionInfoW");
        g_api.pVerFindFileA = Resolve<FnVerFindFileA>(g_realVersion, "VerFindFileA");
        g_api.pVerFindFileW = Resolve<FnVerFindFileW>(g_realVersion, "VerFindFileW");
        g_api.pVerInstallFileA = Resolve<FnVerInstallFileA>(g_realVersion, "VerInstallFileA");
        g_api.pVerInstallFileW = Resolve<FnVerInstallFileW>(g_realVersion, "VerInstallFileW");
        g_api.pVerLanguageNameA = Resolve<FnVerLanguageNameA>(g_realVersion, "VerLanguageNameA");
        g_api.pVerLanguageNameW = Resolve<FnVerLanguageNameW>(g_realVersion, "VerLanguageNameW");
        g_api.pVerQueryValueA = Resolve<FnVerQueryValueA>(g_realVersion, "VerQueryValueA");
        g_api.pVerQueryValueW = Resolve<FnVerQueryValueW>(g_realVersion, "VerQueryValueW");
    }

    // Carrega ufr_runtime.dll irmã fora do Loader Lock.
    HMODULE existing = GetModuleHandleW(L"ufr_runtime.dll");
    if (!existing && g_self) {
        wchar_t rtPath[MAX_PATH * 2] = {};
        const DWORD len = GetModuleFileNameW(g_self, rtPath, MAX_PATH * 2);
        if (len > 0 && len < MAX_PATH * 2) {
            if (wchar_t* slash = wcsrchr(rtPath, L'\\')) {
                const size_t rem = MAX_PATH * 2 - static_cast<size_t>((slash + 1) - rtPath);
                if (rem > 16) {
                    std::memcpy(slash + 1, L"ufr_runtime.dll", 16 * sizeof(wchar_t));
                    g_ufrRuntime = LoadLibraryW(rtPath);
                    existing = g_ufrRuntime;
                }
            }
        }
    }
    if (existing) {
        using FnUfrInit = int (*)();
        if (auto pInit = Resolve<FnUfrInit>(existing, "UfrInit")) {
            pInit();
        }
    }
    return TRUE;
}

inline void EnsureProxyLoaded() {
    InitOnceExecuteOnce(&g_proxyInitOnce, InitProxyCallback, nullptr, nullptr);
}

}  // namespace

extern "C" {

BOOL WINAPI GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoA ? g_api.pGetFileVersionInfoA(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI GetFileVersionInfoByHandle(DWORD dwFlags, HANDLE hFile, PVOID* lplpData, PDWORD pdwSize) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoByHandle ? g_api.pGetFileVersionInfoByHandle(dwFlags, hFile, lplpData, pdwSize) : 0;
}

BOOL WINAPI GetFileVersionInfoExA(DWORD dwFlags, LPCSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoExA ? g_api.pGetFileVersionInfoExA(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI GetFileVersionInfoExW(DWORD dwFlags, LPCWSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoExW ? g_api.pGetFileVersionInfoExW(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoSizeA ? g_api.pGetFileVersionInfoSizeA(lptstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeExA(DWORD dwFlags, LPCSTR lpwstrFilename, LPDWORD lpdwHandle) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoSizeExA ? g_api.pGetFileVersionInfoSizeExA(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeExW(DWORD dwFlags, LPCWSTR lpwstrFilename, LPDWORD lpdwHandle) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoSizeExW ? g_api.pGetFileVersionInfoSizeExW(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoSizeW ? g_api.pGetFileVersionInfoSizeW(lptstrFilename, lpdwHandle) : 0;
}

BOOL WINAPI GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    EnsureProxyLoaded();
    return g_api.pGetFileVersionInfoW ? g_api.pGetFileVersionInfoW(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI VerFindFileA(DWORD uFlags, VerStrA szFileName, VerStrA szWinDir, VerStrA szAppDir, LPSTR szCurDir, PUINT lpuCurDirLen,
                          LPSTR szDestDir, PUINT lpuDestDirLen) {
    EnsureProxyLoaded();
    return g_api.pVerFindFileA
               ? g_api.pVerFindFileA(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen)
               : 0;
}

DWORD WINAPI VerFindFileW(DWORD uFlags, VerStrW szFileName, VerStrW szWinDir, VerStrW szAppDir, LPWSTR szCurDir, PUINT lpuCurDirLen,
                          LPWSTR szDestDir, PUINT lpuDestDirLen) {
    EnsureProxyLoaded();
    return g_api.pVerFindFileW
               ? g_api.pVerFindFileW(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen)
               : 0;
}

DWORD WINAPI VerInstallFileA(DWORD uFlags, VerStrA szSrcFileName, VerStrA szDestFileName, VerStrA szSrcDir, VerStrA szDestDir,
                             VerStrA szCurDir, LPSTR szTmpFile, PUINT lpuTmpFileLen) {
    EnsureProxyLoaded();
    return g_api.pVerInstallFileA
               ? g_api.pVerInstallFileA(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen)
               : 0;
}

DWORD WINAPI VerInstallFileW(DWORD uFlags, VerStrW szSrcFileName, VerStrW szDestFileName, VerStrW szSrcDir, VerStrW szDestDir,
                             VerStrW szCurDir, LPWSTR szTmpFile, PUINT lpuTmpFileLen) {
    EnsureProxyLoaded();
    return g_api.pVerInstallFileW
               ? g_api.pVerInstallFileW(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen)
               : 0;
}

DWORD WINAPI VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD cchLang) {
    EnsureProxyLoaded();
    return g_api.pVerLanguageNameA ? g_api.pVerLanguageNameA(wLang, szLang, cchLang) : 0;
}

DWORD WINAPI VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD cchLang) {
    EnsureProxyLoaded();
    return g_api.pVerLanguageNameW ? g_api.pVerLanguageNameW(wLang, szLang, cchLang) : 0;
}

BOOL WINAPI VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    EnsureProxyLoaded();
    return g_api.pVerQueryValueA ? g_api.pVerQueryValueA(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

BOOL WINAPI VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    EnsureProxyLoaded();
    return g_api.pVerQueryValueW ? g_api.pVerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

}  // extern "C"

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = instance;
        DisableThreadLibraryCalls(instance);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
        if (g_ufrRuntime) FreeLibrary(g_ufrRuntime);
        if (g_realVersion) FreeLibrary(g_realVersion);
    }
    return TRUE;
}
