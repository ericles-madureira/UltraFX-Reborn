# UltraFX Reborn

![Version](https://img.shields.io/badge/version-2.8-blue)
![Platform](<https://img.shields.io/badge/platform-Windows%20x64%20(PE32%2B)-lightgrey>)
![Standard](https://img.shields.io/badge/C%2B%2B-20-00599C)
![Target ISA](https://img.shields.io/badge/host%20ISA-AVX1%20%2B%20SSE4.2-green)

**Language:** English | [Português (Brasil)](README.pt-BR.md)

**UltraFX Reborn** is a native Windows x64 (`PE32+`) static PE section patcher and runtime ISA emulator (`C++20`) that enables modern games compiled with **AVX2, FMA3, F16C, BMI1, BMI2, LZCNT, POPCNT, and MOVBE** to run on legacy **AVX1 / SSE4.2** processors (such as **Intel Sandy Bridge / Ivy Bridge** and **AMD FX**).

---

## Architecture Overview

UltraFX Reborn combines a lightweight Dear ImGui + Direct3D 11 desktop frontend (`UltraFXReborn.exe`), a static PE analysis/patching library (`ufr_core`), and an in-process runtime engine (`ufr_runtime.dll`):

```text
+-------------------------------------------------------------------+
| UltraFXReborn.exe (Dear ImGui + DX11 GUI)                         |
|  - CpuDetector: CPUID + XGETBV (OSXSAVE / XCR0 YMM check)         |
|  - PeScanner:   Multi-threaded Zydis x64 disassembly & RVA scan   |
|  - BackupMgr:   SHA-256 verified _UFR_Backup/*.ufrbak + manifest  |
|  - Patcher:     .ufr PE section injection + CE trap patching      |
+-------------------------------------------------------------------+
                                  |
            Injects .ufr import + deploys runtime + ufr_config.ini
                                  v
+-------------------------------------------------------------------+
| ufr_runtime.dll (Compiled for Sandy Bridge: AVX1 + SSE4.2)        |
|  - DllMain:  Registers VEH (0xC000001D / 0xCC) & eager-patches    |
|  - Eager:    .pdata function walk + LdrRegisterDllNotification    |
|              (respects [ExcludeDLLs] to skip audio/signed DLLs)   |
|  - HotPatch: Native AVX1/GPR stubs, 0xCC caves, generic XSTATE    |
|  - MMCSS:    Lock-free, zero-yield fast-path for audio threads    |
|  - FastPath: 2x 128-bit VEX AVX1/SSE4.2 split kernels             |
+-------------------------------------------------------------------+
```

### How It Works

1. **Hardware Diagnostics (`CpuDetector`)**: Queries `CPUID` and `XGETBV(0)` to verify OS `XCR0` YMM state (`AVX1`) and detect missing instruction sets (`AVX2`, `F16C`, `FMA3`, `BMI1`, `BMI2`, `LZCNT`, `MOVBE`).
2. **Multi-Threaded PE32+ Scanner (`PeScanner`)**: Recursively scans the target `.exe` and local `.dll` modules using **Zydis**, recording exact instruction counts, RVAs, `CPUID` sites, and SHA-256 hashes.
3. **Backup & Integrity Manifest (`BackupManager`)**: Before any binary is modified, creates `_UFR_Backup/<relative_path>.ufrbak` and persists `_UFR_Backup/ufr_manifest.json` with original and patched SHA-256 digests.
4. **PE Section Patching (`Patcher`)**:
   - Appends a `.ufr` section containing a relocated Import Directory where `ufr_runtime.dll` (`UfrInit`) is the **first** import descriptor, ensuring the runtime initializes before any game or engine code executes.
   - Replaces `CPUID` (`0F A2 -> CE A2`) and `LZCNT`/`TZCNT` (`F3 [REX] 0F BD/BC -> CE ...`) at validated `.pdata` instruction boundaries so CPUs without `BMI1`/`LZCNT` trap cleanly instead of silently executing `BSR`/`BSF`.
5. **Runtime Execution (`ufr_runtime.dll`)**:
   - **Eager Patching**: Walks `.pdata` runtime functions on startup and monitors `LdrRegisterDllNotification` for newly loaded local DLLs (skipping modules matched by `[ExcludeDLLs]`).
   - **Hot-Patching**: Replaces emulated sites (`>= 5` bytes, or `2..4` bytes via `JMP rel8` to `0xCC` caves / neighbor relocation) with native AVX1/GPR stubs or direct XSTATE generic dispatchers.
   - **Real-Time Audio Thread Protection (`AudioProtect`, v2.8)**: The hot path (`JMP rel32` stubs and the generic thunk) makes **zero** syscalls. On the cold `#UD` path, threads classified as audio (`HIGHEST`/`TIME_CRITICAL`/MMCSS, cached per thread) skip `SwitchToThread()`/`Sleep()`/locks/`VirtualProtect`: the site is queued lock-free and a background patcher thread installs the stub. Threads that _start_ at `ABOVE_NORMAL`/`HIGHEST` are raised to `TIME_CRITICAL` once in `DLL_THREAD_ATTACH`; threads that raise their own priority later are not boosted. The watchdog never suspends audio threads.

---

## Key Features

- **Automatic PE32+ Scanner & Smart Exclusions**: Detects missing ISA instructions across `.exe` and `.dll` files while automatically excluding audio/media decoders and digitally signed GPU/upscaler/DX12 runtimes.
- **Signature-Safe Upscaler & Runtime Filtering**: Preserves digital signatures on `nvngx_dlss*.dll`, `sl.*.dll`, `amd_fidelityfx_*.dll`, `D3D12Core.dll`, and `d3d12SDKLayers.dll` so NVIDIA DLSS / Frame Generation, Streamline, AMD FSR, and D3D12 run natively without signature rejection.
- **Zero-Stutter Audio (`MMCSS` Protection + Decoder Exclusion)**: Excludes `MediaDecoders.WindowsDesktop.dll`, `XAudio2_*.dll`, `AkSoundEngine*.dll`, `fmod*.dll`, and Windows audio DLLs (which provide native SSE/AVX1 fallbacks) and shields real-time audio worker threads from yield/lock stalls.
- **Sandy Bridge Native Runtime Compilation**: `ufr_runtime.dll` and `ufr_emucore` are compiled with `-O3 -march=sandybridge -mno-avx2 -mno-fma -fno-math-errno` (MinGW-w64) / `/arch:AVX` (MSVC), emitting VEX-encoded `AVX1 + SSE4.2` instructions without AVX-SSE transition penalties and guaranteeing zero illegal host instructions on i7-2600 class CPUs.
- **Safe Backup, Restore & Update Detection**: One-click restoration verifies every `.ufrbak` against its original SHA-256 hash; game patches/Steam file verifications trigger **ATUALIZAÇÃO DETECTADA** so backups can be refreshed cleanly.
- **Self-Contained Binaries**: Statically linked CRT and dependencies — no external VC++ Redistributable or MinGW runtime DLLs required.

---

## Step-by-Step Usage Guide

> **Note:** Run `UltraFXReborn.exe` as Administrator (or click **Reiniciar como Administrador**) if the target game is installed in a protected directory such as `Program Files`.

1. **Select the Game Executable**: Click **Selecionar .exe...** (or drag and drop the 64-bit `.exe` onto the window). UltraFX Reborn automatically scans the executable and local DLLs.
2. **Verify Hardware & Exclusions**: Click **Auto-Selecionar Ausentes na CPU** to select all instruction groups missing from your processor and apply the default `[ExcludeDLLs]` filter (skipping audio/media decoders and signed GPU/upscaler/DX12 DLLs).
3. **Apply Patch**: Click **APLICAR PATCH**. UltraFX Reborn creates `_UFR_Backup/*.ufrbak`, writes `ufr_manifest.json`, injects the `.ufr` import section into the checked modules, and deploys `ufr_runtime.dll` + `ufr_config.ini`.
4. **Launch the Game**: Run the game normally. Runtime diagnostics and hot-site statistics are written to `ufr_runtime.log` when `Log=1`.
5. **Restore Original Files**: Click **RESTAURAR ORIGINAL** at any time to verify SHA-256 digests, restore unmodified binaries from `.ufrbak`, and remove `ufr_runtime.dll`, `ufr_config.ini`, `ufr_runtime.log`, and `_UFR_Backup`.

---

## `ufr_config.ini` Reference

Generated alongside `ufr_runtime.dll` in the game directory:

```ini
[UltraFX]
AVX2=1
F16C=1
FMA=1
BMI1=1
BMI2=1
LZCNT=1
MOVBE=1
CPUID=1
HotPatch=1
NativeFma=1
RelocateShort=1
Eager=1
AudioProtect=1
Log=1

[ExcludeDLLs]
MediaDecoders.WindowsDesktop.dll=1
audioses.dll=1
mmdevapi.dll=1
XAudio2_*.dll=1
dsound.dll=1
winmm.dll=1
AkSoundEngine*.dll=1
fmod*.dll=1
nvngx_dlss*.dll=1
sl.*.dll=1
amd_fidelityfx_*.dll=1
D3D12Core.dll=1
d3d12SDKLayers.dll=1
```

| Key / Section                                                    | Default      | Description                                                                                                            |
| ---------------------------------------------------------------- | ------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `AVX2`, `F16C`, `FMA`, `BMI1`, `BMI2`, `LZCNT`, `MOVBE`, `CPUID` | `1`          | Enables emulation / spoofing for each ISA group.                                                                       |
| `HotPatch`                                                       | `1`          | Patches emulated sites with `JMP` to native or generic stubs instead of taking a kernel exception per execution.       |
| `NativeFma`                                                      | `1`          | Lowers packed FMA3 to native AVX1 `vmul + vadd` in hot-patch stubs (high throughput, double rounding).                 |
| `RelocateShort`                                                  | `1`          | Relocates neighboring instructions for `2..4`-byte sites that lack a nearby `0xCC` cave.                               |
| `Eager`                                                          | `1`          | Pre-patches `.pdata` functions at module load and via `LdrRegisterDllNotification`.                                    |
| `AudioProtect`                                                   | `1`          | Enables zero-yield, lock-free `MMCSS` / `THREAD_PRIORITY_HIGHEST` audio thread protection in `ufr_runtime.dll`.        |
| `Log`                                                            | `1`          | Writes initialization, eager-patch, and periodic 5 s/30 s hotspot telemetry to `ufr_runtime.log`.                      |
| `[ExcludeDLLs]`                                                  | Listed above | Wildcard (`*`, `?`) DLL filenames skipped by GUI auto-selection and runtime eager-patching (`=0` re-enables patching). |

---

## Verified Benchmark

| Field                    | Verified Result                                                                                                                                                                                                                                                                                                                   |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Title**                | `CONTROL Resonant` (`CONTROLResonant.exe`)                                                                                                                                                                                                                                                                                        |
| **Processor**            | Intel Core i7-2600 @ 3.40 GHz (Sandy Bridge — native `AVX1 + SSE4.2`, emulating `AVX2/F16C/FMA3/BMI1/BMI2/LZCNT`)                                                                                                                                                                                                                 |
| **Settings**             | 1080p, Med/Low preset, AMD FSR Quality + Frame Generation                                                                                                                                                                                                                                                                         |
| **Performance**          | **~85 FPS average** (measured on v2.6; v2.8 restores the v2.6 hot path, not yet re-measured)                                                                                                                                                                                                                                      |
| **Audio Quality (v2.8)** | **Unverified in-game.** v2.7 reported clean audio but that was not confirmed; v2.8 removes the v2.7 hot-path syscalls and adds non-blocking audio-thread handling (see `CHANGELOG.md`). Signed DLLs (`nvngx_dlss*.dll`, `amd_fidelityfx_*.dll`, `D3D12Core.dll`) and `MediaDecoders.WindowsDesktop.dll` stay excluded by default. |

---

## Building from Source

Dependencies (**Zydis v4.1.1**, **Dear ImGui v1.91.8**, **nlohmann/json v3.12.0**) are fetched automatically via CMake `FetchContent`.

### MSYS2 MinGW-w64 (UCRT64)

```powershell
cmake -B build-mingw -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build-mingw -j
```

### Visual Studio 2022 (MSVC x64)

```powershell
cmake -B build -A x64
cmake --build build --config Release
```

Build outputs in `build-mingw/bin/Release/` (or `build/bin/Release/`):

| Artifact                | Purpose                                                                                    |
| ----------------------- | ------------------------------------------------------------------------------------------ |
| `UltraFXReborn.exe`     | Desktop GUI patcher (Dear ImGui + D3D11)                                                   |
| `ufr_runtime.dll`       | In-process VEH / hot-patch / AVX1+SSE4.2 runtime (must remain next to `UltraFXReborn.exe`) |
| `ufr_proxy_version.dll` | Loader-safe `version.dll` proxy                                                            |
| `ufr_selftest.exe`      | Isolated emulation, exclusion, MMCSS, and end-to-end patcher test suite                    |

### Running Tests

```powershell
# Fast (<100 ms) v2.8 verification (bit-exact YMM/GPR/RFLAGS/MXCSR across VEH + native + generic stubs,
# zero-syscall hot path, stub disassembly, audio thread boost, deferred patching, signed-DLL exclusion)
.\build-mingw\bin\Release\ufr_selftest.exe --v28

# v2.7 suite (smart exclusions, MMCSS audio protection, AVX1/SSE4.2 parity)
.\build-mingw\bin\Release\ufr_selftest.exe --v27

# Full test suite (FP16 exhaustive, 88x25 VEH JIT cases, scanner/backup/patcher/restore)
ctest --test-dir build-mingw --output-on-failure
```

---

## Known Limitations

- **AVX1 (`XCR0` YMM State) Required**: CPUs without hardware `AVX1` (e.g., Intel Core 1st Gen, AMD Phenom II) lack 256-bit `YMM` registers and `VEX` decoding; only 128-bit forms can be handled.
- **Anti-Cheat / Kernel Tamper Protection**: Kernel-level anti-cheat or strict Authenticode/DRM checks (e.g., Denuvo) may reject `.ufr`-patched executables whose digital signature was stripped.
- **Static Scan Counts**: Disassembly counts include `CPUID`-guarded code paths that may never execute at runtime.
- **Unsupported Instructions**: Any unimplemented instruction encountered at runtime is logged as `NAO EMULADA` in `ufr_runtime.log`.
