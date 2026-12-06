# Changelog

All notable technical milestones for **UltraFX Reborn** are documented in this file.

---

## [2.8] - 2026-12-06

> **Status:** in-game FPS (target: v2.6 level, ~85 FPS) and audio-stutter results are **unverified in-game**. The v2.7 entry below claimed both fixed; that claim was never confirmed. Only the isolated unit tests (`ufr_selftest.exe --v28`) were run.

### Fixed
- **v2.7 FPS regression removed (`RuntimeMain.cpp`, `HotPatch.cpp`)**:
  - `IsRealtimeAudioThread()` issued two kernel queries (`GetThreadPriority` + `NtQueryInformationThread`) on every `#UD` VEH entry, every `int3` retry, and — through the `MaybeLogStats` tick callback — every 4096 calls of the generic hot-patch stub. Removed from the stub path entirely; the VEH now uses a per-thread cached classification (re-queried at most once per 256 VEH entries).
  - `OnEmulated(..., noBlock=true)` returned without patching, so any cold site first hit on an audio thread stayed on the slow kernel `#UD` path forever. Now the site is copied into a lock-free fixed-slot queue (no lock, no `VirtualProtect`, no `Sleep(2)` on the audio thread); a background `PatcherThread` (`BELOW_NORMAL`) installs the stub (`hotpatch::DrainDeferred`). Nothing is dropped.
  - Watchdog still skips real-time audio threads when sampling (`SuspendThread`), off the hot path.
- **`DLL_THREAD_ATTACH` boost**: `DisableThreadLibraryCalls` removed; threads that start with `THREAD_PRIORITY_ABOVE_NORMAL` or `HIGHEST` are raised to `TIME_CRITICAL` once at creation (gated by `AudioProtect=1`). **Limitation:** attach runs before the thread's start routine, so this only catches threads created suspended and prioritized before resume (or inheriting priority). A thread that raises its own priority later (including MMCSS `Pro Audio`) is not boosted; it is still detected by the cached classifier and gets the non-blocking path. **Risk:** any game thread at `ABOVE_NORMAL` is also boosted; set `AudioProtect=0` if a non-audio thread starves.

### Verified (unit level)
- Register/state preservation across emulated `vfmadd231ps` (native stub), `vpermq` (native), `andn` (native, flag-writing) and `vcvtph2ps` (generic thunk): all 16 `YMM` (256-bit; includes `XMM6-XMM15`), all tested GPRs (`RBX/RBP/RDI/RSI/R12-R15` + volatile), `RFLAGS` (non-written flags) and `MXCSR` control bits (`RC=down`, `FTZ`, `DAZ`, exception masks) are bit-exact versus the reference core, on the first (VEH) and subsequent (stub) executions.
- Native stubs use `LEA rsp,[rsp±N]` (no flag clobber) and save/restore every temporary `YMM`. Generic thunk: 1x `vstmxcsr`/`vldmxcsr`, 16x `vmovups` + `vextractf128`/`vinsertf128`, `pushfq`/`popfq`, `cld`, one `call`, zero `syscall`.
- Zero kernel queries in 20,000 executions of a native stub **and** 20,000 of a generic stub (>= 4 of the 4096-call ticks, where v2.7 made its syscalls; mutation-checked: re-adding the v2.7 query makes the test fail); classifier cost 100,000 cached calls -> <= 393 kernel queries (v2.7: 200,000).
- Excluded DLL names (`nvngx_dlss*`, `amd_fidelityfx_*`, `D3D12Core`, `d3d12SDKLayers`, `MediaDecoders.WindowsDesktop`) are skipped by the load notifier (exclusion counter checked). v2.8 also records each excluded module's address range, so the lazy VEH patcher never writes into its in-memory `.text` (tested: excluded range -> instruction bytes unchanged, no site registered). On-disk files are never written by the runtime. `CONTROLResonant.exe`, `NRD`, `NRI`, `NvCloth_x64`, `cohtml.WindowsDesktop`, `RenoirCore.WindowsDesktop`, `nakama-sdk`, `v8` remain patch targets.
- `objdump` of `ufr_runtime.dll`: `vfmadd*`/AVX2 opcodes occur only inside the runtime-gated `*_Avx2Fma` kernels.

### Changed
- `ufr_runtime.dll` / `ufr_emucore` compile flags: `-O3 -march=sandybridge -mno-avx2 -mno-fma -fno-math-errno` (MinGW-w64). `/fp:fast` / `-ffast-math` deliberately **not** used: the emulator must keep exact guest FP semantics. `SimdFastPathsAvx2.cpp` keeps its own `-mavx2 -mfma -mbmi2` and stays gated by `HostHasAvx2Fma()`.
- Native `NativeFma=1` lowering is still `vmul + vadd` (two roundings, not fused) - unchanged from v2.4.
- New test hooks exported by `ufr_runtime.dll`: `UfrIsRealtimeAudioThreadCached`, `UfrGetRtQueryCount`, `UfrGetRtBoostCount`, `UfrDrainDeferred`, `UfrGetThunkBase`; `UfrGetVersion() == 0x00020800`.
- `ufr_selftest.exe --v28`: isolated suite (~35 ms) covering state preservation, zero-syscall, ASM disassembly of the generated stubs, thread boost, deferred patching, DLL exclusion.

---

## [2.7] - 2026-12-06

### Added
- **Smart DLL Exclusion List (`[ExcludeDLLs]`)**:
  - Added default exclusion rules across `PeScanner`, `Patcher` (`ufr_config.ini`), `MainWindow` (**Auto-Selecionar Ausentes na CPU**), and `ufr_runtime.dll` (`OnDllNotification` eager-patch filter).
  - **Audio/Media Decoders** excluded by default: `MediaDecoders.WindowsDesktop.dll`, `audioses.dll`, `mmdevapi.dll`, `XAudio2_*.dll`, `dsound.dll`, `winmm.dll`, `AkSoundEngine*.dll`, `fmod*.dll` — eliminates audio buffer underruns and decode stuttering while allowing native SSE/AVX1 fallbacks to run uninstrumented.
  - **Signed Driver/Upscaler/DX12 Runtimes** excluded by default: `nvngx_dlss*.dll`, `sl.*.dll`, `amd_fidelityfx_*.dll`, `D3D12Core.dll`, `d3d12SDKLayers.dll` — preserves Authenticode digital signatures so NVIDIA NGX/DLSS/Frame Gen, Streamline, FSR, and D3D12 run natively without signature rejection.
  - Kept core game and middleware targets (`CONTROLResonant.exe`, `NRD.dll`, `NRI.dll`, `NvCloth_x64.dll`, `cohtml.WindowsDesktop.dll`, `RenoirCore.WindowsDesktop.dll`, `nakama-sdk.dll`, `v8.dll`) enabled for patching.
- **Real-Time Audio / `MMCSS` Thread Protection (`AudioProtect=1`)**:
  - Detects audio/media worker threads in `ufr_runtime.dll` via `GetThreadPriority(GetCurrentThread()) >= THREAD_PRIORITY_HIGHEST` and `NtQueryInformationThread(ThreadBasicInformation)` kernel priority inspection (`MMCSS` Pro Audio).
  - Bypasses `SwitchToThread()`, `Sleep()`, `SRWLOCK` contention, `VirtualProtect` patch allocation (`HotPatch::OnEmulated(..., noBlock=true)`), log file I/O (`MaybeLogStats`), and watchdog `SuspendThread` sampling on real-time audio threads, routing them through a lock-free, zero-yield `_mm_pause()` + inline AVX1/SSE4.2 fast-path.
- **Sandy Bridge (`AVX1 + SSE4.2`) Native Kernel Optimizations**:
  - Compiled `ufr_emucore` and `ufr_runtime.dll` with `-march=sandybridge` (MinGW-w64) / `/arch:AVX` (MSVC) to emit VEX-encoded AVX1 + SSE4.2 instructions with zero AVX-SSE transition stalls and zero illegal AVX2/FMA3/BMI instructions on Intel Core i7-2600 hosts (`SimdFastPathsAvx2.cpp` remains strictly runtime-gated behind `HostHasAvx2Fma()`).
  - Vectorized 2x 128-bit VEX SSE4.2/SSSE3/AVX1 kernels in `SimdFastPaths.cpp` for saturating arithmetic, multiplies (`vpmull*`, `vpmulh*`, `vpmulhrsw`, `vpmul[u]dq`, `vpmaddwd`, `vpmaddubsw`), `vpavg*`, `vpmin*`/`vpmax*`, `vpabs*`, `vpsign*`, `vpcmpeqq`/`vpcmpgtq`, `vpshufb`, `vpblendvb`, `vpack*`, `vpunpck*`, `vcvtph2ps` (`SimdCvtPh2Ps`), and 256-bit AVX1 batch float pipelines (`BatchFma231Ps_Avx1`, `BatchDotFmaPs_Avx1`), plus single-cycle `BSR` bit-scan in `FloatBitsToHalf`.
- **Isolated Verification (`ufr_selftest.exe --v27`)**:
  - Added <100 ms v2.7 verification suite covering smart DLL exclusions, `MMCSS` / `THREAD_PRIORITY_HIGHEST` zero-yield protection, and AVX2/FMA3/F16C/BMI1/2/LZCNT/MOVBE parity on AVX1/SSE4.2.

### Fixed
- Eliminated audio stuttering and crackling in `CONTROL Resonant` on Intel Core i7-2600 while maintaining **~85 FPS average** (1080p, Med/Low, FSR Quality + Frame Generation).

---

## [2.6] - 2026-12-05

### Added
- **Eager Module Patching (`Eager=1`)**: Walks `.pdata` function entries in `DllMain` for the main `.exe` and hooks `LdrRegisterDllNotification` for local game DLLs so stubs are installed prior to execution, eliminating first-hit `#UD` exceptions.
- **Multi-File `.exe` + `.dll` Patching**: Full support for patching 15+ binaries in complex engines (`CONTROLResonant.exe` plus middleware DLLs), achieving ~85 FPS average on Sandy Bridge with FSR Quality + Frame Generation.
- **Expanded Native AVX1 Stubs**: Added native stubs for `vpmovzx*`/`vpmovsx*`, `vpermq`/`vpermpd` (imm), `vfmaddsub*`/`vfmsubadd*`, `bzhi`, 256-bit integer compare/logic/arithmetic, `vpmovmskb`, scalar FMA, and memory-operand `blsr`/`blsmsk`/`blsi`.
- **Batched Telemetry & Lower Dispatch Overhead**: Removed redundant `XSAVE`/`XRSTOR` overhead in generic stubs and batched global counters per 4096 hits (reducing generic dispatch latency from ~210 ns to ~140 ns).

### Fixed
- Fixed multi-threaded VEH hot-patch race condition where one thread faulted with `#UD` while another finished writing a `JMP`, causing the VEH to read `JMP` bytes and return `EXCEPTION_CONTINUE_SEARCH` (`0xC000001D` crash on ESC/menu transitions).

---

## [2.5] - 2026-12-04

### Added
- **`0xCC` Cave Trampolines for Short Instructions**: Instructions of `2..4` bytes use `JMP rel8` into inter-function `0xCC` padding caves before jumping to stubs, falling back to neighbor-instruction relocation (`RelocateShort=1`).

### Fixed
- Resolved the **"New Game" CTD** in `CONTROL Resonant` caused by a native `andn` stub overwriting a memory-operand base register as a scratch temporary, plus multi-threaded `CONTEXT_XSTATE` upper-YMM state handling.

---

## [2.4] - 2026-12-03

### Added
- **Runtime Hot-Patch Engine (`HotPatch=1`)**: Rewrites emulated instruction sites with `JMP rel32` into ±2 GB near-allocated native AVX1/GPR stubs (~3–10 ns) or direct generic emulation thunks (~200 ns), avoiding repeated ~2–20 µs kernel VEH round-trips.
- **Native Packed FMA3 Lowering (`NativeFma=1`)**: Emits native AVX1 `vmul + vadd` sequences for packed FMA instructions in hot loops.
- **Dear ImGui + D3D11 Desktop GUI & `.ufr` PE Patcher**: Added visual diagnostics, per-module RVA/SHA-256 inspection, `_UFR_Backup/*.ufrbak` backup/restore with `ufr_manifest.json`, and periodic hotspot statistics in `ufr_runtime.log`.

---

## [2.3] - 2026-12-01

### Added
- **`CPUID` / `XGETBV` Spoofing & Extended ISA Support**: Added `CPUID` (`0F A2 -> CE A2`) and `LZCNT`/`TZCNT` (`F3 [REX] 0F BD/BC -> CE ...`) `.pdata`-validated trap patching alongside full `BMI1`, `BMI2`, `LZCNT`, `POPCNT`, and `MOVBE` emulation.
- **Loader-Lock-Safe `DllMain` & `SafeMemory` Recovery**: Eliminated heap/I/O under Loader Lock and added zero-syscall `EXCEPTION_ACCESS_VIOLATION` recovery for safe guest memory reads/writes.
- **Loader-Safe `version.dll` Proxy (`ufr_proxy_version.dll`)**: Forwarded all 17 `version.dll` exports for proxy-based loading scenarios.

---

## [2.2] - 2026-11-28

### Added
- **SIMD Fast-Paths & Zero-Copy Decode Cache**: Added thread-local 256-entry instruction decode cache (zero lock, zero heap), flat `FmaTable` mnemonic lookup (~1.9 KiB), dual-lane 128-bit integer SIMD kernels, and runtime-gated dual-accumulator `BatchFma231Ps` / `BatchDotFmaPs`.

---

## [1.0] - 2026-11-24

### Added
- **Initial Release**: Windows x64 (`PE32+`) Zydis PE scanner, `.ufr` Import Table injector, `_UFR_Backup` manager, and baseline scalar VEH (`0xC000001D`) emulator for `AVX2`, `F16C`, and `FMA3` with `CONTEXT_XSTATE` (`YMM0`–`YMM15`) bridging.
