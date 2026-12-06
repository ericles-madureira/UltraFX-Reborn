cmake_minimum_required(VERSION 3.20)
project(UltraFXReborn VERSION 2.8.0 LANGUAGES C CXX)

if(NOT WIN32)
    message(FATAL_ERROR "UltraFX Reborn é exclusivo para Windows.")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "UltraFX Reborn requer um toolchain x64 (use: cmake -B build -A x64).")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# CRT estático: ufr_runtime.dll não pode depender do VC++ Redistributable instalado no PC do jogador.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
# Dependências antigas ainda declaram cmake_minimum_required < 3.5 (CMake 4.x recusa sem isso).
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "" FORCE)

# Todos os binários (app, runtime e testes) na mesma pasta: o app copia ufr_runtime.dll de lá.
set(UFR_OUTPUT_DIR ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${UFR_OUTPUT_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${UFR_OUTPUT_DIR})
foreach(cfg Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER ${cfg} CFG)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${CFG} ${UFR_OUTPUT_DIR}/${cfg})
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${CFG} ${UFR_OUTPUT_DIR}/${cfg})
endforeach()

# ---------------------------------------------------------------------------
# Dependências (FetchContent)
# ---------------------------------------------------------------------------
include(FetchContent)

set(ZYDIS_BUILD_TOOLS     OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES  OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN   OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_MAN       OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_ENCODER ON  CACHE BOOL "" FORCE)  # usado pelo self-test
set(ZYCORE_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(JSON_BuildTests OFF CACHE INTERNAL "")
set(JSON_Install    OFF CACHE INTERNAL "")

FetchContent_Declare(zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG        v4.1.1
    GIT_SHALLOW    TRUE)
FetchContent_Declare(imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.91.8
    GIT_SHALLOW    TRUE)
FetchContent_Declare(json
    URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz)
FetchContent_MakeAvailable(zydis imgui json)

# Dear ImGui não tem CMakeLists próprio: biblioteca estática com backend Win32 + DX11.
add_library(imgui STATIC
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/imgui_demo.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui PUBLIC ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_link_libraries(imgui PUBLIC d3d11 dxgi d3dcompiler dwmapi)

# ---------------------------------------------------------------------------
# Opções comuns
# ---------------------------------------------------------------------------
add_library(ufr_options INTERFACE)
target_compile_definitions(ufr_options INTERFACE
    UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00
    _CRT_SECURE_NO_WARNINGS)
if(MSVC)
    target_compile_options(ufr_options INTERFACE /W4 /permissive- /utf-8 /Zc:__cplusplus /MP)
else()
    target_compile_options(ufr_options INTERFACE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
        $<$<CONFIG:Release>:-fno-math-errno>)
    # Sem dependência de libstdc++/libgcc/winpthread em DLL externa.
    target_link_options(ufr_options INTERFACE -static -static-libgcc -static-libstdc++)
endif()
# IMPORTANTE: apenas SimdFastPathsAvx2.cpp (protegido por HostHasAvx2Fma()) usa AVX2/FMA/BMI2;
# o resto do código roda nas CPUs antigas.

# ---------------------------------------------------------------------------
# Motor de emulação (núcleo puro, testável) — compartilhado por runtime e testes
# ---------------------------------------------------------------------------
add_library(ufr_emucore STATIC
    src/emulation/Fp16.cpp
    src/emulation/SafeMemory.cpp
    src/emulation/Emulator.cpp
    src/emulation/HandlersF16C.cpp
    src/emulation/HandlersFma.cpp
    src/emulation/HandlersAvx2.cpp
    src/emulation/HandlersBmi.cpp
    src/emulation/SimdFastPaths.cpp
    src/emulation/SimdFastPathsAvx2.cpp
    src/emulation/ContextBridge.cpp
    src/emulation/HotPatch.cpp)
target_include_directories(ufr_emucore PUBLIC src)
target_link_libraries(ufr_emucore PUBLIC Zydis ufr_options)
if(MSVC)
    target_compile_options(ufr_emucore PRIVATE /arch:AVX)
    set_source_files_properties(src/emulation/SimdFastPathsAvx2.cpp PROPERTIES
        COMPILE_OPTIONS "/O2;/arch:AVX2;/fp:fast")
else()
    # v2.8: Sandy Bridge estrito (AVX1 + SSE4.2). Sem /fp:fast nem -ffast-math: o emulador precisa de semântica FP exata.
    target_compile_options(ufr_emucore PRIVATE -O3 -march=sandybridge -mno-avx2 -mno-fma -fno-math-errno)
    set_source_files_properties(src/emulation/SimdFastPathsAvx2.cpp PROPERTIES
        COMPILE_OPTIONS "-O3;-mavx2;-mfma;-mbmi2;-fno-math-errno")
endif()

# Alvo A: ufr_runtime.dll (VEH dinâmico carregado dentro do processo do jogo)
add_library(ufr_runtime SHARED src/emulation/runtime/RuntimeMain.cpp)
target_link_libraries(ufr_runtime PRIVATE ufr_emucore)
if(MSVC)
    target_compile_options(ufr_runtime PRIVATE /arch:AVX)
else()
    target_compile_options(ufr_runtime PRIVATE -O3 -march=sandybridge -mno-avx2 -mno-fma -fno-math-errno)
endif()
set_target_properties(ufr_runtime PROPERTIES OUTPUT_NAME ufr_runtime PREFIX "")

# Alvo A2: ufr_proxy_version.dll (proxy loader-safe para version.dll)
add_library(ufr_proxy_version SHARED
    src/emulation/runtime/ProxyVersion.cpp
    src/emulation/runtime/ProxyVersion.def)
target_link_libraries(ufr_proxy_version PRIVATE ufr_options)
set_target_properties(ufr_proxy_version PROPERTIES OUTPUT_NAME ufr_proxy_version PREFIX "")

# ---------------------------------------------------------------------------
# Núcleo do aplicativo (CPU, PE, hash, backup, patcher)
# ---------------------------------------------------------------------------
add_library(ufr_core STATIC
    src/core/Common.cpp
    src/core/Logger.cpp
    src/core/CpuDetector.cpp
    src/core/Sha256.cpp
    src/core/PeImage.cpp
    src/core/PeScanner.cpp
    src/core/BackupManager.cpp
    src/emulation/Patcher.cpp)
target_include_directories(ufr_core PUBLIC src)
target_link_libraries(ufr_core PUBLIC Zydis nlohmann_json::nlohmann_json bcrypt ufr_options)

# ---------------------------------------------------------------------------
# Aplicativo (Dear ImGui)
# ---------------------------------------------------------------------------
add_executable(UltraFXReborn WIN32 src/main.cpp src/ui/MainWindow.cpp src/ui/Theme.cpp)
target_link_libraries(UltraFXReborn PRIVATE ufr_core imgui ole32 shell32 uuid advapi32)
add_dependencies(UltraFXReborn ufr_runtime)

# ---------------------------------------------------------------------------
# Testes
# ---------------------------------------------------------------------------
add_executable(ufr_patch_target test/PatchTarget.cpp)
target_link_libraries(ufr_patch_target PRIVATE ufr_options)

add_executable(ufr_selftest test/EmuSelfTest.cpp)
target_link_libraries(ufr_selftest PRIVATE ufr_emucore ufr_core)
add_dependencies(ufr_selftest ufr_runtime ufr_proxy_version ufr_patch_target)

enable_testing()
add_test(NAME ufr_selftest COMMAND ufr_selftest)
