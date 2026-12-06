#include "emulation/ContextBridge.hpp"

#include <cstring>

#ifndef XSTATE_AVX
#define XSTATE_AVX 2
#endif
#ifndef XSTATE_MASK_AVX
#define XSTATE_MASK_AVX (1ull << XSTATE_AVX)
#endif
#ifndef CONTEXT_XSTATE
#define CONTEXT_XSTATE (CONTEXT_AMD64 | 0x00000040L)
#endif

namespace ufr::emu {
namespace {

// Resolvidas dinamicamente: funcionam em qualquer SDK/MinGW e degradam sem crash se ausentes.
using LocateXStateFeatureFn = PVOID(WINAPI*)(PCONTEXT, DWORD, PDWORD);
using GetXStateFeaturesMaskFn = BOOL(WINAPI*)(PCONTEXT, PDWORD64);
using SetXStateFeaturesMaskFn = BOOL(WINAPI*)(PCONTEXT, DWORD64);

struct XStateApi {
    LocateXStateFeatureFn locate = nullptr;
    GetXStateFeaturesMaskFn getMask = nullptr;
    SetXStateFeaturesMaskFn setMask = nullptr;
    XStateApi() {
        if (HMODULE k32 = GetModuleHandleW(L"kernel32.dll")) {
            locate = reinterpret_cast<LocateXStateFeatureFn>(reinterpret_cast<void*>(GetProcAddress(k32, "LocateXStateFeature")));
            getMask = reinterpret_cast<GetXStateFeaturesMaskFn>(reinterpret_cast<void*>(GetProcAddress(k32, "GetXStateFeaturesMask")));
            setMask = reinterpret_cast<SetXStateFeaturesMaskFn>(reinterpret_cast<void*>(GetProcAddress(k32, "SetXStateFeaturesMask")));
        }
    }
    bool Ok() const { return locate && getMask && setMask; }
};

// Inicialização preguiçosa fora do DllMain (evita GetProcAddress sob Loader Lock).
const XStateApi& GetXStateApi() {
    static const XStateApi api;
    return api;
}

M128A* UpperHalves(CONTEXT* ctx) {
    const XStateApi& xstate = GetXStateApi();
    if (!xstate.Ok()) return nullptr;
    if ((ctx->ContextFlags & CONTEXT_XSTATE) != CONTEXT_XSTATE) return nullptr;
    DWORD length = 0;
    auto* p = static_cast<M128A*>(xstate.locate(ctx, XSTATE_AVX, &length));
    if (!p || length < 16 * sizeof(M128A)) return nullptr;
    return p;
}

}  // namespace

bool XStateApisAvailable() { return GetXStateApi().Ok(); }

void LoadState(const CONTEXT* cctx, EmuState& st) {
    CONTEXT* ctx = const_cast<CONTEXT*>(cctx);
    std::memcpy(st.gpr, &ctx->Rax, sizeof(st.gpr));  // Rax..R15 são contíguos no CONTEXT
    st.rip = ctx->Rip;
    st.mxcsr = ctx->MxCsr;
    st.eflags = ctx->EFlags;
    st.fsBase = 0;
    st.gsBase = reinterpret_cast<uint64_t>(NtCurrentTeb());  // VEH roda na thread que falhou
    for (int i = 0; i < 16; ++i) {
        std::memcpy(st.ymm[i].b, &ctx->FltSave.XmmRegisters[i], 16);
        std::memset(st.ymm[i].b + 16, 0, 16);
    }
    st.upperAvailable = false;
    if (M128A* upper = UpperHalves(ctx)) {
        st.upperAvailable = true;
        DWORD64 mask = 0;
        GetXStateApi().getMask(ctx, &mask);
        // Se o componente AVX está em estado inicial (bit desligado), as metades altas valem zero.
        if (mask & XSTATE_MASK_AVX)
            for (int i = 0; i < 16; ++i) std::memcpy(st.ymm[i].b + 16, &upper[i], 16);
    }
}

void StoreState(CONTEXT* ctx, const EmuState& st) {
    std::memcpy(&ctx->Rax, st.gpr, sizeof(st.gpr));
    ctx->Rip = st.rip;
    ctx->MxCsr = st.mxcsr;
    ctx->EFlags = st.eflags;
    ctx->FltSave.MxCsr = st.mxcsr;
    for (int i = 0; i < 16; ++i) std::memcpy(&ctx->FltSave.XmmRegisters[i], st.ymm[i].b, 16);
    if (st.upperAvailable) {
        if (M128A* upper = UpperHalves(ctx)) {
            for (int i = 0; i < 16; ++i) std::memcpy(&upper[i], st.ymm[i].b + 16, 16);
            DWORD64 mask = 0;
            GetXStateApi().getMask(ctx, &mask);
            GetXStateApi().setMask(ctx, mask | XSTATE_MASK_AVX);
        }
    }
}

}  // namespace ufr::emu
