#pragma once
// Ponte CONTEXT (Windows, com XSTATE/AVX) <-> EmuState.

#include <windows.h>

#include "emulation/EmuTypes.hpp"

namespace ufr::emu {

// Copia GPRs, RIP, MXCSR, XMM0-15 e (se o contexto tiver estado AVX) as metades altas YMM0-15.
void LoadState(const CONTEXT* ctx, EmuState& st);

// Grava de volta no CONTEXT; marca o componente AVX como presente no XSAVE header quando necessário.
void StoreState(CONTEXT* ctx, const EmuState& st);

// true se o sistema expõe as APIs de XSTATE (Windows 7 SP1+).
bool XStateApisAvailable();

}  // namespace ufr::emu
