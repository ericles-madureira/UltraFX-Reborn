#pragma once
// Tipos do motor de emulação: estado de registradores independente do CONTEXT do Windows
// (permite testar os handlers fora de um VEH).

#include <cstdint>
#include <cstring>

namespace ufr::emu {

struct alignas(32) Vec256 {
    uint8_t b[32];

    template <class T>
    T Get(int i) const {
        T v;
        std::memcpy(&v, b + i * sizeof(T), sizeof(T));
        return v;
    }
    template <class T>
    void Set(int i, T v) {
        std::memcpy(b + i * sizeof(T), &v, sizeof(T));
    }
    static Vec256 Zero() {
        Vec256 v;
        std::memset(v.b, 0, sizeof(v.b));
        return v;
    }
};

// Grupos emuláveis (bitmask em EmuState::enabledGroups).
enum EmuGroup : uint32_t {
    kGroupNone = 0,
    kGroupAVX2 = 1u << 0,
    kGroupF16C = 1u << 1,
    kGroupFMA = 1u << 2,
    kGroupBMI1 = 1u << 3,
    kGroupBMI2 = 1u << 4,
    kGroupLZCNT = 1u << 5,
    kGroupMOVBE = 1u << 6,
    kGroupCPUID = 1u << 7,
    kGroupAll = kGroupAVX2 | kGroupF16C | kGroupFMA | kGroupBMI1 | kGroupBMI2 | kGroupLZCNT | kGroupMOVBE | kGroupCPUID,
};

struct EmuState {
    uint64_t gpr[16];  // RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15 (ordem de codificação)
    uint64_t rip;
    uint64_t fsBase;
    uint64_t gsBase;
    uint32_t mxcsr;
    uint32_t eflags = 0;
    Vec256 ymm[16];       // bytes 0..15 = XMMn, 16..31 = metade superior de YMMn
    bool upperAvailable;  // o contexto tem estado AVX (YMM). Sem isso, só formas de 128 bits.
    uint32_t enabledGroups;
};

enum class EmuStatus {
    Ok,               // emulada; rip avançado
    NotTargetIsa,     // instrução não é AVX2/F16C/FMA (ex.: AVX1 numa CPU sem AVX)
    GroupDisabled,    // grupo desativado em ufr_config.ini
    Unsupported,      // pertence a um grupo alvo mas ainda não tem handler
    DecodeFailed,
    MemoryFault,      // acesso de memória do operando falhou
    NeedsUpperState,  // instrução de 256 bits sem estado YMM disponível
};

struct EmuResult {
    EmuStatus status = EmuStatus::DecodeFailed;
    uint32_t mnemonic = 0;  // ZydisMnemonic
    uint8_t length = 0;
    uint32_t group = kGroupNone;
};

const char* StatusName(EmuStatus s);

}  // namespace ufr::emu
