#pragma once
// Interface pública do motor: decodifica (Zydis) e emula UMA instrução AVX2/F16C/FMA sobre um EmuState.

#include <cstddef>
#include <cstdint>

#include <Zydis/Zydis.h>

#include "emulation/EmuTypes.hpp"

namespace ufr::emu {

// 'code' aponta para os bytes em st.rip (até 15). Em sucesso, st.rip é avançado pelo tamanho da instrução.
// Acessos a operandos de memória são feitos diretamente no espaço de endereçamento do processo atual.
EmuResult Emulate(EmuState& st, const uint8_t* code, size_t codeSize);

// Decodifica os bytes (aplicando a tradução dos traps 0xCE de CPUID/XGETBV/LZCNT/TZCNT) sem emular.
bool DecodeInstruction(const uint8_t* code, size_t codeSize, ZydisDecodedInstruction& ins, ZydisDecodedOperand* ops);

// Emula uma instrução já decodificada (usado pelos stubs de hot-patch, que guardam a decodificação).
EmuResult EmulateDecoded(EmuState& st, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops);

// Decodificação rápida (sem operandos) para varredura: devolve o tamanho (0 = inválida), o grupo e o mnemônico.
size_t ScanInstruction(const uint8_t* code, size_t codeSize, uint32_t* group, uint32_t* mnemonic);

// Grupo (kGroup*) ao qual a instrução pertence, ou kGroupNone.
uint32_t InstructionGroup(const ZydisDecodedInstruction& ins);

// Nome textual do mnemônico Zydis (para logs).
const char* MnemonicName(uint32_t mnemonic);

}  // namespace ufr::emu
