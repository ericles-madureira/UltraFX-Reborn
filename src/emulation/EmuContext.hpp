#pragma once
// Contexto interno compartilhado pelos handlers: acesso a operandos (registradores/memória) com a
// semântica VEX (escrita em XMM zera os bits 255:128 do YMM correspondente).

#include <Zydis/Zydis.h>

#include "emulation/EmuTypes.hpp"

namespace ufr::emu {

class EmuContext {
public:
    EmuContext(EmuState& st, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops)
        : st_(st), ins_(ins), ops_(ops) {}

    EmuState& State() { return st_; }
    const ZydisDecodedInstruction& Ins() const { return ins_; }
    const ZydisDecodedOperand& Op(int i) const { return ops_[i]; }
    int OpCount() const { return ins_.operand_count_visible; }
    ZydisMnemonic Mnemonic() const { return ins_.mnemonic; }

    // Largura vetorial em bytes (16 = VEX.128, 32 = VEX.256).
    int VL() const { return ins_.avx.vector_length == 256 ? 32 : 16; }

    bool IsReg(int i) const { return ops_[i].type == ZYDIS_OPERAND_TYPE_REGISTER; }
    bool IsMem(int i) const { return ops_[i].type == ZYDIS_OPERAND_TYPE_MEMORY; }
    bool IsImm(int i) const { return ops_[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE; }
    uint8_t Imm8(int i) const { return static_cast<uint8_t>(ops_[i].imm.value.u & 0xFF); }

    // Registradores de uso geral (qualquer largura).
    uint64_t Gpr(ZydisRegister r) const;
    void SetGpr(ZydisRegister r, uint64_t value);

    // Registrador vetorial completo (256 bits, independente de ser XMM ou YMM).
    Vec256 VecReg(ZydisRegister r) const;
    // Escrita VEX: XMM -> grava 16 bytes e zera a metade superior; YMM -> grava 32 bytes.
    void SetVecReg(ZydisRegister r, const Vec256& v);

    // Endereço efetivo de um operando de memória comum (não-VSIB).
    uint64_t Address(int i) const;
    // Endereço de base para VSIB (sem o índice vetorial).
    uint64_t VsibBase(int i) const;

    // Lê o operando i: registrador -> conteúdo completo; memória -> op.size/8 bytes (resto zerado).
    bool Read(int i, Vec256& out);
    // Escreve o operando i: registrador -> semântica VEX; memória -> op.size/8 bytes.
    bool Write(int i, const Vec256& v);
    bool ReadMem(uint64_t address, void* dst, size_t size);
    bool WriteMem(uint64_t address, const void* src, size_t size);

    // Operandos inteiros (8/16/32/64 bits) e flags.
    bool ReadIntOp(int i, uint64_t& out);
    bool WriteIntOp(int i, uint64_t val);
    void UpdateFlags(uint32_t mask, uint32_t bits);

    static constexpr uint32_t kFlagCF = 1u << 0;
    static constexpr uint32_t kFlagPF = 1u << 2;
    static constexpr uint32_t kFlagAF = 1u << 4;
    static constexpr uint32_t kFlagZF = 1u << 6;
    static constexpr uint32_t kFlagSF = 1u << 7;
    static constexpr uint32_t kFlagOF = 1u << 11;

    // Resultado/erro reportado pelos handlers.
    EmuStatus status = EmuStatus::Ok;
    void Fail(EmuStatus s) {
        if (status == EmuStatus::Ok) status = s;
    }

private:
    EmuState& st_;
    const ZydisDecodedInstruction& ins_;
    const ZydisDecodedOperand* ops_;
};

// Handlers por grupo. Retornam false se o mnemônico não for tratado pelo grupo.
bool HandleF16C(EmuContext& c);
bool HandleFma(EmuContext& c);
bool HandleAvx2(EmuContext& c);
bool HandleBmiAndMisc(EmuContext& c);
bool HandleSystem(EmuContext& c);

// Guarda RAII que aplica o MXCSR do convidado (arredondamento, DAZ/FTZ) durante operações FP
// e devolve as flags de exceção geradas ao estado emulado.
class GuestFpEnv {
public:
    explicit GuestFpEnv(EmuState& st);
    ~GuestFpEnv();

private:
    EmuState& st_;
    unsigned int host_;
};

}  // namespace ufr::emu
