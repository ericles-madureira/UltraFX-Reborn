#include "emulation/Emulator.hpp"

#include <windows.h>
#include <xmmintrin.h>

#include <algorithm>
#include <cstring>

#include "emulation/EmuContext.hpp"
#include "emulation/SafeMemory.hpp"

namespace ufr::emu {

const char* StatusName(EmuStatus s) {
    switch (s) {
        case EmuStatus::Ok: return "ok";
        case EmuStatus::NotTargetIsa: return "fora de AVX2/F16C/FMA/BMI/CPUID";
        case EmuStatus::GroupDisabled: return "grupo desativado no ufr_config.ini";
        case EmuStatus::Unsupported: return "instrução sem handler";
        case EmuStatus::DecodeFailed: return "falha de decodificação";
        case EmuStatus::MemoryFault: return "falha de acesso à memória do operando";
        case EmuStatus::NeedsUpperState: return "estado YMM indisponível (CPU/SO sem AVX)";
    }
    return "?";
}

const char* MnemonicName(uint32_t mnemonic) {
    const char* s = ZydisMnemonicGetString(static_cast<ZydisMnemonic>(mnemonic));
    return s ? s : "?";
}

// ---------------------------------------------------------------------------------------------
// GuestFpEnv
// ---------------------------------------------------------------------------------------------
GuestFpEnv::GuestFpEnv(EmuState& st) : st_(st), host_(_mm_getcsr()) {
    // Mantém RC/DAZ/FTZ do convidado, mascara todas as exceções e zera as flags.
    _mm_setcsr((st_.mxcsr | 0x1F80u) & ~0x3Fu);
}

GuestFpEnv::~GuestFpEnv() {
    const unsigned int flags = _mm_getcsr() & 0x3Fu;
    st_.mxcsr |= flags;
    _mm_setcsr(host_);
}

// ---------------------------------------------------------------------------------------------
// EmuContext
// ---------------------------------------------------------------------------------------------
namespace {

bool IsHighByteReg(ZydisRegister r) {
    return r == ZYDIS_REGISTER_AH || r == ZYDIS_REGISTER_CH || r == ZYDIS_REGISTER_DH || r == ZYDIS_REGISTER_BH;
}

}  // namespace

uint64_t EmuContext::Gpr(ZydisRegister r) const {
    if (r == ZYDIS_REGISTER_NONE) return 0;
    if (r == ZYDIS_REGISTER_RIP) return st_.rip + ins_.length;
    if (r == ZYDIS_REGISTER_EIP) return (st_.rip + ins_.length) & 0xFFFFFFFFull;
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    const int id = ZydisRegisterGetId(r);
    switch (cls) {
        case ZYDIS_REGCLASS_GPR64: return st_.gpr[id & 15];
        case ZYDIS_REGCLASS_GPR32: return st_.gpr[id & 15] & 0xFFFFFFFFull;
        case ZYDIS_REGCLASS_GPR16: return st_.gpr[id & 15] & 0xFFFFull;
        case ZYDIS_REGCLASS_GPR8:
            if (IsHighByteReg(r)) return (st_.gpr[(id - 4) & 3] >> 8) & 0xFF;
            return st_.gpr[id & 15] & 0xFF;
        default: return 0;
    }
}

void EmuContext::SetGpr(ZydisRegister r, uint64_t value) {
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    const int id = ZydisRegisterGetId(r) & 15;
    uint64_t& g = st_.gpr[id];
    switch (cls) {
        case ZYDIS_REGCLASS_GPR64: g = value; break;
        case ZYDIS_REGCLASS_GPR32: g = value & 0xFFFFFFFFull; break;  // escrita de 32 bits zera a parte alta
        case ZYDIS_REGCLASS_GPR16: g = (g & ~0xFFFFull) | (value & 0xFFFF); break;
        case ZYDIS_REGCLASS_GPR8:
            if (IsHighByteReg(r)) {
                uint64_t& h = st_.gpr[(ZydisRegisterGetId(r) - 4) & 3];
                h = (h & ~0xFF00ull) | ((value & 0xFF) << 8);
            } else {
                g = (g & ~0xFFull) | (value & 0xFF);
            }
            break;
        default: break;
    }
}

Vec256 EmuContext::VecReg(ZydisRegister r) const {
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    if (cls != ZYDIS_REGCLASS_XMM && cls != ZYDIS_REGCLASS_YMM) return Vec256::Zero();
    return st_.ymm[ZydisRegisterGetId(r) & 15];
}

void EmuContext::SetVecReg(ZydisRegister r, const Vec256& v) {
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    Vec256& dst = st_.ymm[ZydisRegisterGetId(r) & 15];
    if (cls == ZYDIS_REGCLASS_YMM) {
        dst = v;
    } else if (cls == ZYDIS_REGCLASS_XMM) {
        std::memcpy(dst.b, v.b, 16);
        std::memset(dst.b + 16, 0, 16);  // VEX.128 zera bits 255:128 (VLMAX)
    }
}

uint64_t EmuContext::VsibBase(int i) const {
    const auto& m = ops_[i].mem;
    uint64_t addr = static_cast<uint64_t>(m.disp.value);
    if (m.base != ZYDIS_REGISTER_NONE) addr += Gpr(m.base);
    if (m.segment == ZYDIS_REGISTER_GS) addr += st_.gsBase;
    if (m.segment == ZYDIS_REGISTER_FS) addr += st_.fsBase;
    if (ins_.address_width == 32) addr &= 0xFFFFFFFFull;
    return addr;
}

uint64_t EmuContext::Address(int i) const {
    const auto& m = ops_[i].mem;
    uint64_t addr = static_cast<uint64_t>(m.disp.value);
    if (m.base != ZYDIS_REGISTER_NONE) addr += Gpr(m.base);
    if (m.index != ZYDIS_REGISTER_NONE) addr += Gpr(m.index) * (m.scale ? m.scale : 1);
    if (m.segment == ZYDIS_REGISTER_GS) addr += st_.gsBase;
    if (m.segment == ZYDIS_REGISTER_FS) addr += st_.fsBase;
    if (ins_.address_width == 32) addr &= 0xFFFFFFFFull;
    return addr;
}

bool EmuContext::ReadMem(uint64_t address, void* dst, size_t size) {
    if (!SafeRead(dst, address, size)) {
        Fail(EmuStatus::MemoryFault);
        return false;
    }
    return true;
}

bool EmuContext::WriteMem(uint64_t address, const void* src, size_t size) {
    if (!SafeWrite(address, src, size)) {
        Fail(EmuStatus::MemoryFault);
        return false;
    }
    return true;
}

bool EmuContext::ReadIntOp(int i, uint64_t& out) {
    const auto& op = ops_[i];
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        out = Gpr(op.reg.value);
        return true;
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        out = 0;
        const size_t sz = op.size / 8;
        if (sz == 0 || sz > 8) return false;
        return ReadMem(Address(i), &out, sz);
    }
    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        out = op.imm.value.u;
        return true;
    }
    return false;
}

bool EmuContext::WriteIntOp(int i, uint64_t val) {
    const auto& op = ops_[i];
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        SetGpr(op.reg.value, val);
        return true;
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const size_t sz = op.size / 8;
        if (sz == 0 || sz > 8) return false;
        return WriteMem(Address(i), &val, sz);
    }
    return false;
}

void EmuContext::UpdateFlags(uint32_t mask, uint32_t bits) {
    st_.eflags = (st_.eflags & ~mask) | (bits & mask);
}

bool EmuContext::Read(int i, Vec256& out) {
    const auto& op = ops_[i];
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        out = VecReg(op.reg.value);
        return true;
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        out = Vec256::Zero();
        size_t size = op.size / 8;
        if (size > 32) size = 32;
        return ReadMem(Address(i), out.b, size);
    }
    out = Vec256::Zero();
    return true;
}

bool EmuContext::Write(int i, const Vec256& v) {
    const auto& op = ops_[i];
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        SetVecReg(op.reg.value, v);
        return true;
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        size_t size = op.size / 8;
        if (size > 32) size = 32;
        return WriteMem(Address(i), v.b, size);
    }
    return false;
}

// ---------------------------------------------------------------------------------------------
// Emulate
// ---------------------------------------------------------------------------------------------
namespace {

struct DecoderHolder {
    ZydisDecoder decoder;
    DecoderHolder() { ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64); }
};
const DecoderHolder g_decoder;

uint32_t GroupOf(const ZydisDecodedInstruction& ins) {
    if (ins.mnemonic == ZYDIS_MNEMONIC_CPUID || ins.mnemonic == ZYDIS_MNEMONIC_XGETBV) return kGroupCPUID;
    switch (ins.meta.isa_set) {
        case ZYDIS_ISA_SET_AVX2:
        case ZYDIS_ISA_SET_AVX2GATHER: return kGroupAVX2;
        case ZYDIS_ISA_SET_F16C: return kGroupF16C;
        case ZYDIS_ISA_SET_FMA: return kGroupFMA;
        case ZYDIS_ISA_SET_BMI1:
        case ZYDIS_ISA_SET_POPCNT: return kGroupBMI1;
        case ZYDIS_ISA_SET_BMI2: return kGroupBMI2;
        case ZYDIS_ISA_SET_LZCNT: return kGroupLZCNT;
        case ZYDIS_ISA_SET_MOVBE: return kGroupMOVBE;
        default: return kGroupNone;
    }
}

// v2.3: cache de decodificação por thread (TLS nativo, sem heap, sem lock), 256 entradas, zero-copy no hit.
struct alignas(64) DecodeEntry {
    uint64_t rip;
    uint8_t bytes[ZYDIS_MAX_INSTRUCTION_LENGTH];
    uint8_t length;  // 0 = vazia
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
};
constexpr unsigned kDecodeCacheSize = 256;
thread_local DecodeEntry t_decodeCache[kDecodeCacheSize];

inline unsigned CacheSlot(uint64_t rip) {
    return static_cast<unsigned>((rip ^ (rip >> 4) ^ (rip >> 12)) & (kDecodeCacheSize - 1));
}

bool PreprocessTrapBytes(const uint8_t* code, size_t codeSize, uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH], size_t& outSize) {
    if (codeSize == 0) return false;
    outSize = std::min<size_t>(codeSize, ZYDIS_MAX_INSTRUCTION_LENGTH);
    std::memcpy(buf, code, outSize);
    if (outSize >= 2 && buf[0] == 0xCE && buf[1] == 0xA2) {
        buf[0] = 0x0F;  // 0xCE 0xA2 -> CPUID
        return true;
    }
    if (outSize >= 3 && buf[0] == 0xCE && buf[1] == 0x01 && buf[2] == 0xD0) {
        buf[0] = 0x0F;  // 0xCE 0x01 0xD0 -> XGETBV
        return true;
    }
    size_t trapIdx = 0;
    size_t scan = 0;
    if (outSize >= 3 && buf[0] == 0xCE) {
        trapIdx = 0;
        scan = 1;
    } else if (outSize >= 4 && buf[0] == 0x66 && buf[1] == 0xCE) {
        trapIdx = 1;
        scan = 2;
    } else {
        return false;
    }
    if (scan < outSize && (buf[scan] & 0xF0) == 0x40) ++scan;
    if (scan + 1 < outSize && buf[scan] == 0x0F && (buf[scan + 1] == 0xBD || buf[scan + 1] == 0xBC)) {
        buf[trapIdx] = 0xF3;  // 0xCE -> 0xF3 (LZCNT/TZCNT)
        return true;
    }
    return false;
}

const DecodeEntry* DecodeCached(uint64_t rip, const uint8_t* code, size_t codeSize) {
    DecodeEntry& e = t_decodeCache[CacheSlot(rip)];
    if (e.length && e.rip == rip && e.length <= codeSize && std::memcmp(e.bytes, code, e.length) == 0) {
        return &e;
    }
    uint8_t patched[ZYDIS_MAX_INSTRUCTION_LENGTH];
    size_t patchedSize = codeSize;
    const uint8_t* decSrc = code;
    if (PreprocessTrapBytes(code, codeSize, patched, patchedSize)) {
        decSrc = patched;
    }
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_decoder.decoder, decSrc, patchedSize, &ins, ops))) return nullptr;
    e.rip = rip;
    e.length = ins.length;
    std::memcpy(e.bytes, code, ins.length);
    e.ins = ins;
    std::memcpy(e.ops, ops, sizeof(e.ops));
    return &e;
}

}  // namespace

bool DecodeInstruction(const uint8_t* code, size_t codeSize, ZydisDecodedInstruction& ins, ZydisDecodedOperand* ops) {
    uint8_t patched[ZYDIS_MAX_INSTRUCTION_LENGTH];
    size_t patchedSize = codeSize;
    const uint8_t* decSrc = code;
    if (PreprocessTrapBytes(code, codeSize, patched, patchedSize)) decSrc = patched;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_decoder.decoder, decSrc, patchedSize, &ins, ops));
}

size_t ScanInstruction(const uint8_t* code, size_t codeSize, uint32_t* group, uint32_t* mnemonic) {
    uint8_t patched[ZYDIS_MAX_INSTRUCTION_LENGTH];
    size_t patchedSize = std::min<size_t>(codeSize, ZYDIS_MAX_INSTRUCTION_LENGTH);
    const uint8_t* decSrc = code;
    if (patchedSize >= 3 && (code[0] == 0xCE || (code[0] == 0x66 && code[1] == 0xCE))) {
        if (PreprocessTrapBytes(code, codeSize, patched, patchedSize)) decSrc = patched;
    }
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction ins;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&g_decoder.decoder, &ctx, decSrc, patchedSize, &ins))) return 0;
    if (group) *group = GroupOf(ins);
    if (mnemonic) *mnemonic = ins.mnemonic;
    return ins.length;
}

uint32_t InstructionGroup(const ZydisDecodedInstruction& ins) { return GroupOf(ins); }

EmuResult EmulateDecoded(EmuState& st, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops) {
    EmuResult r;
    r.mnemonic = ins.mnemonic;
    r.length = ins.length;
    r.group = GroupOf(ins);
    if (r.group == kGroupNone) {
        r.status = EmuStatus::NotTargetIsa;
        return r;
    }
    if (!(st.enabledGroups & r.group)) {
        r.status = EmuStatus::GroupDisabled;
        return r;
    }
    if (ins.avx.vector_length == 256 && !st.upperAvailable) {
        r.status = EmuStatus::NeedsUpperState;
        return r;
    }

    // Trabalha numa cópia: se algo falhar no meio, o estado original fica intacto.
    EmuState work = st;
    EmuContext c(work, ins, ops);
    bool handled = false;
    switch (r.group) {
        case kGroupF16C: handled = HandleF16C(c); break;
        case kGroupFMA: handled = HandleFma(c); break;
        case kGroupAVX2: handled = HandleAvx2(c); break;
        case kGroupBMI1:
        case kGroupBMI2:
        case kGroupLZCNT:
        case kGroupMOVBE: handled = HandleBmiAndMisc(c); break;
        case kGroupCPUID: handled = HandleSystem(c); break;
        default: break;
    }
    if (!handled) {
        r.status = EmuStatus::Unsupported;
        return r;
    }
    if (c.status != EmuStatus::Ok) {
        r.status = c.status;
        return r;
    }
    work.rip += ins.length;
    st = work;
    r.status = EmuStatus::Ok;
    return r;
}

EmuResult Emulate(EmuState& st, const uint8_t* code, size_t codeSize) {
    const DecodeEntry* entry = DecodeCached(st.rip, code, codeSize);
    if (!entry) {
        EmuResult r;
        r.status = EmuStatus::DecodeFailed;
        return r;
    }
    return EmulateDecoded(st, entry->ins, entry->ops);
}

}  // namespace ufr::emu
