// Hot-patch em tempo de execução: troca instruções emuladas por JMP para stubs nativos/genéricos.
// Ver HotPatch.hpp para a visão geral.

#include "emulation/HotPatch.hpp"

#include <windows.h>
#if defined(_MSC_VER)
#include <immintrin.h>
#include <intrin.h>
#endif

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstring>
#include <initializer_list>
#include <new>

#include <Zydis/Zydis.h>

#include "emulation/Emulator.hpp"

namespace ufr::emu::hotpatch {
namespace {

// ---------------------------------------------------------------------------------------------
// Estado global
// ---------------------------------------------------------------------------------------------
enum SiteState : uint8_t {
    kBuilding = 0,  // registrado, stub em construção (o código original ainda está intacto)
    kPatching = 1,  // bytes do JMP sendo escritos (ou desfeitos): quem tropeçar deve repetir
    kPatched = 2,   // JMP instalado
    kNoPatch = 3,   // continua por exceção (curta demais, sem stub, falha ao escrever)
    kReverted = 4,  // stub genérico falhou; bytes originais restaurados, continua por exceção
};

enum SiteKind : uint8_t { kKindTrap = 0, kKindNative = 1, kKindGeneric = 2, kKindReverted = 3 };

struct Site {
    uint64_t rip;
    uint32_t mnemonic;              // ZydisMnemonic (para o log)
    std::atomic<uint8_t> state;
    uint8_t kind;
    uint8_t len;
    uint8_t windowLen;              // bytes sobrescritos/realocados (= len, ou mais para instruções < 5 bytes)
    bool s_short() const { return len < 5; }
    uint8_t patchLen;               // bytes escritos no RIP: 5 (JMP rel32) ou 2 (JMP rel8 para uma caverna)
    std::atomic<uint64_t> cont;     // != 0: retomar aqui (bloco realocado no stub) em vez de rip+len
    uint8_t orig[16];
    std::atomic<uint64_t> hits;
    struct Decoded* dec;            // só para stubs genéricos (v2.6: o registro do site ficou enxuto)
};

struct Decoded {
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
};

constexpr size_t kTableBits = 18;  // v2.6: patch antecipado de ~20 mil sites + DLLs
constexpr size_t kTableSize = size_t{1} << kTableBits;
constexpr size_t kTableMask = kTableSize - 1;
constexpr size_t kMaxProbe = 256;

std::atomic<uint64_t>* g_keys = nullptr;
std::atomic<Site*>* g_sites = nullptr;

SRWLOCK g_lock = SRWLOCK_INIT;  // protege inserção, alocação de stubs e escrita de código
bool g_enabled = false;
Options g_options;
const uint32_t* g_enabledGroups = nullptr;
uint8_t* g_thunk = nullptr;
size_t g_allocGranularity = 0x10000;
uintptr_t g_minAppAddr = 0x10000;
uintptr_t g_maxAppAddr = 0x7FFFFFFEFFFFull;

std::atomic<uint64_t> g_nativeSites{0};
std::atomic<uint64_t> g_genericSites{0};
std::atomic<uint64_t> g_unpatchableSites{0};
std::atomic<uint64_t> g_revertedSites{0};
std::atomic<uint64_t> g_genericCalls{0};
std::atomic<uint64_t> g_relocatedSites{0};
std::atomic<uint64_t> g_caveSites{0};
std::atomic<uint64_t> g_eagerSites{0};
std::atomic<uint64_t> g_eagerSkipped{0};
uint64_t g_prof[8] = {};  // diagnóstico: ticks QPC por fase do patch antecipado
inline uint64_t Qpc() { LARGE_INTEGER v; QueryPerformanceCounter(&v); return static_cast<uint64_t>(v.QuadPart); }

void (*g_tickCallback)() = nullptr;
void (*g_countCallback)(uint32_t mnemonic, uint32_t group) = nullptr;

inline size_t HashRip(uint64_t rip) { return static_cast<size_t>((rip * 0x9E3779B97F4A7C15ull) >> (64 - kTableBits)); }

Site* Find(uint64_t rip) {
    if (!g_keys) return nullptr;
    size_t idx = HashRip(rip);
    for (size_t i = 0; i < kMaxProbe; ++i) {
        const uint64_t k = g_keys[idx].load(std::memory_order_acquire);
        if (k == 0) return nullptr;
        if (k == rip) return g_sites[idx].load(std::memory_order_acquire);
        idx = (idx + 1) & kTableMask;
    }
    return nullptr;
}

// Requer g_lock exclusivo.
bool Insert(Site* site) {
    size_t idx = HashRip(site->rip);
    for (size_t i = 0; i < kMaxProbe; ++i) {
        if (g_keys[idx].load(std::memory_order_relaxed) == 0) {
            g_sites[idx].store(site, std::memory_order_release);
            g_keys[idx].store(site->rip, std::memory_order_release);
            return true;
        }
        idx = (idx + 1) & kTableMask;
    }
    return false;
}

// ---------------------------------------------------------------------------------------------
// Memória: registros de sites (RW) e arenas de stubs (RWX, a ±2 GB do código)
// ---------------------------------------------------------------------------------------------
struct BumpChunk {
    uint8_t* base = nullptr;
    size_t used = 0;
    size_t size = 0;
};
BumpChunk g_siteChunk;

Site* AllocSite() {
    constexpr size_t kChunk = 4u << 20;
    const size_t need = (sizeof(Site) + 63) & ~size_t{63};
    if (!g_siteChunk.base || g_siteChunk.used + need > g_siteChunk.size) {
        auto* p = static_cast<uint8_t*>(VirtualAlloc(nullptr, kChunk, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!p) return nullptr;
        g_siteChunk = {p, 0, kChunk};
    }
    auto* s = reinterpret_cast<Site*>(g_siteChunk.base + g_siteChunk.used);
    g_siteChunk.used += need;
    return new (s) Site{};
}

BumpChunk g_decChunk;

Decoded* AllocDecoded() {
    constexpr size_t kChunk = 4u << 20;
    const size_t need = (sizeof(Decoded) + 63) & ~size_t{63};
    if (!g_decChunk.base || g_decChunk.used + need > g_decChunk.size) {
        auto* p = static_cast<uint8_t*>(VirtualAlloc(nullptr, kChunk, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!p) return nullptr;
        g_decChunk = {p, 0, kChunk};
    }
    auto* d = reinterpret_cast<Decoded*>(g_decChunk.base + g_decChunk.used);
    g_decChunk.used += need;
    return new (d) Decoded{};
}

struct Arena {
    uint8_t* base;
    size_t used;
    size_t size;
};
constexpr size_t kMaxArenas = 512;
constexpr size_t kArenaSize = 256u << 10;
constexpr size_t kStubSlot = 192;
constexpr int64_t kReach = 0x7FF00000ll;  // margem abaixo de 2 GB para rel32
Arena g_arenas[kMaxArenas];
std::atomic<size_t> g_arenaCount{0};

inline uintptr_t AlignDown(uintptr_t v, uintptr_t a) { return v - (v % a); }

bool InReach(uintptr_t lo, uintptr_t hi, uintptr_t site) {
    const int64_t a = static_cast<int64_t>(hi) - static_cast<int64_t>(site);
    const int64_t b = static_cast<int64_t>(site) - static_cast<int64_t>(lo);
    return a < kReach && b < kReach;
}

uint8_t* TryAllocAt(uintptr_t addr) {
    return static_cast<uint8_t*>(
        VirtualAlloc(reinterpret_cast<void*>(addr), kArenaSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
}

// Procura região livre perto de 'site' (mesma estratégia do MinHook: para baixo e depois para cima).
uint8_t* AllocArenaNear(uintptr_t site) {
    const uintptr_t gran = g_allocGranularity;
    const uintptr_t minAddr = std::max<uintptr_t>(g_minAppAddr, site > static_cast<uintptr_t>(kReach) ? site - kReach : 0);
    const uintptr_t maxAddr = std::min<uintptr_t>(g_maxAppAddr, site + kReach - kArenaSize);

    uintptr_t tryAddr = AlignDown(site, gran);
    for (int guard = 0; guard < 4096 && tryAddr >= minAddr + gran; ++guard) {
        tryAddr -= gran;
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(tryAddr), &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_FREE) {
            if (uint8_t* p = TryAllocAt(tryAddr)) return p;
        } else {
            const auto allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
            if (allocBase < gran) break;
            tryAddr = AlignDown(allocBase, gran);
        }
    }
    tryAddr = AlignDown(site, gran);
    for (int guard = 0; guard < 4096 && tryAddr <= maxAddr; ++guard) {
        tryAddr += gran;
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(tryAddr), &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_FREE) {
            if (uint8_t* p = TryAllocAt(tryAddr)) return p;
        } else {
            tryAddr = AlignDown(reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize + gran - 1, gran) - gran;
        }
    }
    return nullptr;
}

// Requer g_lock exclusivo.
uint8_t* AllocStub(uintptr_t site) {
    for (size_t i = g_arenaCount.load(std::memory_order_relaxed); i-- > 0;) {
        Arena& a = g_arenas[i];
        if (a.used + kStubSlot <= a.size &&
            InReach(reinterpret_cast<uintptr_t>(a.base), reinterpret_cast<uintptr_t>(a.base) + a.size, site)) {
            uint8_t* p = a.base + a.used;
            a.used += kStubSlot;
            return p;
        }
    }
    if (g_arenaCount.load(std::memory_order_relaxed) >= kMaxArenas) return nullptr;
    uint8_t* base = AllocArenaNear(site);
    if (!base) return nullptr;
    if (!InReach(reinterpret_cast<uintptr_t>(base), reinterpret_cast<uintptr_t>(base) + kArenaSize, site)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return nullptr;
    }
    std::memset(base, 0xCC, kArenaSize);
    const size_t idx = g_arenaCount.load(std::memory_order_relaxed);
    g_arenas[idx] = {base, kStubSlot, kArenaSize};
    g_arenaCount.store(idx + 1, std::memory_order_release);
    return base;
}

// ---------------------------------------------------------------------------------------------
// Montador mínimo sobre o encoder do Zydis
// ---------------------------------------------------------------------------------------------
ZydisEncoderOperand R(ZydisRegister r) {
    ZydisEncoderOperand o{};
    o.type = ZYDIS_OPERAND_TYPE_REGISTER;
    o.reg.value = r;
    return o;
}

ZydisEncoderOperand I(int64_t v) {
    ZydisEncoderOperand o{};
    o.type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
    o.imm.s = v;
    return o;
}

// 'size' em bytes; para LEA o encoder exige a largura de endereço (8).
ZydisEncoderOperand M(ZydisRegister base, int64_t disp, uint16_t size) {
    ZydisEncoderOperand o{};
    o.type = ZYDIS_OPERAND_TYPE_MEMORY;
    o.mem.base = base;
    o.mem.index = ZYDIS_REGISTER_NONE;
    o.mem.scale = 0;
    o.mem.displacement = disp;
    o.mem.size = size;
    return o;
}

class Asm {
public:
    Asm(uint8_t* buf, size_t cap) : buf_(buf), cap_(cap), addr_(reinterpret_cast<uint64_t>(buf)) {}

    bool Ok() const { return ok_; }
    size_t Size() const { return n_; }
    void Fail() { ok_ = false; }

    void Encode(ZydisEncoderRequest& req) {
        if (!ok_) return;
        req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        ZyanUSize len = cap_ - n_;
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstructionAbsolute(&req, buf_ + n_, &len, addr_ + n_))) {
            ok_ = false;
            return;
        }
        n_ += len;
    }
    void Reset() {
        n_ = 0;
        ok_ = true;
    }

    void Op(ZydisMnemonic m, std::initializer_list<ZydisEncoderOperand> ops) {
        if (!ok_) return;
        ZydisEncoderRequest req;
        std::memset(&req, 0, sizeof(req));
        req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        req.mnemonic = m;
        for (const auto& o : ops) req.operands[req.operand_count++] = o;
        ZyanUSize len = cap_ - n_;
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstructionAbsolute(&req, buf_ + n_, &len, addr_ + n_))) {
            ok_ = false;
            return;
        }
        n_ += len;
    }

    // Desvio para frente com rel32; devolve a posição do campo rel32 para Bind().
    size_t JumpFwd(ZydisMnemonic m) {
        if (!ok_) return 0;
        ZydisEncoderRequest req;
        std::memset(&req, 0, sizeof(req));
        req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        req.mnemonic = m;
        req.branch_type = ZYDIS_BRANCH_TYPE_NEAR;
        req.branch_width = ZYDIS_BRANCH_WIDTH_32;
        req.operand_count = 1;
        req.operands[0] = I(0);
        ZyanUSize len = cap_ - n_;
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, buf_ + n_, &len))) {
            ok_ = false;
            return 0;
        }
        n_ += len;
        return n_ - 4;
    }

    void Bind(size_t relPos) {
        if (!ok_) return;
        const int32_t rel = static_cast<int32_t>(static_cast<int64_t>(n_) - static_cast<int64_t>(relPos + 4));
        std::memcpy(buf_ + relPos, &rel, 4);
    }

    void JmpAbs(uint64_t target) {
        if (!ok_) return;
        const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(addr_ + n_ + 5);
        if (rel < INT32_MIN || rel > INT32_MAX || n_ + 5 > cap_) {
            ok_ = false;
            return;
        }
        buf_[n_] = 0xE9;
        const int32_t r32 = static_cast<int32_t>(rel);
        std::memcpy(buf_ + n_ + 1, &r32, 4);
        n_ += 5;
    }

    void Raw(std::initializer_list<uint8_t> bytes) {
        if (!ok_) return;
        if (n_ + bytes.size() > cap_) {
            ok_ = false;
            return;
        }
        for (uint8_t b : bytes) buf_[n_++] = b;
    }

    void Raw64(uint64_t v) {
        if (!ok_) return;
        if (n_ + 8 > cap_) {
            ok_ = false;
            return;
        }
        std::memcpy(buf_ + n_, &v, 8);
        n_ += 8;
    }

private:
    uint8_t* buf_;
    size_t cap_;
    uint64_t addr_;
    size_t n_ = 0;
    bool ok_ = true;
};

// ---------------------------------------------------------------------------------------------
// Templates nativos
// ---------------------------------------------------------------------------------------------
ZydisRegister Gpr64(ZydisRegister r) { return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r); }

ZydisRegister GprW(ZydisRegister r64, int bits) {
    return ZydisRegisterEncode(bits == 64 ? ZYDIS_REGCLASS_GPR64 : ZYDIS_REGCLASS_GPR32,
                               static_cast<ZyanU8>(ZydisRegisterGetId(r64)));
}

ZydisRegister VecReg(int id, bool ymm) {
    return ZydisRegisterEncode(ymm ? ZYDIS_REGCLASS_YMM : ZYDIS_REGCLASS_XMM, static_cast<ZyanU8>(id));
}

bool IsGprOperand(const ZydisDecodedOperand& o) {
    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    const ZydisRegisterClass cls = ZydisRegisterGetClass(o.reg.value);
    if (cls != ZYDIS_REGCLASS_GPR32 && cls != ZYDIS_REGCLASS_GPR64) return false;
    return ZydisRegisterGetId(o.reg.value) != 4;  // nada de RSP/ESP
}

bool IsVecOperand(const ZydisDecodedOperand& o) {
    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    const ZydisRegisterClass cls = ZydisRegisterGetClass(o.reg.value);
    return cls == ZYDIS_REGCLASS_XMM || cls == ZYDIS_REGCLASS_YMM;
}

// Registrador temporário fora de 'avoid' e fora da base/índice do operando de memória 'mem' (se houver).
// v2.5: a v2.4 ignorava a base/índice: "andn r14d, r11d, [rax]" escolhia RAX como temporário, sobrescrevia
// o endereço antes do acesso e lia 0xAAAAAAAA (crash do "New Game" em Control, exe+0x2E5A980).
ZydisRegister PickTemp(std::initializer_list<ZydisRegister> avoid, const ZydisDecodedOperand* mem = nullptr) {
    static const ZydisRegister kCandidates[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RSI,
                                                ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10,
                                                ZYDIS_REGISTER_R11, ZYDIS_REGISTER_RCX};
    ZydisRegister memBase = ZYDIS_REGISTER_NONE, memIndex = ZYDIS_REGISTER_NONE;
    if (mem && mem->type == ZYDIS_OPERAND_TYPE_MEMORY) {
        if (mem->mem.base != ZYDIS_REGISTER_NONE && mem->mem.base != ZYDIS_REGISTER_RIP) memBase = Gpr64(mem->mem.base);
        if (mem->mem.index != ZYDIS_REGISTER_NONE) memIndex = Gpr64(mem->mem.index);
    }
    for (ZydisRegister c : kCandidates) {
        bool used = (c == memBase) || (c == memIndex);
        for (ZydisRegister a : avoid) used |= (a == c);
        if (!used) return c;
    }
    return ZYDIS_REGISTER_NONE;
}

// Primeiro id de registrador vetorial (15..0) fora de 'avoid' (-1 = livre).
int PickVecTemp(std::initializer_list<int> avoid) {
    for (int c = 15; c >= 0; --c) {
        bool used = false;
        for (int a : avoid) used |= (a == c);
        if (!used) return c;
    }
    return -1;
}

// Metade alta (bytes 16..31) de um operando de memória de 256 bits já reposicionado.
ZydisEncoderOperand MemHigh(ZydisEncoderOperand m) {
    m.mem.displacement += 16;
    m.mem.size = 16;
    return m;
}

ZydisEncoderOperand MemResize(ZydisEncoderOperand m, uint16_t size) {
    m.mem.size = size;
    return m;
}

// Operando de memória do código original reposicionado para o stub. 'pushed' = bytes empilhados
// pelo stub antes do acesso (corrige endereçamento relativo a RSP).
bool RebaseMem(const ZydisDecodedInstruction& ins, const ZydisDecodedOperand& op, uint64_t siteNext, int64_t pushed,
               ZydisEncoderOperand& out) {
    if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
    if (ins.address_width != 64) return false;
    if (op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS) return false;
    out = ZydisEncoderOperand{};
    out.type = ZYDIS_OPERAND_TYPE_MEMORY;
    out.mem.base = op.mem.base;
    out.mem.index = op.mem.index;
    out.mem.scale = op.mem.index != ZYDIS_REGISTER_NONE ? op.mem.scale : 0;
    out.mem.size = static_cast<ZyanU16>(op.size / 8);
    int64_t disp = op.mem.disp.value;
    if (op.mem.base == ZYDIS_REGISTER_RIP) {
        if (op.mem.index != ZYDIS_REGISTER_NONE) return false;
        disp = static_cast<int64_t>(siteNext) + disp;  // encoder absoluto: endereço final
    } else if (op.mem.base == ZYDIS_REGISTER_RSP) {
        disp += pushed;
    } else if (op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE) {
        return false;
    }
    if (op.mem.index == ZYDIS_REGISTER_RSP) return false;
    out.mem.displacement = disp;
    return true;
}

bool BuildGprNative(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    const ZydisMnemonic mn = ins.mnemonic;
    if (!IsGprOperand(ops[0])) return false;
    const int bits = ops[0].size;
    if (bits != 32 && bits != 64) return false;
    const ZydisRegister d = Gpr64(ops[0].reg.value);

    switch (mn) {
        case ZYDIS_MNEMONIC_SHRX:
        case ZYDIS_MNEMONIC_SHLX:
        case ZYDIS_MNEMONIC_SARX: {
            if (!IsGprOperand(ops[2])) return false;
            const ZydisRegister c = Gpr64(ops[2].reg.value);
            const bool srcMem = ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY;
            if (!srcMem && !IsGprOperand(ops[1])) return false;
            const ZydisRegister s = srcMem ? ZYDIS_REGISTER_NONE : Gpr64(ops[1].reg.value);
            const ZydisRegister t = PickTemp({d, s, c, ZYDIS_REGISTER_RCX}, srcMem ? &ops[1] : nullptr);
            ZydisEncoderOperand mem{};
            if (srcMem && !RebaseMem(ins, ops[1], siteNext, 24, mem)) return false;
            const ZydisMnemonic shift =
                mn == ZYDIS_MNEMONIC_SHRX ? ZYDIS_MNEMONIC_SHR : (mn == ZYDIS_MNEMONIC_SHLX ? ZYDIS_MNEMONIC_SHL : ZYDIS_MNEMONIC_SAR);
            a.Op(ZYDIS_MNEMONIC_PUSHFQ, {});
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(ZYDIS_REGISTER_RCX)});
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            if (srcMem)
                a.Op(ZYDIS_MNEMONIC_MOV, {R(GprW(t, bits)), mem});
            else
                a.Op(ZYDIS_MNEMONIC_MOV, {R(t), R(s)});
            if (c != ZYDIS_REGISTER_RCX) a.Op(ZYDIS_MNEMONIC_MOV, {R(ZYDIS_REGISTER_RCX), R(c)});
            a.Op(shift, {R(GprW(t, bits)), R(ZYDIS_REGISTER_CL)});
            if (d == ZYDIS_REGISTER_RCX)
                a.Op(ZYDIS_MNEMONIC_MOV, {M(ZYDIS_REGISTER_RSP, 8, 8), R(t)});
            else
                a.Op(ZYDIS_MNEMONIC_MOV, {R(d), R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(ZYDIS_REGISTER_RCX)});
            a.Op(ZYDIS_MNEMONIC_POPFQ, {});
            break;
        }
        case ZYDIS_MNEMONIC_RORX: {
            if (!IsGprOperand(ops[1]) || ops[2].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
            const ZydisRegister s = Gpr64(ops[1].reg.value);
            const ZydisRegister t = PickTemp({d, s});
            a.Op(ZYDIS_MNEMONIC_PUSHFQ, {});
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            a.Op(ZYDIS_MNEMONIC_MOV, {R(t), R(s)});
            a.Op(ZYDIS_MNEMONIC_ROR, {R(GprW(t, bits)), I(static_cast<int64_t>(ops[2].imm.value.u & (bits - 1)))});
            a.Op(ZYDIS_MNEMONIC_MOV, {R(d), R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            a.Op(ZYDIS_MNEMONIC_POPFQ, {});
            break;
        }
        case ZYDIS_MNEMONIC_BLSR:
        case ZYDIS_MNEMONIC_BLSMSK:
        case ZYDIS_MNEMONIC_BLSI: {
            // Fonte registrador ou memória (v2.5: "blsr rax, [rcx+0x28]" de Control caía no stub genérico).
            const bool memSrc = ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY;
            if (!memSrc && !IsGprOperand(ops[1])) return false;
            const ZydisDecodedOperand* memOp = memSrc ? &ops[1] : nullptr;
            ZydisRegister s = memSrc ? ZYDIS_REGISTER_NONE : Gpr64(ops[1].reg.value);
            const ZydisRegister t = PickTemp({d, s}, memOp);
            const ZydisRegister v = memSrc ? PickTemp({d, t}, memOp) : ZYDIS_REGISTER_NONE;
            if (t == ZYDIS_REGISTER_NONE || (memSrc && v == ZYDIS_REGISTER_NONE)) return false;
            ZydisEncoderOperand mem{};
            if (memSrc && !RebaseMem(ins, ops[1], siteNext, 16, mem)) return false;
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            if (memSrc) {
                a.Op(ZYDIS_MNEMONIC_PUSH, {R(v)});
                a.Op(ZYDIS_MNEMONIC_MOV, {R(GprW(v, bits)), mem});  // carrega antes de escrever qualquer registrador
                s = v;
            }
            const ZydisRegister tw = GprW(t, bits), sw = GprW(s, bits);
            if (mn == ZYDIS_MNEMONIC_BLSI) {
                a.Op(ZYDIS_MNEMONIC_MOV, {R(tw), R(sw)});
                a.Op(ZYDIS_MNEMONIC_NEG, {R(tw)});
                a.Op(ZYDIS_MNEMONIC_AND, {R(tw), R(sw)});
                const size_t toZero = a.JumpFwd(ZYDIS_MNEMONIC_JZ);
                a.Op(ZYDIS_MNEMONIC_STC, {});  // CF = (fonte != 0)
                a.Bind(toZero);
            } else {
                a.Op(ZYDIS_MNEMONIC_TEST, {R(sw), R(sw)});
                const size_t toNonZero = a.JumpFwd(ZYDIS_MNEMONIC_JNZ);
                // fonte == 0: CF=1. BLSR -> 0 (ZF=1); BLSMSK -> todos os bits (ZF=0, SF=1).
                if (mn == ZYDIS_MNEMONIC_BLSR) {
                    a.Op(ZYDIS_MNEMONIC_XOR, {R(GprW(t, 32)), R(GprW(t, 32))});
                } else {
                    a.Op(ZYDIS_MNEMONIC_MOV, {R(tw), I(-1)});
                    a.Op(ZYDIS_MNEMONIC_TEST, {R(tw), R(tw)});
                }
                a.Op(ZYDIS_MNEMONIC_STC, {});
                const size_t toDone = a.JumpFwd(ZYDIS_MNEMONIC_JMP);
                a.Bind(toNonZero);
                a.Op(ZYDIS_MNEMONIC_LEA, {R(tw), M(s, -1, 8)});
                a.Op(mn == ZYDIS_MNEMONIC_BLSR ? ZYDIS_MNEMONIC_AND : ZYDIS_MNEMONIC_XOR, {R(tw), R(sw)});
                a.Bind(toDone);
            }
            if (memSrc) a.Op(ZYDIS_MNEMONIC_POP, {R(v)});
            a.Op(ZYDIS_MNEMONIC_MOV, {R(d), R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            break;
        }
        case ZYDIS_MNEMONIC_ANDN: {
            if (!IsGprOperand(ops[1])) return false;
            const ZydisRegister s1 = Gpr64(ops[1].reg.value);
            const bool memSrc = ops[2].type == ZYDIS_OPERAND_TYPE_MEMORY;
            if (!memSrc && !IsGprOperand(ops[2])) return false;
            const ZydisRegister s2 = memSrc ? ZYDIS_REGISTER_NONE : Gpr64(ops[2].reg.value);
            const ZydisRegister t = PickTemp({d, s1, s2}, memSrc ? &ops[2] : nullptr);
            if (t == ZYDIS_REGISTER_NONE) return false;
            ZydisEncoderOperand mem{};
            if (memSrc && !RebaseMem(ins, ops[2], siteNext, 8, mem)) return false;
            const ZydisRegister tw = GprW(t, bits);
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            a.Op(ZYDIS_MNEMONIC_MOV, {R(tw), R(GprW(s1, bits))});
            a.Op(ZYDIS_MNEMONIC_NOT, {R(tw)});
            if (memSrc)
                a.Op(ZYDIS_MNEMONIC_AND, {R(tw), mem});
            else
                a.Op(ZYDIS_MNEMONIC_AND, {R(tw), R(GprW(s2, bits))});
            a.Op(ZYDIS_MNEMONIC_MOV, {R(d), R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            break;
        }
        case ZYDIS_MNEMONIC_BZHI: {
            // bzhi d, s|m, idx: zera os bits >= idx[7:0]; CF=1 se idx[7:0] >= largura. ZF/SF do resultado, OF=0.
            if (!IsGprOperand(ops[2]) || d == ZYDIS_REGISTER_RCX) return false;
            const bool memSrc = ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY;
            if (!memSrc && !IsGprOperand(ops[1])) return false;
            const ZydisRegister s = memSrc ? ZYDIS_REGISTER_NONE : Gpr64(ops[1].reg.value);
            const ZydisRegister idx = Gpr64(ops[2].reg.value);
            const ZydisRegister t = PickTemp({d, idx, ZYDIS_REGISTER_RCX}, memSrc ? &ops[1] : nullptr);
            const ZydisRegister u = PickTemp({d, t, ZYDIS_REGISTER_RCX}, memSrc ? &ops[1] : nullptr);
            if (t == ZYDIS_REGISTER_NONE || u == ZYDIS_REGISTER_NONE) return false;
            ZydisEncoderOperand mem{};
            if (memSrc && !RebaseMem(ins, ops[1], siteNext, 24, mem)) return false;
            const ZydisRegister tw = GprW(t, bits), uw = GprW(u, bits);
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(ZYDIS_REGISTER_RCX)});
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(u)});
            if (memSrc)
                a.Op(ZYDIS_MNEMONIC_MOV, {R(tw), mem});
            else
                a.Op(ZYDIS_MNEMONIC_MOV, {R(tw), R(GprW(s, bits))});  // 32 bits: zera a metade alta como o original
            if (idx != ZYDIS_REGISTER_RCX) a.Op(ZYDIS_MNEMONIC_MOV, {R(ZYDIS_REGISTER_RCX), R(idx)});
            a.Op(ZYDIS_MNEMONIC_CMP, {R(ZYDIS_REGISTER_CL), I(bits)});
            const size_t toBig = a.JumpFwd(ZYDIS_MNEMONIC_JNB);  // cl >= largura
            a.Op(ZYDIS_MNEMONIC_MOV, {R(uw), I(-1)});
            a.Op(ZYDIS_MNEMONIC_SHL, {R(uw), R(ZYDIS_REGISTER_CL)});
            a.Op(ZYDIS_MNEMONIC_NOT, {R(uw)});
            a.Op(ZYDIS_MNEMONIC_AND, {R(tw), R(uw)});
            a.Op(ZYDIS_MNEMONIC_TEST, {R(tw), R(tw)});  // ZF/SF/PF; CF=OF=0
            const size_t toDone = a.JumpFwd(ZYDIS_MNEMONIC_JMP);
            a.Bind(toBig);
            a.Op(ZYDIS_MNEMONIC_TEST, {R(tw), R(tw)});
            a.Op(ZYDIS_MNEMONIC_STC, {});
            a.Bind(toDone);
            a.Op(ZYDIS_MNEMONIC_MOV, {R(GprW(d, bits)), R(tw)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(u)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(ZYDIS_REGISTER_RCX)});
            break;
        }
        case ZYDIS_MNEMONIC_TZCNT:
        case ZYDIS_MNEMONIC_LZCNT: {
            if (!IsGprOperand(ops[1])) return false;
            const ZydisRegister s = Gpr64(ops[1].reg.value);
            const ZydisRegister t = PickTemp({d, s});
            const ZydisRegister tw = GprW(t, bits), sw = GprW(s, bits);
            const bool tz = mn == ZYDIS_MNEMONIC_TZCNT;
            a.Op(ZYDIS_MNEMONIC_PUSH, {R(t)});
            a.Op(tz ? ZYDIS_MNEMONIC_BSF : ZYDIS_MNEMONIC_BSR, {R(tw), R(sw)});
            const size_t toNonZero = a.JumpFwd(ZYDIS_MNEMONIC_JNZ);
            // fonte == 0: resultado = largura, CF=1, ZF=0.
            a.Op(ZYDIS_MNEMONIC_MOV, {R(GprW(t, 32)), I(bits)});
            a.Op(ZYDIS_MNEMONIC_TEST, {R(GprW(t, 32)), R(GprW(t, 32))});
            a.Op(ZYDIS_MNEMONIC_STC, {});
            const size_t toDone = a.JumpFwd(ZYDIS_MNEMONIC_JMP);
            a.Bind(toNonZero);
            if (tz)
                a.Op(ZYDIS_MNEMONIC_TEST, {R(tw), R(tw)});  // ZF = (resultado == 0), CF = 0
            else
                a.Op(ZYDIS_MNEMONIC_XOR, {R(tw), I(bits - 1)});  // lzcnt = (largura-1) - bsr
            a.Bind(toDone);
            a.Op(ZYDIS_MNEMONIC_MOV, {R(d), R(t)});
            a.Op(ZYDIS_MNEMONIC_POP, {R(t)});
            break;
        }
        default: return false;
    }
    return a.Ok();
}

struct FmaForm {
    ZydisMnemonic mn;
    int order;  // 132, 213, 231
    int kind;   // 0 madd, 1 msub, 2 nmadd, 3 nmsub
    bool pd;
};

const FmaForm kFmaForms[] = {
    {ZYDIS_MNEMONIC_VFMADD132PS, 132, 0, false},  {ZYDIS_MNEMONIC_VFMADD213PS, 213, 0, false},
    {ZYDIS_MNEMONIC_VFMADD231PS, 231, 0, false},  {ZYDIS_MNEMONIC_VFMADD132PD, 132, 0, true},
    {ZYDIS_MNEMONIC_VFMADD213PD, 213, 0, true},   {ZYDIS_MNEMONIC_VFMADD231PD, 231, 0, true},
    {ZYDIS_MNEMONIC_VFMSUB132PS, 132, 1, false},  {ZYDIS_MNEMONIC_VFMSUB213PS, 213, 1, false},
    {ZYDIS_MNEMONIC_VFMSUB231PS, 231, 1, false},  {ZYDIS_MNEMONIC_VFMSUB132PD, 132, 1, true},
    {ZYDIS_MNEMONIC_VFMSUB213PD, 213, 1, true},   {ZYDIS_MNEMONIC_VFMSUB231PD, 231, 1, true},
    {ZYDIS_MNEMONIC_VFNMADD132PS, 132, 2, false}, {ZYDIS_MNEMONIC_VFNMADD213PS, 213, 2, false},
    {ZYDIS_MNEMONIC_VFNMADD231PS, 231, 2, false}, {ZYDIS_MNEMONIC_VFNMADD132PD, 132, 2, true},
    {ZYDIS_MNEMONIC_VFNMADD213PD, 213, 2, true},  {ZYDIS_MNEMONIC_VFNMADD231PD, 231, 2, true},
    {ZYDIS_MNEMONIC_VFNMSUB132PS, 132, 3, false}, {ZYDIS_MNEMONIC_VFNMSUB213PS, 213, 3, false},
    {ZYDIS_MNEMONIC_VFNMSUB231PS, 231, 3, false}, {ZYDIS_MNEMONIC_VFNMSUB132PD, 132, 3, true},
    {ZYDIS_MNEMONIC_VFNMSUB213PD, 213, 3, true},  {ZYDIS_MNEMONIC_VFNMSUB231PD, 231, 3, true},
    // v2.6: fmaddsub (kind 4: par a*b-c, ímpar a*b+c) e fmsubadd (kind 5: par a*b+c, ímpar a*b-c)
    {ZYDIS_MNEMONIC_VFMADDSUB132PS, 132, 4, false}, {ZYDIS_MNEMONIC_VFMADDSUB213PS, 213, 4, false},
    {ZYDIS_MNEMONIC_VFMADDSUB231PS, 231, 4, false}, {ZYDIS_MNEMONIC_VFMADDSUB132PD, 132, 4, true},
    {ZYDIS_MNEMONIC_VFMADDSUB213PD, 213, 4, true},  {ZYDIS_MNEMONIC_VFMADDSUB231PD, 231, 4, true},
    {ZYDIS_MNEMONIC_VFMSUBADD132PS, 132, 5, false}, {ZYDIS_MNEMONIC_VFMSUBADD213PS, 213, 5, false},
    {ZYDIS_MNEMONIC_VFMSUBADD231PS, 231, 5, false}, {ZYDIS_MNEMONIC_VFMSUBADD132PD, 132, 5, true},
    {ZYDIS_MNEMONIC_VFMSUBADD213PD, 213, 5, true},  {ZYDIS_MNEMONIC_VFMSUBADD231PD, 231, 5, true},
};

bool BuildFmaNative(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    const FmaForm* form = nullptr;
    for (const auto& f : kFmaForms)
        if (f.mn == ins.mnemonic) form = &f;
    if (!form) return false;
    if (!IsVecOperand(ops[0]) || !IsVecOperand(ops[1])) return false;
    const bool ymm = ins.avx.vector_length == 256;
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    const int id1 = ZydisRegisterGetId(ops[1].reg.value);
    const bool mem3 = ops[2].type == ZYDIS_OPERAND_TYPE_MEMORY;
    if (!mem3 && !IsVecOperand(ops[2])) return false;
    const int id3 = mem3 ? -1 : ZydisRegisterGetId(ops[2].reg.value);
    int idT = -1, idT2 = -1;
    for (int c = 15; c >= 0; --c)
        if (c != idD && c != id1 && c != id3) {
            idT = c;
            break;
        }
    const bool addsubKind = form->kind >= 4;
    if (addsubKind)
        for (int c = 15; c >= 0; --c)
            if (c != idD && c != id1 && c != id3 && c != idT) {
                idT2 = c;
                break;
            }
    if (idT < 0 || (addsubKind && idT2 < 0)) return false;
    ZydisEncoderOperand mem{};
    if (mem3 && !RebaseMem(ins, ops[2], siteNext, addsubKind ? 64 : 32, mem)) return false;

    struct Src {
        bool isMem;
        int id;
    };
    const Src dS{false, idD}, s1{false, id1}, s3{mem3, id3};
    Src av{}, bv{}, cv{};
    switch (form->order) {
        case 132: av = dS, bv = s3, cv = s1; break;
        case 213: av = s1, bv = dS, cv = s3; break;
        default: av = s1, bv = s3, cv = dS; break;
    }
    auto Op = [&](const Src& s) { return s.isMem ? mem : R(VecReg(s.id, ymm)); };
    const ZydisRegister vd = VecReg(idD, ymm), vt = VecReg(idT, ymm);
    const ZydisMnemonic mul = form->pd ? ZYDIS_MNEMONIC_VMULPD : ZYDIS_MNEMONIC_VMULPS;
    const ZydisMnemonic add = form->pd ? ZYDIS_MNEMONIC_VADDPD : ZYDIS_MNEMONIC_VADDPS;
    const ZydisMnemonic sub = form->pd ? ZYDIS_MNEMONIC_VSUBPD : ZYDIS_MNEMONIC_VSUBPS;
    const ZydisMnemonic xorp = form->pd ? ZYDIS_MNEMONIC_VXORPD : ZYDIS_MNEMONIC_VXORPS;
    const ZydisMnemonic movu = form->pd ? ZYDIS_MNEMONIC_VMOVUPD : ZYDIS_MNEMONIC_VMOVUPS;

    if (addsubKind) {
        const ZydisMnemonic addsubM = form->pd ? ZYDIS_MNEMONIC_VADDSUBPD : ZYDIS_MNEMONIC_VADDSUBPS;
        a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -64, 8)});
        a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT, true))});
        a.Op(mul, {R(vt), Op(av), Op(bv)});
        if (form->kind == 4) {
            a.Op(addsubM, {R(vd), R(vt), Op(cv)});
        } else {
            a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 32, 32), R(VecReg(idT2, true))});
            const ZydisRegister vt2 = VecReg(idT2, ymm);
            a.Op(xorp, {R(vt2), R(vt2), R(vt2)});
            a.Op(sub, {R(vt2), R(vt2), Op(cv)});  // -c
            a.Op(addsubM, {R(vd), R(vt), R(vt2)});
            a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT2, true)), M(ZYDIS_REGISTER_RSP, 32, 32)});
        }
        a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
        a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 64, 8)});
        return a.Ok();
    }
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -32, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT, true))});
    a.Op(mul, {R(vt), Op(av), Op(bv)});
    switch (form->kind) {
        case 0: a.Op(add, {R(vd), R(vt), Op(cv)}); break;
        case 1: a.Op(sub, {R(vd), R(vt), Op(cv)}); break;
        case 2:
            if (cv.isMem) {
                a.Op(movu, {R(vd), mem});
                a.Op(sub, {R(vd), R(vd), R(vt)});
            } else {
                a.Op(sub, {R(vd), Op(cv), R(vt)});
            }
            break;
        default:
            a.Op(add, {R(vt), R(vt), Op(cv)});
            a.Op(xorp, {R(vd), R(vd), R(vd)});
            a.Op(sub, {R(vd), R(vd), R(vt)});
            break;
    }
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 32, 8)});
    return a.Ok();
}

// FMA escalar (ss/sd) como mul+add AVX1 (dois arredondamentos, como o NativeFma empacotado).
// Resultado só na posição 0: bits 127:32 (ou 127:64) do destino preservados com vblendps/vblendpd,
// bits 255:128 zerados (VEX.128), igual à instrução original.
struct FmaScalarForm {
    ZydisMnemonic mn;
    int order;
    int kind;
    bool sd;
};

const FmaScalarForm kFmaScalarForms[] = {
    {ZYDIS_MNEMONIC_VFMADD132SS, 132, 0, false},  {ZYDIS_MNEMONIC_VFMADD213SS, 213, 0, false},
    {ZYDIS_MNEMONIC_VFMADD231SS, 231, 0, false},  {ZYDIS_MNEMONIC_VFMADD132SD, 132, 0, true},
    {ZYDIS_MNEMONIC_VFMADD213SD, 213, 0, true},   {ZYDIS_MNEMONIC_VFMADD231SD, 231, 0, true},
    {ZYDIS_MNEMONIC_VFMSUB132SS, 132, 1, false},  {ZYDIS_MNEMONIC_VFMSUB213SS, 213, 1, false},
    {ZYDIS_MNEMONIC_VFMSUB231SS, 231, 1, false},  {ZYDIS_MNEMONIC_VFMSUB132SD, 132, 1, true},
    {ZYDIS_MNEMONIC_VFMSUB213SD, 213, 1, true},   {ZYDIS_MNEMONIC_VFMSUB231SD, 231, 1, true},
    {ZYDIS_MNEMONIC_VFNMADD132SS, 132, 2, false}, {ZYDIS_MNEMONIC_VFNMADD213SS, 213, 2, false},
    {ZYDIS_MNEMONIC_VFNMADD231SS, 231, 2, false}, {ZYDIS_MNEMONIC_VFNMADD132SD, 132, 2, true},
    {ZYDIS_MNEMONIC_VFNMADD213SD, 213, 2, true},  {ZYDIS_MNEMONIC_VFNMADD231SD, 231, 2, true},
    {ZYDIS_MNEMONIC_VFNMSUB132SS, 132, 3, false}, {ZYDIS_MNEMONIC_VFNMSUB213SS, 213, 3, false},
    {ZYDIS_MNEMONIC_VFNMSUB231SS, 231, 3, false}, {ZYDIS_MNEMONIC_VFNMSUB132SD, 132, 3, true},
    {ZYDIS_MNEMONIC_VFNMSUB213SD, 213, 3, true},  {ZYDIS_MNEMONIC_VFNMSUB231SD, 231, 3, true},
};

bool BuildFmaScalarNative(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    const FmaScalarForm* form = nullptr;
    for (const auto& f : kFmaScalarForms)
        if (f.mn == ins.mnemonic) form = &f;
    if (!form) return false;
    if (!IsVecOperand(ops[0]) || !IsVecOperand(ops[1])) return false;
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    const int id1 = ZydisRegisterGetId(ops[1].reg.value);
    const bool mem3 = ops[2].type == ZYDIS_OPERAND_TYPE_MEMORY;
    if (!mem3 && !IsVecOperand(ops[2])) return false;
    const int id3 = mem3 ? -1 : ZydisRegisterGetId(ops[2].reg.value);
    const int idT1 = PickVecTemp({idD, id1, id3});
    const int idT2 = PickVecTemp({idD, id1, id3, idT1});
    if (idT1 < 0 || idT2 < 0) return false;
    ZydisEncoderOperand mem{};
    if (mem3 && !RebaseMem(ins, ops[2], siteNext, 64, mem)) return false;

    struct Src {
        bool isMem;
        int id;
    };
    const Src dS{false, idD}, s1{false, id1}, s3{mem3, id3};
    Src av{}, bv{}, cv{};
    switch (form->order) {
        case 132: av = dS, bv = s3, cv = s1; break;
        case 213: av = s1, bv = dS, cv = s3; break;
        default: av = s1, bv = s3, cv = dS; break;
    }
    if (av.isMem) return false;
    auto Op = [&](const Src& x) { return x.isMem ? mem : R(VecReg(x.id, false)); };
    const ZydisRegister xd = VecReg(idD, false), t1 = VecReg(idT1, false), t2 = VecReg(idT2, false);
    const bool sd = form->sd;
    const ZydisMnemonic mul = sd ? ZYDIS_MNEMONIC_VMULSD : ZYDIS_MNEMONIC_VMULSS;
    const ZydisMnemonic add = sd ? ZYDIS_MNEMONIC_VADDSD : ZYDIS_MNEMONIC_VADDSS;
    const ZydisMnemonic sub = sd ? ZYDIS_MNEMONIC_VSUBSD : ZYDIS_MNEMONIC_VSUBSS;
    const ZydisMnemonic movs = sd ? ZYDIS_MNEMONIC_VMOVSD : ZYDIS_MNEMONIC_VMOVSS;
    const ZydisMnemonic blend = sd ? ZYDIS_MNEMONIC_VBLENDPD : ZYDIS_MNEMONIC_VBLENDPS;

    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -64, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT1, true))});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 32, 32), R(VecReg(idT2, true))});
    a.Op(mul, {R(t1), Op(av), Op(bv)});
    switch (form->kind) {
        case 0: a.Op(add, {R(t1), R(t1), Op(cv)}); break;  // a*b + c
        case 1: a.Op(sub, {R(t1), R(t1), Op(cv)}); break;  // a*b - c
        case 2:                                              // c - a*b
            if (cv.isMem) {
                a.Op(movs, {R(t2), mem});
                a.Op(sub, {R(t1), R(t2), R(t1)});
            } else {
                a.Op(sub, {R(t1), Op(cv), R(t1)});
            }
            break;
        default:  // -(a*b) - c
            a.Op(ZYDIS_MNEMONIC_VXORPS, {R(t2), R(t2), R(t2)});
            a.Op(sub, {R(t1), R(t2), R(t1)});
            a.Op(sub, {R(t1), R(t1), Op(cv)});
            break;
    }
    a.Op(blend, {R(xd), R(xd), R(t1), I(1)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT2, true)), M(ZYDIS_REGISTER_RSP, 32, 32)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT1, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 64, 8)});
    return a.Ok();
}

// AVX2 inteiro de 256 bits que opera em duas metades de 128 bits independentes: executa como duas
// instruções VEX.128 do AVX1 (mesmo mnemônico) + vinsertf128. Ordem: metade alta num temporário ANTES
// de escrever o destino (destino pode ser igual a qualquer fonte).
bool IsLaneSplittable(ZydisMnemonic mn) {
    switch (mn) {
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
        case ZYDIS_MNEMONIC_VPCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTW: case ZYDIS_MNEMONIC_VPCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTQ:
        case ZYDIS_MNEMONIC_VPAND: case ZYDIS_MNEMONIC_VPANDN: case ZYDIS_MNEMONIC_VPOR: case ZYDIS_MNEMONIC_VPXOR:
        case ZYDIS_MNEMONIC_VPADDB: case ZYDIS_MNEMONIC_VPADDW: case ZYDIS_MNEMONIC_VPADDD: case ZYDIS_MNEMONIC_VPADDQ:
        case ZYDIS_MNEMONIC_VPSUBB: case ZYDIS_MNEMONIC_VPSUBW: case ZYDIS_MNEMONIC_VPSUBD: case ZYDIS_MNEMONIC_VPSUBQ:
        case ZYDIS_MNEMONIC_VPADDSB: case ZYDIS_MNEMONIC_VPADDSW: case ZYDIS_MNEMONIC_VPADDUSB: case ZYDIS_MNEMONIC_VPADDUSW:
        case ZYDIS_MNEMONIC_VPSUBSB: case ZYDIS_MNEMONIC_VPSUBSW: case ZYDIS_MNEMONIC_VPSUBUSB: case ZYDIS_MNEMONIC_VPSUBUSW:
        case ZYDIS_MNEMONIC_VPMINUB: case ZYDIS_MNEMONIC_VPMINUW: case ZYDIS_MNEMONIC_VPMINUD:
        case ZYDIS_MNEMONIC_VPMINSB: case ZYDIS_MNEMONIC_VPMINSW: case ZYDIS_MNEMONIC_VPMINSD:
        case ZYDIS_MNEMONIC_VPMAXUB: case ZYDIS_MNEMONIC_VPMAXUW: case ZYDIS_MNEMONIC_VPMAXUD:
        case ZYDIS_MNEMONIC_VPMAXSB: case ZYDIS_MNEMONIC_VPMAXSW: case ZYDIS_MNEMONIC_VPMAXSD:
        case ZYDIS_MNEMONIC_VPMULLW: case ZYDIS_MNEMONIC_VPMULLD: case ZYDIS_MNEMONIC_VPMULHW: case ZYDIS_MNEMONIC_VPMULHUW:
        case ZYDIS_MNEMONIC_VPMULUDQ: case ZYDIS_MNEMONIC_VPMULDQ: case ZYDIS_MNEMONIC_VPMADDWD: case ZYDIS_MNEMONIC_VPMADDUBSW:
        case ZYDIS_MNEMONIC_VPMULHRSW: case ZYDIS_MNEMONIC_VPAVGB: case ZYDIS_MNEMONIC_VPAVGW: case ZYDIS_MNEMONIC_VPSADBW:
        case ZYDIS_MNEMONIC_VPSHUFB: case ZYDIS_MNEMONIC_VPSIGNB: case ZYDIS_MNEMONIC_VPSIGNW: case ZYDIS_MNEMONIC_VPSIGND:
        case ZYDIS_MNEMONIC_VPUNPCKLBW: case ZYDIS_MNEMONIC_VPUNPCKHBW: case ZYDIS_MNEMONIC_VPUNPCKLWD: case ZYDIS_MNEMONIC_VPUNPCKHWD:
        case ZYDIS_MNEMONIC_VPUNPCKLDQ: case ZYDIS_MNEMONIC_VPUNPCKHDQ: case ZYDIS_MNEMONIC_VPUNPCKLQDQ: case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
        case ZYDIS_MNEMONIC_VPACKSSWB: case ZYDIS_MNEMONIC_VPACKSSDW: case ZYDIS_MNEMONIC_VPACKUSWB: case ZYDIS_MNEMONIC_VPACKUSDW:
        case ZYDIS_MNEMONIC_VPHADDW: case ZYDIS_MNEMONIC_VPHADDD: case ZYDIS_MNEMONIC_VPHSUBW: case ZYDIS_MNEMONIC_VPHSUBD:
        case ZYDIS_MNEMONIC_VPALIGNR: case ZYDIS_MNEMONIC_VPBLENDW: case ZYDIS_MNEMONIC_VPSHUFD: case ZYDIS_MNEMONIC_VPSHUFHW:
        case ZYDIS_MNEMONIC_VPSHUFLW: case ZYDIS_MNEMONIC_VPABSB: case ZYDIS_MNEMONIC_VPABSW: case ZYDIS_MNEMONIC_VPABSD:
        case ZYDIS_MNEMONIC_VPSLLW: case ZYDIS_MNEMONIC_VPSLLD: case ZYDIS_MNEMONIC_VPSLLQ: case ZYDIS_MNEMONIC_VPSRLW:
        case ZYDIS_MNEMONIC_VPSRLD: case ZYDIS_MNEMONIC_VPSRLQ: case ZYDIS_MNEMONIC_VPSRAW: case ZYDIS_MNEMONIC_VPSRAD:
        case ZYDIS_MNEMONIC_VPSLLDQ: case ZYDIS_MNEMONIC_VPSRLDQ:  // (vmpsadbw: imm diferente por metade)
            return true;
        default: return false;
    }
}

bool BuildLaneSplit(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    if (ins.avx.vector_length != 256 || !IsLaneSplittable(ins.mnemonic)) return false;
    const int n = ins.operand_count_visible;
    if (n < 2 || n > 4 || !IsVecOperand(ops[0])) return false;
    // Formas aceitas: (d, s1[, s2|m][, imm8]) e (d, s|m[, imm8]); o contador de deslocamento em XMM
    // (vpslld ymm, ymm, xmm) vale para as duas metades: usa o mesmo registrador nas duas.
    bool hasImm = ops[n - 1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
    const int nSrc = n - 1 - (hasImm ? 1 : 0);
    if (nSrc < 1 || nSrc > 2) return false;
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    int idS[2] = {-1, -1};
    bool srcIsMem[2] = {false, false};
    bool srcIsXmmCount[2] = {false, false};
    int memIdx = -1;
    for (int i = 0; i < nSrc; ++i) {
        const ZydisDecodedOperand& o = ops[1 + i];
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (memIdx >= 0) return false;
            memIdx = i;
            srcIsMem[i] = true;
            if (o.size != 256) {
                if (i == nSrc - 1 && o.size == 128) srcIsXmmCount[i] = true;  // contador m128
                else return false;
            }
        } else if (IsVecOperand(o)) {
            idS[i] = ZydisRegisterGetId(o.reg.value);
            if (ZydisRegisterGetClass(o.reg.value) == ZYDIS_REGCLASS_XMM) {
                if (i != nSrc - 1 || i == 0) return false;
                srcIsXmmCount[i] = true;
            }
        } else {
            return false;
        }
    }
    const int idT1 = PickVecTemp({idD, idS[0], idS[1]});
    const int idT2 = PickVecTemp({idD, idS[0], idS[1], idT1});
    if (idT1 < 0 || idT2 < 0) return false;
    ZydisEncoderOperand mem{};
    if (memIdx >= 0 && !RebaseMem(ins, ops[1 + memIdx], siteNext, 64, mem)) return false;
    const ZydisEncoderOperand imm = hasImm ? I(static_cast<int64_t>(ops[n - 1].imm.value.u & 0xFF)) : ZydisEncoderOperand{};
    const ZydisRegister xT1 = VecReg(idT1, false), xT2 = VecReg(idT2, false);

    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -64, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT1, true))});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 32, 32), R(VecReg(idT2, true))});

    // Metade alta -> T1 (fonte 0 de registrador extraída para T1; fonte 1 de registrador para T2).
    ZydisEncoderOperand hi[2], lo[2];
    for (int i = 0; i < nSrc; ++i) {
        if (srcIsMem[i]) {
            hi[i] = srcIsXmmCount[i] ? MemResize(mem, 16) : MemHigh(mem);
            lo[i] = MemResize(mem, 16);
        } else if (srcIsXmmCount[i]) {
            hi[i] = lo[i] = R(VecReg(idS[i], false));
        } else {
            const ZydisRegister xt = i == 0 ? xT1 : xT2;
            a.Op(ZYDIS_MNEMONIC_VEXTRACTF128, {R(xt), R(VecReg(idS[i], true)), I(1)});
            hi[i] = R(xt);
            lo[i] = R(VecReg(idS[i], false));
        }
    }
    const ZydisMnemonic mn = ins.mnemonic;
    const ZydisRegister xd = VecReg(idD, false);
    auto Emit = [&](ZydisRegister dst, const ZydisEncoderOperand* src) {
        if (nSrc == 1 && hasImm) a.Op(mn, {R(dst), src[0], imm});
        else if (nSrc == 1) a.Op(mn, {R(dst), src[0]});
        else if (hasImm) a.Op(mn, {R(dst), src[0], src[1], imm});
        else a.Op(mn, {R(dst), src[0], src[1]});
    };
    // Fonte 0 da metade alta em memória (ex.: vpshufd ymm, [m], imm): o resultado vai para T1 de qualquer forma.
    Emit(xT1, hi);
    Emit(xd, lo);  // VEX.128: zera 255:128 do destino
    a.Op(ZYDIS_MNEMONIC_VINSERTF128, {R(VecReg(idD, true)), R(VecReg(idD, true)), R(xT1), I(1)});

    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT2, true)), M(ZYDIS_REGISTER_RSP, 32, 32)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT1, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 64, 8)});
    return a.Ok();
}

// vpmovzx*/vpmovsx* ymm, xmm|m: cada metade de 128 bits vem de uma instrução VEX.128 (AVX1) sobre a fatia
// correspondente da fonte (16/razão bytes por metade).
bool BuildPmovExt(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    ZydisMnemonic m128 = ZYDIS_MNEMONIC_INVALID;
    int half = 0;  // bytes de entrada por metade
    switch (ins.mnemonic) {
        case ZYDIS_MNEMONIC_VPMOVZXBW: case ZYDIS_MNEMONIC_VPMOVSXBW: half = 8; break;
        case ZYDIS_MNEMONIC_VPMOVZXBD: case ZYDIS_MNEMONIC_VPMOVSXBD: half = 4; break;
        case ZYDIS_MNEMONIC_VPMOVZXBQ: case ZYDIS_MNEMONIC_VPMOVSXBQ: half = 2; break;
        case ZYDIS_MNEMONIC_VPMOVZXWD: case ZYDIS_MNEMONIC_VPMOVSXWD: half = 8; break;
        case ZYDIS_MNEMONIC_VPMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVSXWQ: half = 4; break;
        case ZYDIS_MNEMONIC_VPMOVZXDQ: case ZYDIS_MNEMONIC_VPMOVSXDQ: half = 8; break;
        default: return false;
    }
    m128 = ins.mnemonic;
    if (ins.avx.vector_length != 256 || !IsVecOperand(ops[0])) return false;
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    const bool srcReg = IsVecOperand(ops[1]);
    const int idS = srcReg ? ZydisRegisterGetId(ops[1].reg.value) : -1;
    const int idT = PickVecTemp({idD, idS});
    if (idT < 0) return false;
    ZydisEncoderOperand mem{};
    if (!srcReg && !RebaseMem(ins, ops[1], siteNext, 32, mem)) return false;
    const ZydisRegister xd = VecReg(idD, false), xt = VecReg(idT, false);
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -32, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT, true))});
    if (srcReg) {
        const ZydisRegister xs = VecReg(idS, false);
        a.Op(ZYDIS_MNEMONIC_VPSRLDQ, {R(xt), R(xs), I(half)});
        a.Op(m128, {R(xt), R(xt)});
        a.Op(m128, {R(xd), R(xs)});
    } else {
        ZydisEncoderOperand hiMem = MemResize(mem, static_cast<uint16_t>(half));
        hiMem.mem.displacement += half;
        a.Op(m128, {R(xt), hiMem});
        a.Op(m128, {R(xd), MemResize(mem, static_cast<uint16_t>(half))});
    }
    a.Op(ZYDIS_MNEMONIC_VINSERTF128, {R(VecReg(idD, true)), R(VecReg(idD, true)), R(xt), I(1)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 32, 8)});
    return a.Ok();
}

// vpermq/vpermpd ymm, ymm|m256, imm8: dois vpermilpd (um sobre a fonte, outro sobre a fonte com as metades
// trocadas) + vblendpd escolhendo, por elemento, de que metade o qword vem.
bool BuildPermQImm(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    if (ins.mnemonic != ZYDIS_MNEMONIC_VPERMQ && ins.mnemonic != ZYDIS_MNEMONIC_VPERMPD) return false;
    if (ins.operand_count_visible != 3 || !IsVecOperand(ops[0]) || ops[2].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    const uint8_t imm = static_cast<uint8_t>(ops[2].imm.value.u & 0xFF);
    int within = 0, other = 0;
    for (int e = 0; e < 4; ++e) {
        const int i = (imm >> (2 * e)) & 3;
        within |= (i & 1) << e;
        if ((i >> 1) != (e >> 1)) other |= 1 << e;
    }
    const bool srcReg = IsVecOperand(ops[1]);
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    const int idS = srcReg ? ZydisRegisterGetId(ops[1].reg.value) : -1;
    const int idT1 = PickVecTemp({idD, idS});
    const int idT2 = PickVecTemp({idD, idS, idT1});
    if (idT1 < 0 || idT2 < 0) return false;
    ZydisEncoderOperand mem{};
    if (!srcReg && !RebaseMem(ins, ops[1], siteNext, 64, mem)) return false;
    const ZydisRegister yT1 = VecReg(idT1, true), yT2 = VecReg(idT2, true), yd = VecReg(idD, true);
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -64, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(yT1)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 32, 32), R(yT2)});
    ZydisRegister ys;
    if (srcReg) {
        ys = VecReg(idS, true);
    } else {
        a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(yT1), mem});
        ys = yT1;
    }
    a.Op(ZYDIS_MNEMONIC_VPERM2F128, {R(yT2), R(ys), R(ys), I(1)});     // metades trocadas
    a.Op(ZYDIS_MNEMONIC_VPERMILPD, {R(yT1), R(ys), I(within)});        // lê ys antes de yT1 ser (re)usado
    a.Op(ZYDIS_MNEMONIC_VPERMILPD, {R(yT2), R(yT2), I(within)});
    a.Op(ZYDIS_MNEMONIC_VBLENDPD, {R(yd), R(yT1), R(yT2), I(other)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(yT2), M(ZYDIS_REGISTER_RSP, 32, 32)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(yT1), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 64, 8)});
    return a.Ok();
}

// vpmovmskb r32, ymm: duas máscaras de 16 bits (AVX1) combinadas; shl/or alteram RFLAGS -> pushfq/popfq.
bool BuildMovMskB256(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops) {
    if (ins.mnemonic != ZYDIS_MNEMONIC_VPMOVMSKB || ins.avx.vector_length != 256) return false;
    if (!IsGprOperand(ops[0]) || !IsVecOperand(ops[1])) return false;
    const ZydisRegister d = Gpr64(ops[0].reg.value);
    const int idS = ZydisRegisterGetId(ops[1].reg.value);
    const int idT = PickVecTemp({idS});
    const ZydisRegister g = PickTemp({d});
    if (idT < 0 || g == ZYDIS_REGISTER_NONE) return false;
    a.Op(ZYDIS_MNEMONIC_PUSHFQ, {});
    a.Op(ZYDIS_MNEMONIC_PUSH, {R(g)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, -32, 8)});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 0, 32), R(VecReg(idT, true))});
    a.Op(ZYDIS_MNEMONIC_VEXTRACTF128, {R(VecReg(idT, false)), R(VecReg(idS, true)), I(1)});
    a.Op(ZYDIS_MNEMONIC_VPMOVMSKB, {R(GprW(g, 32)), R(VecReg(idT, false))});
    a.Op(ZYDIS_MNEMONIC_SHL, {R(GprW(g, 32)), I(16)});
    a.Op(ZYDIS_MNEMONIC_VPMOVMSKB, {R(GprW(d, 32)), R(VecReg(idS, false))});
    a.Op(ZYDIS_MNEMONIC_OR, {R(GprW(d, 32)), R(GprW(g, 32))});
    a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(idT, true)), M(ZYDIS_REGISTER_RSP, 0, 32)});
    a.Op(ZYDIS_MNEMONIC_LEA, {R(ZYDIS_REGISTER_RSP), M(ZYDIS_REGISTER_RSP, 32, 8)});
    a.Op(ZYDIS_MNEMONIC_POP, {R(g)});
    a.Op(ZYDIS_MNEMONIC_POPFQ, {});
    return a.Ok();
}

bool BuildVecNative(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    const ZydisMnemonic mn = ins.mnemonic;
    const bool ymm = ins.avx.vector_length == 256;

    // Equivalentes AVX1 diretos (mesmos operandos).
    ZydisMnemonic swap = ZYDIS_MNEMONIC_INVALID;
    switch (mn) {
        case ZYDIS_MNEMONIC_VINSERTI128: swap = ZYDIS_MNEMONIC_VINSERTF128; break;
        case ZYDIS_MNEMONIC_VEXTRACTI128: swap = ZYDIS_MNEMONIC_VEXTRACTF128; break;
        case ZYDIS_MNEMONIC_VPERM2I128: swap = ZYDIS_MNEMONIC_VPERM2F128; break;
        case ZYDIS_MNEMONIC_VPBLENDD: swap = ZYDIS_MNEMONIC_VBLENDPS; break;  // mesma semântica por dword
        default: break;
    }
    if (swap != ZYDIS_MNEMONIC_INVALID) {
        ZydisEncoderOperand eops[4];
        const int n = ins.operand_count_visible;
        if (n > 4) return false;
        for (int i = 0; i < n; ++i) {
            if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                eops[i] = R(ops[i].reg.value);
            } else if (ops[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                eops[i] = I(static_cast<int64_t>(ops[i].imm.value.u & 0xFF));
            } else if (!RebaseMem(ins, ops[i], siteNext, 0, eops[i])) {
                return false;
            }
        }
        if (n == 3)
            a.Op(swap, {eops[0], eops[1], eops[2]});
        else if (n == 4)
            a.Op(swap, {eops[0], eops[1], eops[2], eops[3]});
        else
            return false;
        return a.Ok();
    }

    if (!IsVecOperand(ops[0])) return false;
    const int idD = ZydisRegisterGetId(ops[0].reg.value);
    const ZydisRegister xd = VecReg(idD, false), yd = VecReg(idD, true);
    const bool srcReg = IsVecOperand(ops[1]);
    const ZydisRegister xs = srcReg ? VecReg(ZydisRegisterGetId(ops[1].reg.value), false) : ZYDIS_REGISTER_NONE;
    auto widen = [&] {
        if (ymm) a.Op(ZYDIS_MNEMONIC_VINSERTF128, {R(yd), R(yd), R(xd), I(1)});
    };

    switch (mn) {
        case ZYDIS_MNEMONIC_VBROADCASTSS:
            if (!srcReg) return false;  // forma memória é AVX1 (não gera #UD)
            a.Op(ZYDIS_MNEMONIC_VPERMILPS, {R(xd), R(xs), I(0)});
            widen();
            break;
        case ZYDIS_MNEMONIC_VBROADCASTSD:
            if (!srcReg || !ymm) return false;
            a.Op(ZYDIS_MNEMONIC_VMOVDDUP, {R(xd), R(xs)});
            widen();
            break;
        case ZYDIS_MNEMONIC_VPBROADCASTD:
            if (srcReg) {
                a.Op(ZYDIS_MNEMONIC_VPSHUFD, {R(xd), R(xs), I(0)});
                widen();
            } else {
                ZydisEncoderOperand mem{};
                if (!RebaseMem(ins, ops[1], siteNext, 0, mem)) return false;
                a.Op(ZYDIS_MNEMONIC_VBROADCASTSS, {R(ymm ? yd : xd), mem});
            }
            break;
        case ZYDIS_MNEMONIC_VPBROADCASTQ:
            if (srcReg) {
                a.Op(ZYDIS_MNEMONIC_VPSHUFD, {R(xd), R(xs), I(0x44)});
                widen();
            } else {
                ZydisEncoderOperand mem{};
                if (!RebaseMem(ins, ops[1], siteNext, 0, mem)) return false;
                if (ymm)
                    a.Op(ZYDIS_MNEMONIC_VBROADCASTSD, {R(yd), mem});
                else
                    a.Op(ZYDIS_MNEMONIC_VMOVDDUP, {R(xd), mem});
            }
            break;
        case ZYDIS_MNEMONIC_VPBROADCASTB:
            if (!srcReg) return false;
            a.Op(ZYDIS_MNEMONIC_VPUNPCKLBW, {R(xd), R(xs), R(xs)});
            a.Op(ZYDIS_MNEMONIC_VPUNPCKLWD, {R(xd), R(xd), R(xd)});
            a.Op(ZYDIS_MNEMONIC_VPSHUFD, {R(xd), R(xd), I(0)});
            widen();
            break;
        case ZYDIS_MNEMONIC_VPBROADCASTW:
            if (!srcReg) return false;
            a.Op(ZYDIS_MNEMONIC_VPUNPCKLWD, {R(xd), R(xs), R(xs)});
            a.Op(ZYDIS_MNEMONIC_VPSHUFD, {R(xd), R(xd), I(0)});
            widen();
            break;
        default: return false;
    }
    return a.Ok();
}

bool BuildNative(Asm& a, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, uint64_t siteNext) {
    const uint32_t group = InstructionGroup(ins);
    if (group == kGroupBMI1 || group == kGroupBMI2 || group == kGroupLZCNT) return BuildGprNative(a, ins, ops, siteNext);
    if (group == kGroupFMA)
        return g_options.nativeFma && (BuildFmaNative(a, ins, ops, siteNext) || (a.Reset(), BuildFmaScalarNative(a, ins, ops, siteNext)));
    if (group == kGroupAVX2) {
        if (BuildVecNative(a, ins, ops, siteNext)) return true;
        a.Reset();
        if (BuildLaneSplit(a, ins, ops, siteNext)) return true;
        a.Reset();
        if (BuildMovMskB256(a, ins, ops)) return true;
        a.Reset();
        if (BuildPmovExt(a, ins, ops, siteNext)) return true;
        a.Reset();
        return BuildPermQImm(a, ins, ops, siteNext);
    }
    return false;
}

void BuildGeneric(Asm& a, Site* site) {
    a.Raw({0x48, 0x8D, 0x64, 0x24, 0xF8});  // lea rsp, [rsp-8]   (slot do endereço de retorno)
    a.Raw({0x50});                          // push rax
    a.Raw({0x48, 0xB8});                    // mov rax, imm64 (Site*)
    a.Raw64(reinterpret_cast<uint64_t>(site));
    a.Raw({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});  // jmp [rip+0]
    a.Raw64(reinterpret_cast<uint64_t>(g_thunk));
}

// ---------------------------------------------------------------------------------------------
// Instruções curtas (< 5 bytes): realoca a(s) instrução(ões) seguinte(s) para o stub
// ---------------------------------------------------------------------------------------------
struct RelocInstr {
    uint64_t addr;
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const uint8_t* bytes;
};

bool Relocatable(const ZydisDecodedInstruction& ins) {
    if (ins.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE) return false;
    switch (ins.meta.category) {
        case ZYDIS_CATEGORY_COND_BR:
        case ZYDIS_CATEGORY_UNCOND_BR:
        case ZYDIS_CATEGORY_CALL:
        case ZYDIS_CATEGORY_RET:
        case ZYDIS_CATEGORY_INTERRUPT:
        case ZYDIS_CATEGORY_SYSCALL:
        case ZYDIS_CATEGORY_SYSTEM:
        case ZYDIS_CATEGORY_SYSRET: return false;
        default: break;
    }
    if (ins.mnemonic == ZYDIS_MNEMONIC_UD0 || ins.mnemonic == ZYDIS_MNEMONIC_UD1 || ins.mnemonic == ZYDIS_MNEMONIC_UD2 ||
        ins.mnemonic == ZYDIS_MNEMONIC_INT3 || ins.mnemonic == ZYDIS_MNEMONIC_CPUID || ins.mnemonic == ZYDIS_MNEMONIC_XGETBV)
        return false;
    return InstructionGroup(ins) == kGroupNone;  // outra instrução emulada no meio: não
}

// Nenhum desvio direto da função (nem tabela de salto) pode cair no interior da janela.
bool WindowIsSafe(uint64_t rip, const RelocInstr* reloc, size_t nReloc, uint64_t windowEnd) {
    DWORD64 imageBase = 0;
    PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(rip, &imageBase, nullptr);
    if (!f || !imageBase) return false;  // função folha sem .pdata: sem como provar que é seguro
    const uint64_t begin = imageBase + f->BeginAddress, end = imageBase + f->EndAddress;
    if (end <= begin || end - begin > (1u << 20) || rip < begin || windowEnd > end) return false;

    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    uint64_t cur = begin;
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    while (cur < end) {
        // Sites já patcheados: o JMP de 5 bytes deixa restos da instrução original que dessincronizariam
        // a decodificação linear. Pula a janela inteira.
        if (const Site* k = Find(cur)) {
            const uint8_t kst = k->state.load(std::memory_order_acquire);
            if ((kst == kPatched || kst == kPatching) && k->windowLen) {
                cur += k->windowLen;
                continue;
            }
        }
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(end - cur, ZYDIS_MAX_INSTRUCTION_LENGTH));
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, reinterpret_cast<const void*>(cur), avail, &ins, ops))) {
            ++cur;
            continue;
        }
        if (ins.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE && ins.operand_count_visible >= 1 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
            const uint64_t target = cur + ins.length + static_cast<uint64_t>(ops[0].imm.value.s);
            if (target > rip && target < windowEnd) return false;
        }
        cur += ins.length;
    }
    // Tabelas de salto do MSVC x64 (RVAs de 32 bits) dentro/logo após a função.
    const uint64_t scanEnd = end + 4096;
    for (size_t k = 0; k < nReloc; ++k) {
        const uint32_t rva = static_cast<uint32_t>(reloc[k].addr - imageBase);
        for (uint64_t p = (begin + 3) & ~3ull; p + 4 <= scanEnd; p += 4) {
            MEMORY_BASIC_INFORMATION mbi;
            if ((p & 0xFFF) == 0 && (!VirtualQuery(reinterpret_cast<void*>(p), &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
                                     (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))))
                break;
            uint32_t v;
            std::memcpy(&v, reinterpret_cast<const void*>(p), 4);
            if (v == rva) return false;
        }
    }
    return true;
}

// Copia (ou re-codifica, se RIP-relativa) uma instrução realocada para o stub.
void EmitRelocated(Asm& a, const RelocInstr& r) {
    bool ripRel = false;
    for (int i = 0; i < r.ins.operand_count; ++i)
        if (r.ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && r.ops[i].mem.base == ZYDIS_REGISTER_RIP) ripRel = true;
    if (!ripRel) {
        for (uint8_t i = 0; i < r.ins.length; ++i) a.Raw({r.bytes[i]});
        return;
    }
    ZydisEncoderRequest req;
    if (!ZYAN_SUCCESS(ZydisEncoderDecodedInstructionToEncoderRequest(&r.ins, r.ops, r.ins.operand_count_visible, &req))) {
        a.Fail();  // site fica sem patch
        return;
    }
    const uint64_t next = r.addr + r.ins.length;
    for (int i = 0; i < req.operand_count; ++i)
        if (req.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && req.operands[i].mem.base == ZYDIS_REGISTER_RIP)
            req.operands[i].mem.displacement = static_cast<int64_t>(next) + req.operands[i].mem.displacement;
    a.Encode(req);
}

// ---------------------------------------------------------------------------------------------
// Escrita do JMP no código do jogo (protocolo int3: byte 0 = CC, cauda, byte 0 = E9)
// ---------------------------------------------------------------------------------------------
// v2.6: durante o patch antecipado (DllMain, antes de qualquer thread do jogo existir) não há outro
// núcleo executando este código: dispensa FlushProcessWriteBuffers (IPI a todos os núcleos).
thread_local bool t_eager = false;
void SyncAllCores() {
    if (!t_eager) FlushProcessWriteBuffers();
}

// 'n' = s->patchLen (5 = JMP rel32; 2 = JMP rel8 para caverna). Nunca toca bytes além de n: a vizinha
// pode ser outro site já patcheado.
bool WriteCode(Site* s, const uint8_t* bytes, size_t n) {
    auto* p = reinterpret_cast<uint8_t*>(s->rip);
    DWORD old = 0;
    if (!VirtualProtect(p, n, PAGE_EXECUTE_READWRITE, &old)) return false;
    s->state.store(kPatching, std::memory_order_release);
    *reinterpret_cast<volatile uint8_t*>(p) = 0xCC;
    FlushInstructionCache(GetCurrentProcess(), p, n);
    SyncAllCores();
    for (size_t i = 1; i < n; ++i) reinterpret_cast<volatile uint8_t*>(p)[i] = bytes[i];
    FlushInstructionCache(GetCurrentProcess(), p, n);
    SyncAllCores();
    *reinterpret_cast<volatile uint8_t*>(p) = bytes[0];
    FlushInstructionCache(GetCurrentProcess(), p, n);
    SyncAllCores();
    DWORD tmp = 0;
    VirtualProtect(p, n, old, &tmp);
    return true;
}

// ---------------------------------------------------------------------------------------------
// Cavernas (v2.5): instruções curtas (2..4 bytes) recebem "JMP rel8" para um bloco de preenchimento
// 0xCC próximo (int3 entre funções do MSVC), onde fica um "JMP rel32" para o stub. Nada é realocado,
// então funciona também em funções folha sem .pdata (onde WindowIsSafe recusa) — caso dos laços
// quentes de Control (tzcnt exe+0x32CEDE7, vpcmpeqd/vpmovmskb exe+0x3981724).
// ---------------------------------------------------------------------------------------------
constexpr size_t kCaveSetBits = 14;
constexpr size_t kCaveSetSize = size_t{1} << kCaveSetBits;
uint64_t g_caveUsed[kCaveSetSize];  // endereços de cavernas já usadas (aberto, sob g_lock)

bool CaveClaimed(uint64_t c) {
    size_t i = HashRip(c) & (kCaveSetSize - 1);
    for (size_t k = 0; k < 64; ++k, i = (i + 1) & (kCaveSetSize - 1)) {
        if (g_caveUsed[i] == c) return true;
        if (g_caveUsed[i] == 0) return false;
    }
    return false;
}

bool ClaimCave(uint64_t c) {
    size_t i = HashRip(c) & (kCaveSetSize - 1);
    for (size_t k = 0; k < 64; ++k, i = (i + 1) & (kCaveSetSize - 1)) {
        if (g_caveUsed[i] == 0) {
            g_caveUsed[i] = c;
            return true;
        }
    }
    return false;
}

// [p, p+n) inteiro comprometido, executável e legível.
bool IsExecRange(uint64_t p, size_t n) {
    uint64_t cur = p;
    while (cur < p + n) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        if (!(mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return false;
        cur = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
    }
    return true;
}

bool IsTerminator(const ZydisDecodedInstruction& ins) {
    switch (ins.mnemonic) {
        case ZYDIS_MNEMONIC_RET:
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_UD2: return true;
        case ZYDIS_MNEMONIC_JMP: return true;  // incondicional (direto ou indireto)
        default: return false;
    }
}

// Decodificação linear a partir do site: o bloco CC em 'runStart' é alcançado exatamente numa fronteira
// de instrução, logo depois de um terminador (ret/jmp/int3/ud2) => é preenchimento, nunca executado.
bool ReachedAfterTerminator(uint64_t rip, uint64_t runStart) {
    uint64_t cur = rip;
    bool lastTerm = false;
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    for (int guard = 0; guard < 64 && cur < runStart; ++guard) {
        if (const Site* k = Find(cur)) {
            const uint8_t kst = k->state.load(std::memory_order_acquire);
            if ((kst == kPatched || kst == kPatching) && k->windowLen) {
                cur += k->windowLen;
                lastTerm = false;
                continue;
            }
        }
        if (!DecodeInstruction(reinterpret_cast<const uint8_t*>(cur), ZYDIS_MAX_INSTRUCTION_LENGTH, ins, ops)) return false;
        lastTerm = IsTerminator(ins);
        cur += ins.length;
    }
    return cur == runStart && lastTerm;
}

// Requer g_lock exclusivo. Retorna o endereço de 5 bytes CC livres alcançável por rel8 a partir de rip+2.
uint64_t FindCave(uint64_t rip, size_t len) {
    const uint64_t from = rip + 2;
    const uint64_t lo = from - 128, hi = from + 127;  // faixa do início da caverna
    const uint64_t scanBegin = lo - 1, scanEnd = hi + 5;
    if (!IsExecRange(scanBegin, static_cast<size_t>(scanEnd - scanBegin))) return 0;
    const auto* b = reinterpret_cast<const uint8_t*>(scanBegin);
    const size_t n = static_cast<size_t>(scanEnd - scanBegin);
    uint64_t best = 0;
    uint64_t bestDist = UINT64_MAX;
    size_t i = 1;  // b[0] é só o byte anterior possível
    while (i < n) {
        if (b[i] != 0xCC) {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < n && b[j] == 0xCC) ++j;
        const uint64_t rs = scanBegin + i, re = scanBegin + j;
        i = j;
        if (re - rs < 5) continue;
        if (rs < rip + len && re > rip) continue;  // nunca dentro da própria instrução
        // O byte anterior ao bloco precisa estar visível (senão o bloco pode começar antes de scanBegin).
        const uint8_t prev = b[rs - scanBegin - 1];
        bool valid = CaveClaimed(rs - 5);  // continuação de um bloco já validado e usado
        if (!valid) {
            if (rs > rip)
                valid = ReachedAfterTerminator(rip, rs);
            else
                valid = prev == 0xC3 && (re & 15) == 0;  // ret + preenchimento até a próxima função alinhada
        }
        if (!valid) continue;
        for (uint64_t c = rs; c + 5 <= re; c += 5) {
            if (c < lo || c > hi || CaveClaimed(c)) continue;
            DWORD64 imageBase = 0;
            if (PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(c, &imageBase, nullptr)) {
                if (c >= imageBase + f->BeginAddress && c < imageBase + f->EndAddress) continue;
            }
            const uint64_t dist = c > rip ? c - rip : rip - c;
            if (dist < bestDist) {
                best = c;
                bestDist = dist;
            }
            break;  // um candidato por bloco basta (o mais próximo do início)
        }
    }
    return best;
}

// Requer g_lock exclusivo. Escreve "JMP rel32 stub" na caverna (nunca executada até o JMP rel8 do site existir).
bool WriteCave(uint64_t cave, uint64_t stub) {
    const int64_t rel = static_cast<int64_t>(stub) - static_cast<int64_t>(cave + 5);
    if (rel < INT32_MIN || rel > INT32_MAX) return false;
    uint8_t jmp[5] = {0xE9, 0, 0, 0, 0};
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(jmp + 1, &r32, 4);
    auto* p = reinterpret_cast<uint8_t*>(cave);
    DWORD old = 0;
    if (!VirtualProtect(p, 5, PAGE_EXECUTE_READWRITE, &old)) return false;
    std::memcpy(p, jmp, 5);
    FlushInstructionCache(GetCurrentProcess(), p, 5);
    DWORD tmp = 0;
    VirtualProtect(p, 5, old, &tmp);
    SyncAllCores();
    return true;
}

struct PendingWrite {
    Site* site = nullptr;
    uint8_t jmp[5] = {};
    bool native = false;
};

void FinishPatch(Site* s, const uint8_t jmp[5], bool native, bool relocated);

// Requer g_lock exclusivo. Para janelas com instruções realocadas, a escrita do JMP fica pendente
// ('pending'): o chamador solta o lock, espera o período de carência e chama FinishPatch.
Site* CreateSite(uint64_t rip, const uint8_t* code, size_t codeSize, PendingWrite& pending) {
    Site* s = AllocSite();
    if (!s) return nullptr;
    s->rip = rip;
    s->state.store(kBuilding, std::memory_order_relaxed);
    s->kind = kKindTrap;
    std::memcpy(s->orig, code, std::min<size_t>(codeSize, sizeof(s->orig)));
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!DecodeInstruction(code, codeSize, ins, ops)) {
        s->state.store(kNoPatch, std::memory_order_relaxed);
        s->len = 0;
    } else {
        s->len = ins.length;
        s->mnemonic = ins.mnemonic;
    }
    if (!Insert(s)) return nullptr;  // tabela cheia: continua por exceção sem registrar
    s->windowLen = s->len;
    s->patchLen = 5;
    auto noPatch = [&] {
        s->kind = kKindTrap;
        s->state.store(kNoPatch, std::memory_order_release);
        g_unpatchableSites.fetch_add(1, std::memory_order_relaxed);
        return s;
    };
    if (s->state.load(std::memory_order_relaxed) == kNoPatch || s->len == 0) return noPatch();
    if (ins.mnemonic == ZYDIS_MNEMONIC_CPUID || ins.mnemonic == ZYDIS_MNEMONIC_XGETBV) return noPatch();

    // Instrução curta: primeiro tenta caverna (JMP rel8, nada realocado); senão junta as seguintes
    // (realocadas no stub) até caber o JMP de 5 bytes.
    RelocInstr reloc[4];
    size_t nReloc = 0;
    uint64_t cave = 0;
    if (s->len >= 2 && s->len < 5) cave = FindCave(rip, s->len);
    if (cave) {
        s->patchLen = 2;
    } else if (s->len < 5) {
        if (!g_options.relocateShort) return noPatch();
        size_t off = s->len;
        while (off < 5) {
            if (nReloc == 4 || off >= codeSize) return noPatch();
            RelocInstr& r = reloc[nReloc];
            r.addr = rip + off;
            r.bytes = code + off;
            if (!DecodeInstruction(code + off, codeSize - off, r.ins, r.ops) || !Relocatable(r.ins)) return noPatch();
            if (off + r.ins.length > codeSize || off + r.ins.length > sizeof(s->orig)) return noPatch();
            off += r.ins.length;
            ++nReloc;
        }
        if (!WindowIsSafe(rip, reloc, nReloc, rip + off)) return noPatch();
        s->windowLen = static_cast<uint8_t>(off);
    }

    uint8_t* stub = AllocStub(rip);
    if (!stub) return noPatch();
    const uint64_t siteNext = rip + s->len;
    Asm a(stub, kStubSlot);
    bool native = BuildNative(a, ins, ops, siteNext);
    if (!native) {
        s->dec = AllocDecoded();
        if (!s->dec) return noPatch();
        s->dec->ins = ins;
        std::memcpy(s->dec->ops, ops, sizeof(ops));
        a.Reset();
        BuildGeneric(a, s);
    }
    const uint64_t contAddr = reinterpret_cast<uint64_t>(stub) + a.Size();
    for (size_t k = 0; k < nReloc; ++k) EmitRelocated(a, reloc[k]);
    a.JmpAbs(rip + s->windowLen);
    const int64_t rel = reinterpret_cast<int64_t>(stub) - static_cast<int64_t>(rip + 5);
    if (!a.Ok() || rel < INT32_MIN || rel > INT32_MAX) return noPatch();
    FlushInstructionCache(GetCurrentProcess(), stub, a.Size());

    uint8_t jmp[5] = {0xE9, 0, 0, 0, 0};
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(jmp + 1, &r32, 4);
    s->kind = native ? kKindNative : kKindGeneric;
    if (cave) {
        if (!ClaimCave(cave) || !WriteCave(cave, reinterpret_cast<uint64_t>(stub))) return noPatch();
        jmp[0] = 0xEB;
        jmp[1] = static_cast<uint8_t>(static_cast<int8_t>(static_cast<int64_t>(cave) - static_cast<int64_t>(rip + 2)));
        FinishPatch(s, jmp, native, false);
        if (s->state.load(std::memory_order_acquire) == kPatched) g_caveSites.fetch_add(1, std::memory_order_relaxed);
        return s;
    }
    if (nReloc && t_eager) {
        s->cont.store(contAddr, std::memory_order_release);
        FinishPatch(s, jmp, native, true);
        return s;
    }
    if (nReloc) {
        // Daqui em diante, toda emulação deste endereço pelo VEH retoma no bloco realocado do stub
        // (nunca em rip+len, que vai virar parte do JMP). As threads que já saíram do VEH com rip+len
        // precisam atravessar o código original antes de ele ser sobrescrito: escrita adiada.
        s->cont.store(contAddr, std::memory_order_release);
        pending.site = s;
        std::memcpy(pending.jmp, jmp, 5);
        pending.native = native;
        return s;
    }
    FinishPatch(s, jmp, native, false);
    return s;
}

// Requer g_lock exclusivo.
void FinishPatch(Site* s, const uint8_t jmp[5], bool native, bool relocated) {
    if (s->state.load(std::memory_order_acquire) != kBuilding) return;
    if (!WriteCode(s, jmp, s->patchLen)) {
        s->kind = kKindTrap;
        s->state.store(kNoPatch, std::memory_order_release);
        g_unpatchableSites.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    s->state.store(kPatched, std::memory_order_release);
    (native ? g_nativeSites : g_genericSites).fetch_add(1, std::memory_order_relaxed);
    if (relocated) g_relocatedSites.fetch_add(1, std::memory_order_relaxed);
}

void Revert(Site* s) {
    AcquireSRWLockExclusive(&g_lock);
    if (s->state.load(std::memory_order_acquire) == kPatched) {
        if (WriteCode(s, s->orig, s->patchLen)) {
            s->cont.store(0, std::memory_order_release);
            s->kind = kKindReverted;
            s->state.store(kReverted, std::memory_order_release);
            g_revertedSites.fetch_add(1, std::memory_order_relaxed);
        } else {
            s->state.store(kPatched, std::memory_order_release);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
}

// ---------------------------------------------------------------------------------------------
// Patch antecipado (v2.6): varre as funções (.pdata) de um módulo e instala todos os stubs de uma vez,
// ANTES de o jogo executar esse código. Elimina as exceções da 1ª execução e, principalmente, a corrida
// (v2.5) em que uma thread tomava #UD num site e o patch era concluído por outra thread antes de o
// VEH ler os bytes (vendo um JMP e derrubando o jogo com 0xC000001D).
// ---------------------------------------------------------------------------------------------
bool EagerCandidate(uint32_t group, uint32_t mnemonic) {
    if (!group || group == kGroupCPUID) return false;
    if (mnemonic == ZYDIS_MNEMONIC_POPCNT) return false;  // nativo desde Nehalem
    const uint32_t enabled = g_enabledGroups ? *g_enabledGroups : kGroupAll;
    return (enabled & group) != 0;
}

// Uma função: só patcheia se a decodificação linear fechar exatamente no fim dela (sem dados embutidos).
size_t EagerPatchFunction(uint64_t begin, uint64_t end) {
    constexpr size_t kMaxCand = 8192;
    static uint32_t cand[kMaxCand];  // protegido por g_lock
    size_t nc = 0;
    uint64_t cur = begin;
    const uint64_t q0 = Qpc();
    while (cur < end) {
        uint32_t group = 0, mn = 0;
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(end - cur, ZYDIS_MAX_INSTRUCTION_LENGTH));
        const size_t len = ScanInstruction(reinterpret_cast<const uint8_t*>(cur), avail, &group, &mn);
        if (!len) {
            g_eagerSkipped.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
        if (EagerCandidate(group, mn)) {
            if (nc == kMaxCand) return 0;
            cand[nc++] = static_cast<uint32_t>(cur - begin);
        }
        cur += len;
    }
    if (cur != end) {
        g_eagerSkipped.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    const uint64_t q1 = Qpc();
    g_prof[0] += q1 - q0;
    size_t done = 0;
    for (size_t i = 0; i < nc; ++i) {
        const uint64_t rip = begin + cand[i];
        if (Find(rip)) continue;
        PendingWrite pending;
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(end - rip, 32));
        const uint64_t c0 = Qpc();
        Site* site = CreateSite(rip, reinterpret_cast<const uint8_t*>(rip), avail, pending);
        const uint64_t c1 = Qpc();
        g_prof[1] += c1 - c0;
        if (site && site->s_short()) g_prof[2] += c1 - c0;
        if (site && site->state.load(std::memory_order_relaxed) == kPatched) ++done;
    }
    return done;
}

// ---------------------------------------------------------------------------------------------
// Thunk genérico (gerado em tempo de execução, sem asm do compilador: funciona em MSVC e MinGW)
// ---------------------------------------------------------------------------------------------
// Na entrada: [rsp] = RAX do jogo, [rsp+8] = slot livre, RAX = Site*. RSP do jogo = rsp+16.
// Quadro após os pushes (F = rsp): r15,r14,...,r8,rdi,rsi,rbp,rbx,rdx,rcx,rflags,rax,slot.
constexpr int kFrameRax = 15, kFrameFlags = 14, kFrameSlot = 16, kFrameGuestRsp = 17;
// Índice no quadro para cada GPR na ordem de codificação (RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15).
constexpr int kGprFrameIndex[16] = {15, 13, 12, 11, -1, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
constexpr uint32_t kXsaveSize = 0x380;  // 896: legado (512) + cabeçalho (64) + AVX (256), múltiplo de 64

extern "C" uint64_t UfrHotPatchDispatch(uint64_t* frame, uint8_t* xs, Site* site);

bool BuildThunk() {
    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!mem) return false;
    Asm a(mem, 4096);
    a.Raw({0x9C, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57});                    // pushfq; push rcx..rdi
    a.Raw({0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53});              // push r8..r11
    a.Raw({0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57});              // push r12..r15
    a.Raw({0x48, 0x89, 0xE5});                                            // mov rbp, rsp
    a.Raw({0x48, 0x89, 0xC3});                                            // mov rbx, rax
    a.Raw({0xFC});                                                        // cld
    a.Raw({0x48, 0x83, 0xE4, 0xC0});                                      // and rsp, -64
    a.Raw({0x48, 0x81, 0xEC, 0x80, 0x03, 0x00, 0x00});                    // sub rsp, 0x380
    // v2.6: sem XSAVE/XRSTOR (~100+ ciclos cada). Só os 16 registradores YMM + MXCSR são guardados, no
    // mesmo layout que o despachante lê: XMMn em [rsp+160+16n], metade alta em [rsp+576+16n], MXCSR em
    // [rsp+24], XSTATE_BV = 6 (x87 não usado) em [rsp+512].
    a.Op(ZYDIS_MNEMONIC_MOV, {M(ZYDIS_REGISTER_RSP, 512, 8), I(6)});
    a.Op(ZYDIS_MNEMONIC_VSTMXCSR, {M(ZYDIS_REGISTER_RSP, 24, 4)});
    for (int i = 0; i < 16; ++i) {
        a.Op(ZYDIS_MNEMONIC_VMOVUPS, {M(ZYDIS_REGISTER_RSP, 160 + 16 * i, 16), R(VecReg(i, false))});
        a.Op(ZYDIS_MNEMONIC_VEXTRACTF128, {M(ZYDIS_REGISTER_RSP, 576 + 16 * i, 16), R(VecReg(i, true)), I(1)});
    }
    // Estado YMM já salvo: vzeroupper evita a penalidade de transição AVX->SSE do Sandy/Ivy Bridge
    // (~70 ciclos por transição) no código C do emulador, compilado com SSE legado.
    a.Raw({0xC5, 0xF8, 0x77});                                            // vzeroupper
    a.Raw({0x48, 0x89, 0xE9});                                            // mov rcx, rbp
    a.Raw({0x48, 0x89, 0xE2});                                            // mov rdx, rsp
    a.Raw({0x49, 0x89, 0xD8});                                            // mov r8, rbx
    a.Raw({0x48, 0x83, 0xEC, 0x20});                                      // sub rsp, 32
    a.Raw({0x48, 0xB8});                                                  // mov rax, imm64
    a.Raw64(reinterpret_cast<uint64_t>(&UfrHotPatchDispatch));
    a.Raw({0xFF, 0xD0});                                                  // call rax
    a.Raw({0x48, 0x83, 0xC4, 0x20});                                      // add rsp, 32
    a.Raw({0x48, 0x89, 0x85, 0x80, 0x00, 0x00, 0x00});                    // mov [rbp+128], rax
    a.Op(ZYDIS_MNEMONIC_VLDMXCSR, {M(ZYDIS_REGISTER_RSP, 24, 4)});
    for (int i = 0; i < 16; ++i) {
        a.Op(ZYDIS_MNEMONIC_VMOVUPS, {R(VecReg(i, false)), M(ZYDIS_REGISTER_RSP, 160 + 16 * i, 16)});  // zera a metade alta
        a.Op(ZYDIS_MNEMONIC_VINSERTF128, {R(VecReg(i, true)), R(VecReg(i, true)), M(ZYDIS_REGISTER_RSP, 576 + 16 * i, 16), I(1)});
    }
    a.Raw({0x48, 0x89, 0xEC});                                            // mov rsp, rbp
    a.Raw({0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C});              // pop r15..r12
    a.Raw({0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58});              // pop r11..r8
    a.Raw({0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x9D, 0x58, 0xC3});        // pop rdi..rcx; popfq; pop rax; ret
    if (!a.Ok()) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), mem, a.Size());
    DWORD old = 0;
    VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &old);
    g_thunk = mem;
    return true;
}

bool HostSupportsXsaveAvx() {
    int regs[4] = {};
#if defined(_MSC_VER)
    __cpuid(regs, 1);
#else
    __asm__ volatile("cpuid" : "=a"(regs[0]), "=b"(regs[1]), "=c"(regs[2]), "=d"(regs[3]) : "a"(1), "c"(0));
#endif
    const bool osxsave = (regs[2] & (1 << 27)) != 0;
    const bool avx = (regs[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
#if defined(_MSC_VER)
    const uint64_t xcr0 = _xgetbv(0);
#else
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    const uint64_t xcr0 = (static_cast<uint64_t>(hi) << 32) | lo;
#endif
    return (xcr0 & 6) == 6;
}

}  // namespace

// ---------------------------------------------------------------------------------------------
// Despacho do stub genérico (chamado pelo thunk na thread do jogo, fora de qualquer exceção)
// ---------------------------------------------------------------------------------------------
extern "C" uint64_t UfrHotPatchDispatch(uint64_t* frame, uint8_t* xs, Site* site) {
    EmuState st;
    for (int i = 0; i < 16; ++i)
        st.gpr[i] = kGprFrameIndex[i] >= 0 ? frame[kGprFrameIndex[i]] : reinterpret_cast<uint64_t>(frame + kFrameGuestRsp);
    st.rip = site->rip;
    st.eflags = static_cast<uint32_t>(frame[kFrameFlags]);
    st.fsBase = 0;
    st.gsBase = reinterpret_cast<uint64_t>(NtCurrentTeb());
    uint32_t mxcsr = 0;
    std::memcpy(&mxcsr, xs + 24, 4);
    st.mxcsr = mxcsr;
    uint64_t xstateBv = 0;
    std::memcpy(&xstateBv, xs + 512, 8);
    for (int i = 0; i < 16; ++i) {
        if (xstateBv & 2)
            std::memcpy(st.ymm[i].b, xs + 160 + 16 * i, 16);
        else
            std::memset(st.ymm[i].b, 0, 16);
        if (xstateBv & 4)
            std::memcpy(st.ymm[i].b + 16, xs + 576 + 16 * i, 16);
        else
            std::memset(st.ymm[i].b + 16, 0, 16);
    }
    st.upperAvailable = true;
    st.enabledGroups = g_enabledGroups ? *g_enabledGroups : kGroupAll;

    const uint64_t origRflagsHigh = frame[kFrameFlags] & ~0xFFFFFFFFull;
    const EmuResult r = EmulateDecoded(st, site->dec->ins, site->dec->ops);
    if (r.status != EmuStatus::Ok) {
        // Ex.: operando de memória inválido. Desfaz o patch e re-executa a instrução original:
        // ela gera #UD de novo e o caminho por exceção decide (mesmo comportamento da v2.3).
        Revert(site);
        return site->rip;
    }

    for (int i = 0; i < 16; ++i)
        if (kGprFrameIndex[i] >= 0) frame[kGprFrameIndex[i]] = st.gpr[i];
    frame[kFrameFlags] = origRflagsHigh | st.eflags;
    std::memcpy(xs + 24, &st.mxcsr, 4);
    for (int i = 0; i < 16; ++i) {
        std::memcpy(xs + 160 + 16 * i, st.ymm[i].b, 16);
        std::memcpy(xs + 576 + 16 * i, st.ymm[i].b + 16, 16);
    }
    xstateBv |= 6;
    std::memcpy(xs + 512, &xstateBv, 8);

    // Contadores aproximados (load+store, sem LOCK): evitam disputa de linha de cache entre núcleos.
    // v2.6: só contadores do próprio site (linha de cache dele); os globais são atualizados em lotes por thread
    // (antes: 5 escritas em linhas compartilhadas + GetTickCount64 a cada execução).
    site->hits.store(site->hits.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    static thread_local uint32_t t_batch = 0;
    if (++t_batch >= 4096) {
        g_genericCalls.fetch_add(t_batch, std::memory_order_relaxed);
        t_batch = 0;
        if (g_countCallback) g_countCallback(r.mnemonic, r.group);
        if (g_tickCallback) g_tickCallback();
    }
    (void)kFrameRax;
    (void)kFrameSlot;
    const uint64_t cont = site->cont.load(std::memory_order_acquire);
    if (cont && st.rip == site->rip + site->len) return cont;
    return st.rip;
}

bool Init(const Options& options, const uint32_t* enabledGroups) {
    if (g_enabled) return true;
    if (!HostSupportsXsaveAvx()) return false;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    g_allocGranularity = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    g_minAppAddr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    g_maxAppAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    const size_t tableBytes = kTableSize * (sizeof(std::atomic<uint64_t>) + sizeof(std::atomic<Site*>));
    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, tableBytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mem) return false;
    g_keys = reinterpret_cast<std::atomic<uint64_t>*>(mem);
    g_sites = reinterpret_cast<std::atomic<Site*>*>(mem + kTableSize * sizeof(std::atomic<uint64_t>));
    if (!BuildThunk()) return false;
    g_options = options;
    g_enabledGroups = enabledGroups;
    g_enabled = true;
    return true;
}

bool Enabled() { return g_enabled; }

int SiteKindAt(uint64_t rip) {
    const Site* s = g_enabled ? Find(rip) : nullptr;
    if (!s) return -1;
    return s->state.load(std::memory_order_acquire) == kPatched ? static_cast<int>(s->kind) : 0;
}

size_t EagerPatchRange(uint64_t begin, uint64_t end) {
    if (!g_enabled || end <= begin) return 0;
    AcquireSRWLockExclusive(&g_lock);
    t_eager = true;
    const size_t n = EagerPatchFunction(begin, end);
    t_eager = false;
    ReleaseSRWLockExclusive(&g_lock);
    g_eagerSites.fetch_add(n, std::memory_order_relaxed);
    return n;
}

size_t EagerPatchModule(const void* moduleBase) {
    if (!g_enabled || !moduleBase) return 0;
    const auto* base = static_cast<const uint8_t*>(moduleBase);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    const IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint32_t imageSize = nt->OptionalHeader.SizeOfImage;
    if (!dir.VirtualAddress || dir.Size < sizeof(RUNTIME_FUNCTION) || dir.VirtualAddress + dir.Size > imageSize) return 0;
    const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(base + dir.VirtualAddress);
    const size_t n = dir.Size / sizeof(RUNTIME_FUNCTION);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const unsigned nsec = nt->FileHeader.NumberOfSections;

    AcquireSRWLockExclusive(&g_lock);
    t_eager = true;
    size_t total = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint32_t b = rf[i].BeginAddress, e = rf[i].EndAddress;
        if (e <= b || e > imageSize || b < 0x1000) continue;
        // só código executável (seções com IMAGE_SCN_MEM_EXECUTE; sem VirtualQuery por função)
        bool exec = false;
        for (unsigned k = 0; k < nsec; ++k)
            if (b >= sec[k].VirtualAddress && e <= sec[k].VirtualAddress + std::max(sec[k].Misc.VirtualSize, sec[k].SizeOfRawData)) {
                exec = (sec[k].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                break;
            }
        if (!exec) continue;
        total += EagerPatchFunction(reinterpret_cast<uint64_t>(base) + b, reinterpret_cast<uint64_t>(base) + e);
    }
    t_eager = false;
    ReleaseSRWLockExclusive(&g_lock);
    g_eagerSites.fetch_add(total, std::memory_order_relaxed);
    return total;
}

void SetCallbacks(void (*tick)(), void (*counted)(uint32_t mnemonic, uint32_t group)) {
    g_tickCallback = tick;
    g_countCallback = counted;
}

bool ShouldRetry(uint64_t address) {
    if (!g_enabled) return false;
    const Site* s = Find(address);
    if (!s) return false;
    const uint8_t st = s->state.load(std::memory_order_acquire);
    return st == kPatching || st == kPatched;
}

namespace {

// Caminho bloqueante (lock + VirtualProtect + carência de 2 ms): só fora de threads de áudio.
Site* PatchSiteBlocking(uint64_t rip, const uint8_t* code, size_t codeSize) {
    PendingWrite pending;
    AcquireSRWLockExclusive(&g_lock);
    Site* s = Find(rip);
    if (!s) s = CreateSite(rip, code, codeSize, pending);
    ReleaseSRWLockExclusive(&g_lock);
    if (pending.site) {
        // Carência fora do lock (outras threads continuam emulando/patcheando enquanto isso).
        FlushProcessWriteBuffers();
        Sleep(2);
        AcquireSRWLockExclusive(&g_lock);
        FinishPatch(pending.site, pending.jmp, pending.native, true);
        ReleaseSRWLockExclusive(&g_lock);
    }
    return s;
}

// v2.8: fila lock-free (MPSC, slots fixos) de sites frios vistos por threads de áudio. A thread de áudio só
// copia 15 bytes (zero syscall, zero lock) e emula pelo VEH; a thread "patcher" instala o stub depois.
// v2.7 descartava o site (noBlock -> return 0): ele ficava para sempre no caminho lento do kernel.
constexpr uint32_t kDeferSlots = 256;
struct DeferSlot {
    std::atomic<uint32_t> state{0};  // 0 livre, 1 escrevendo, 2 pronto
    uint8_t size = 0;
    uint8_t code[15]{};
    uint64_t rip = 0;
};
DeferSlot g_defer[kDeferSlots];
std::atomic<uint64_t> g_deferQueued{0};
std::atomic<uint64_t> g_deferDropped{0};

// v2.8: módulos excluídos ([ExcludeDLLs], DLLs assinadas): o patch antecipado já os ignora; isto impede também o
// patch preguiçoso (VEH) de reescrever o .text deles. Comparação de intervalo: zero syscall, só no caminho frio.
constexpr uint32_t kMaxExcluded = 64;
struct ExcludedRange { std::atomic<uint64_t> begin{0}, end{0}; };
ExcludedRange g_excluded[kMaxExcluded];
std::atomic<uint32_t> g_excludedCount{0};

bool InExcludedRange(uint64_t rip) {
    const uint32_t n = g_excludedCount.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < n; ++i)
        if (rip >= g_excluded[i].begin.load(std::memory_order_relaxed) && rip < g_excluded[i].end.load(std::memory_order_relaxed)) return true;
    return false;
}

bool EnqueueDeferred(uint64_t rip, const uint8_t* code, size_t codeSize) {
    if (codeSize == 0 || codeSize > 15) return false;
    const uint32_t start = (static_cast<uint32_t>(rip >> 2) * 2654435761u) % kDeferSlots;
    for (uint32_t i = 0; i < 8; ++i) {
        DeferSlot& d = g_defer[(start + i) % kDeferSlots];
        uint32_t expect = 0;
        if (d.state.load(std::memory_order_relaxed) == 0 &&
            d.state.compare_exchange_strong(expect, 1, std::memory_order_acquire)) {
            d.rip = rip;
            d.size = static_cast<uint8_t>(codeSize);
            std::memcpy(d.code, code, codeSize);
            d.state.store(2, std::memory_order_release);
            g_deferQueued.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }
    g_deferDropped.fetch_add(1, std::memory_order_relaxed);
    return false;
}

}  // namespace

void ExcludeRange(uint64_t base, uint64_t size) {
    const uint32_t i = g_excludedCount.fetch_add(1, std::memory_order_relaxed);
    if (i >= kMaxExcluded) { g_excludedCount.store(kMaxExcluded, std::memory_order_relaxed); return; }
    g_excluded[i].begin.store(base, std::memory_order_relaxed);
    g_excluded[i].end.store(base + size, std::memory_order_relaxed);
    // publica depois de preencher (leitores só enxergam entradas completas)
    std::atomic_thread_fence(std::memory_order_release);
}

size_t DrainDeferred() {
    if (!g_enabled) return 0;
    size_t n = 0;
    for (uint32_t i = 0; i < kDeferSlots; ++i) {
        DeferSlot& d = g_defer[i];
        uint32_t ready = 2;
        // Reivindica o slot (2 -> 3) antes de ler: o PatcherThread e UfrDrainDeferred podem rodar ao mesmo tempo.
        if (d.state.load(std::memory_order_relaxed) != 2 || !d.state.compare_exchange_strong(ready, 3, std::memory_order_acquire)) continue;
        const uint64_t rip = d.rip;
        uint8_t code[15];
        const size_t size = d.size;
        std::memcpy(code, d.code, size);
        d.state.store(0, std::memory_order_release);
        if (!Find(rip)) {
            PatchSiteBlocking(rip, code, size);
            ++n;
        }
    }
    return n;
}

uint64_t OnEmulated(uint64_t rip, const uint8_t* code, size_t codeSize, bool deferPatch) {
    if (!g_enabled) return 0;
    if (InExcludedRange(rip)) return 0;  // v2.8: módulo excluído ([ExcludeDLLs]): só emulação por exceção, nunca escreve no .text
    Site* s = Find(rip);
    if (!s) {
        if (deferPatch) {  // thread de áudio: nunca bloqueia; a thread patcher instala o stub
            EnqueueDeferred(rip, code, codeSize);
            return 0;
        }
        s = PatchSiteBlocking(rip, code, codeSize);
    }
    if (!s) return 0;
    s->hits.store(s->hits.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    const uint8_t st = s->state.load(std::memory_order_acquire);
    if (st == kNoPatch || st == kReverted) return 0;
    return s->cont.load(std::memory_order_acquire);
}

const uint8_t* ThunkBase() { return g_thunk; }

bool IsStubAddress(uint64_t address) {
    const auto thunk = reinterpret_cast<uint64_t>(g_thunk);
    if (thunk && address >= thunk && address < thunk + 4096) return true;
    const size_t n = g_arenaCount.load(std::memory_order_acquire);
    for (size_t i = 0; i < n; ++i) {
        const auto base = reinterpret_cast<uint64_t>(g_arenas[i].base);
        if (address >= base && address < base + g_arenas[i].size) return true;
    }
    return false;
}

Stats GetStats() {
    Stats st;
    st.nativeSites = g_nativeSites.load();
    st.genericSites = g_genericSites.load();
    st.unpatchableSites = g_unpatchableSites.load();
    st.revertedSites = g_revertedSites.load();
    st.genericCalls = g_genericCalls.load();
    st.relocatedSites = g_relocatedSites.load();
    st.caveSites = g_caveSites.load();
    st.profTicks[0] = g_prof[0]; st.profTicks[1] = g_prof[1]; st.profTicks[2] = g_prof[2];
    st.eagerSites = g_eagerSites.load();
    st.eagerSkipped = g_eagerSkipped.load();
    return st;
}

size_t TopSites(HotSite* out, size_t max) {
    if (!g_keys || max == 0) return 0;
    size_t n = 0;
    for (size_t i = 0; i < kTableSize; ++i) {
        if (!g_keys[i].load(std::memory_order_acquire)) continue;
        const Site* s = g_sites[i].load(std::memory_order_acquire);
        if (!s) continue;
        const uint64_t hits = s->hits.load(std::memory_order_relaxed);
        if (hits == 0) continue;
        HotSite h{s->rip, hits, s->mnemonic, s->kind};
        size_t pos = n < max ? n++ : max;
        if (pos == max) {
            if (hits <= out[max - 1].hits) continue;
            pos = max - 1;
        }
        while (pos > 0 && out[pos - 1].hits < hits) {
            out[pos] = out[pos - 1];
            --pos;
        }
        out[pos] = h;
    }
    return n;
}

}  // namespace ufr::emu::hotpatch
