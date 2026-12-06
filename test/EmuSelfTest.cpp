// Self-test do UltraFX Reborn.
//
//  1. Conversões FP16 conhecidas.
//  2. Para cada instrução de teste (codificada com o encoder do Zydis), compara contra uma
//     implementação de referência escalar INDEPENDENTE:
//       a) o núcleo Emulate() chamado diretamente;
//       b) execução real via JIT: numa CPU sem AVX2/FMA/F16C a instrução gera #UD e passa pelo
//          VEH de ufr_runtime.dll (caminho de produção, com CONTEXT/XSTATE); numa CPU moderna roda
//          nativamente e valida a própria referência.
//  3. Scanner + Backup + Patcher + execução do binário patcheado + restauração (ponta a ponta).

#include <windows.h>

#include <Zydis/Zydis.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "core/BackupManager.hpp"
#include "core/Common.hpp"
#include "core/CpuDetector.hpp"
#include "core/PeScanner.hpp"
#include "core/Sha256.hpp"
#include "emulation/CpuidSpoof.hpp"
#include "emulation/EmuContext.hpp"
#include "emulation/Emulator.hpp"
#include "emulation/Fp16.hpp"
#include "emulation/Patcher.hpp"
#include "emulation/SimdFastPaths.hpp"

using namespace ufr;
using namespace ufr::emu;

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool ok, const std::string& what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("  [FALHA] %s\n", what.c_str());
    }
}

// =============================================================================================
// Estado de teste
// =============================================================================================
constexpr int kMemSize = 512;

struct alignas(32) Regs {
    uint8_t y[16][32];
    uint64_t rax;
    uint64_t pad[3];
};
static_assert(offsetof(Regs, rax) == 512);

template <class T>
T G(const Regs& r, int reg, int i) {
    T v;
    std::memcpy(&v, r.y[reg] + i * sizeof(T), sizeof(T));
    return v;
}
template <class T>
void S(Regs& r, int reg, int i, T v) {
    std::memcpy(r.y[reg] + i * sizeof(T), &v, sizeof(T));
}
template <class T>
T GM(const uint8_t* m, int off) {
    T v;
    std::memcpy(&v, m + off, sizeof(T));
    return v;
}
template <class T>
void SM(uint8_t* m, int off, T v) {
    std::memcpy(m + off, &v, sizeof(T));
}
void ZeroUpper(Regs& r, int reg) { std::memset(r.y[reg] + 16, 0, 16); }
void ZeroReg(Regs& r, int reg) { std::memset(r.y[reg], 0, 32); }

float F32(uint32_t b) {
    float f;
    std::memcpy(&f, &b, 4);
    return f;
}
uint32_t B32(float f) {
    uint32_t b;
    std::memcpy(&b, &f, 4);
    return b;
}

// =============================================================================================
// Referências independentes de FP16
// =============================================================================================
uint32_t RefHalfToFloat(uint16_t h) {
    const int s = h >> 15, e = (h >> 10) & 31, m = h & 1023;
    if (e == 31) return m ? ((s ? 0xFFC00000u : 0x7FC00000u) | (static_cast<uint32_t>(m) << 13)) : (s ? 0xFF800000u : 0x7F800000u);
    const double v = e == 0 ? std::ldexp(static_cast<double>(m), -24) : std::ldexp(static_cast<double>(1024 + m), e - 25);
    return B32(static_cast<float>(s ? -v : v));
}

// Lista ordenada de todas as magnitudes half finitas, + "65536" representando +Inf.
struct HalfTable {
    std::vector<double> values;
    std::vector<uint16_t> codes;
    HalfTable() {
        for (uint32_t c = 0; c < 0x7C00; ++c) {
            const int e = (c >> 10) & 31, m = c & 1023;
            values.push_back(e == 0 ? std::ldexp(static_cast<double>(m), -24) : std::ldexp(static_cast<double>(1024 + m), e - 25));
            codes.push_back(static_cast<uint16_t>(c));
        }
        values.push_back(65536.0);
        codes.push_back(0x7C00);
    }
};

uint16_t RefFloatToHalf(uint32_t fbits, int rc) {
    static const HalfTable table;
    const uint16_t sign = static_cast<uint16_t>((fbits >> 16) & 0x8000);
    const uint32_t exp = (fbits >> 23) & 0xFF, mant = fbits & 0x7FFFFF;
    if (exp == 0xFF) return mant ? static_cast<uint16_t>(sign | 0x7E00 | (mant >> 13)) : static_cast<uint16_t>(sign | 0x7C00);
    const double x = std::fabs(static_cast<double>(F32(fbits)));
    const bool neg = sign != 0;
    if (x >= 65536.0) {  // acima do maior finito: depende só do modo
        const bool to_inf = rc == 0 || (rc == 2 && !neg) || (rc == 1 && neg);
        return sign | (to_inf ? 0x7C00 : 0x7BFF);
    }
    // maior índice com valor <= x
    size_t lo = 0, hi = table.values.size() - 1;
    if (x >= table.values[hi]) {
        lo = hi;
    } else {
        while (hi - lo > 1) {
            const size_t mid = (lo + hi) / 2;
            if (table.values[mid] <= x) lo = mid;
            else hi = mid;
        }
    }
    uint16_t floor_code = table.codes[lo];
    if (table.values[lo] == x) return sign | floor_code;
    const uint16_t ceil_code = table.codes[std::min(lo + 1, table.values.size() - 1)];
    const double fl = table.values[lo], ce = table.values[std::min(lo + 1, table.values.size() - 1)];
    uint16_t result;
    switch (rc) {
        case 0: {
            const double dl = x - fl, dc = ce - x;
            if (dl < dc) result = floor_code;
            else if (dc < dl) result = ceil_code;
            else result = (floor_code & 1) ? ceil_code : floor_code;
            break;
        }
        case 1: result = neg ? ceil_code : floor_code; break;  // -inf
        case 2: result = neg ? floor_code : ceil_code; break;  // +inf
        default: result = floor_code; break;                   // zero
    }
    return sign | result;
}

void TestFp16() {
    std::printf("[1] Conversões FP16\n");
    struct Case { float f; uint16_t h; };
    const Case cases[] = {{1.0f, 0x3C00}, {-2.5f, 0xC100}, {65504.0f, 0x7BFF}, {65520.0f, 0x7C00}, {1e6f, 0x7C00},
                          {5.9604645e-8f, 0x0001}, {0.1f, 0x2E66}, {-0.0f, 0x8000}, {6.1035156e-5f, 0x0400}};
    for (const auto& c : cases) {
        char what[96];
        std::snprintf(what, sizeof(what), "float %g -> half 0x%04X", c.f, c.h);
        Check(FloatBitsToHalf(B32(c.f), kRoundNearestEven, false) == c.h, what);
        std::snprintf(what, sizeof(what), "half 0x%04X -> float %g", c.h, c.h == 0x7C00 ? INFINITY : c.f);
        if (c.h != 0x7C00 && c.f != 0.1f) Check(HalfToFloatBits(c.h) == B32(c.f), what);
    }
    Check(FloatBitsToHalf(0x7F800001u, 0, false) == 0x7E00, "SNaN -> QNaN");
    Check(HalfToFloatBits(0x7D00) == 0x7FE00000u, "half SNaN -> float QNaN");
    Check(FloatBitsToHalf(B32(65520.0f), kRoundTowardZero, false) == 0x7BFF, "overflow RZ -> max");
    Check(FloatBitsToHalf(B32(-1e6f), kRoundUp, false) == 0xFBFF, "overflow -x RU -> -max");
    // Varredura exaustiva half -> float, e float -> half em amostras aleatórias, nos 4 modos.
    int bad = 0;
    for (uint32_t h = 0; h < 65536; ++h)
        if (HalfToFloatBits(static_cast<uint16_t>(h)) != RefHalfToFloat(static_cast<uint16_t>(h))) ++bad;
    Check(bad == 0, "half->float exaustivo (" + std::to_string(bad) + " divergências)");
    std::mt19937 rng(1234);
    bad = 0;
    for (int i = 0; i < 400000; ++i) {
        uint32_t f = rng();
        if (i & 1) f = (f & 0x807FFFFFu) | ((97u + rng() % 48u) << 23);  // concentra na faixa do half
        if (i % 7 == 0) f = (f & ~0x1FFFu) | 0x1000u;                    // empates exatos
        for (int rc = 0; rc < 4; ++rc)
            if (FloatBitsToHalf(f, rc, false) != RefFloatToHalf(f, rc)) ++bad;
    }
    Check(bad == 0, "float->half aleatório x4 modos (" + std::to_string(bad) + " divergências)");
}

// =============================================================================================
// Casos de instrução
// =============================================================================================
enum class Init { Int, Float, Double, F16, GatherD, GatherQ };

struct Opnd {
    enum Kind { Reg, Mem, Imm, Vsib } kind;
    ZydisRegister reg = ZYDIS_REGISTER_NONE;
    int32_t disp = 0;
    uint16_t size = 0;
    ZydisRegister index = ZYDIS_REGISTER_NONE;
    uint8_t scale = 0;
    uint64_t imm = 0;
};
Opnd Y(int n) { return {Opnd::Reg, static_cast<ZydisRegister>(ZYDIS_REGISTER_YMM0 + n)}; }
Opnd X(int n) { return {Opnd::Reg, static_cast<ZydisRegister>(ZYDIS_REGISTER_XMM0 + n)}; }
Opnd EAX() { return {Opnd::Reg, ZYDIS_REGISTER_EAX}; }
Opnd M(int32_t disp, uint16_t size) {
    Opnd o{Opnd::Mem};
    o.disp = disp;
    o.size = size;
    return o;
}
Opnd I(uint64_t v) {
    Opnd o{Opnd::Imm};
    o.imm = v;
    return o;
}
Opnd V(ZydisRegister index, uint8_t scale, int32_t disp, uint16_t size) {
    Opnd o{Opnd::Vsib};
    o.index = index;
    o.scale = scale;
    o.disp = disp;
    o.size = size;
    return o;
}

using RefFn = std::function<void(const Regs& in, const uint8_t* mem_in, Regs& out, uint8_t* mem_out)>;
using TweakFn = std::function<void(Regs&, uint8_t*)>;

struct TestCase {
    const char* name;
    ZydisMnemonic mnemonic;
    std::vector<Opnd> ops;
    Init init;
    RefFn ref;
    TweakFn tweak = nullptr;
};

bool Encode(const TestCase& t, std::vector<uint8_t>& out) {
    static const uint16_t alt_sizes[] = {0, 4, 8, 16, 32};
    for (uint16_t alt : alt_sizes) {
        for (int is4 = 0; is4 < 2; ++is4) {
            ZydisEncoderRequest req;
            std::memset(&req, 0, sizeof(req));
            req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
            req.allowed_encodings = ZYDIS_ENCODABLE_ENCODING_VEX;
            req.mnemonic = t.mnemonic;
            req.operand_count = static_cast<ZyanU8>(t.ops.size());
            for (size_t i = 0; i < t.ops.size(); ++i) {
                const Opnd& o = t.ops[i];
                ZydisEncoderOperand& e = req.operands[i];
                switch (o.kind) {
                    case Opnd::Reg:
                        e.type = ZYDIS_OPERAND_TYPE_REGISTER;
                        e.reg.value = o.reg;
                        e.reg.is4 = (is4 && i == 3) ? ZYAN_TRUE : ZYAN_FALSE;
                        break;
                    case Opnd::Mem:
                    case Opnd::Vsib:
                        e.type = ZYDIS_OPERAND_TYPE_MEMORY;
                        e.mem.base = ZYDIS_REGISTER_R8;
                        e.mem.index = o.index;
                        e.mem.scale = o.scale;
                        e.mem.displacement = o.disp;
                        e.mem.size = alt ? alt : o.size;
                        break;
                    case Opnd::Imm:
                        e.type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
                        e.imm.u = o.imm;
                        break;
                }
            }
            uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH];
            ZyanUSize len = sizeof(buf);
            if (ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, buf, &len))) {
                out.assign(buf, buf + len);
                return true;
            }
        }
    }
    return false;
}

void InitState(Init kind, std::mt19937& rng, Regs& r, uint8_t* mem) {
    std::memset(&r, 0, sizeof(r));
    auto rnd_float = [&] { return std::uniform_real_distribution<float>(-8.0f, 8.0f)(rng); };
    auto rnd_double = [&] { return std::uniform_real_distribution<double>(-8.0, 8.0)(rng); };
    for (int reg = 0; reg < 16; ++reg) {
        for (int i = 0; i < 8; ++i) {
            switch (kind) {
                case Init::Float: S<float>(r, reg, i, rnd_float()); break;
                case Init::Double: if (i < 4) S<double>(r, reg, i, rnd_double()); break;
                case Init::F16: {
                    uint32_t f = rng();
                    const uint32_t sel = rng() % 10;
                    if (sel >= 2) f = (f & 0x807FFFFFu) | ((97u + rng() % 48u) << 23);
                    if (sel == 1) f |= 0x7F800000u;  // Inf/NaN
                    if (rng() % 6 == 0) f = (f & ~0x1FFFu) | 0x1000u;
                    S<uint32_t>(r, reg, i, f);
                    break;
                }
                default: S<uint32_t>(r, reg, i, static_cast<uint32_t>(rng())); break;
            }
        }
    }
    r.rax = (static_cast<uint64_t>(rng()) << 32) | rng();
    for (int i = 0; i < kMemSize; i += 4) {
        if (kind == Init::Float) SM<float>(mem, i, rnd_float());
        else if (kind == Init::Double && i % 8 == 0) SM<double>(mem, i, rnd_double());
        else if (kind != Init::Double) SM<uint32_t>(mem, i, static_cast<uint32_t>(rng()));
    }
    if (kind == Init::GatherD)
        for (int i = 0; i < 8; ++i) S<int32_t>(r, 1, i, static_cast<int32_t>(rng() % 24));
    if (kind == Init::GatherQ)
        for (int i = 0; i < 4; ++i) S<int64_t>(r, 1, i, static_cast<int64_t>(rng() % 24));
}

// ---- helpers de referência ------------------------------------------------------------------
template <class T, class F>
RefFn Ref3(int d, int a, int b, int bytes, F f) {
    return [=](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
        ZeroReg(out, d);
        for (int i = 0; i < bytes / static_cast<int>(sizeof(T)); ++i) S<T>(out, d, i, static_cast<T>(f(G<T>(in, a, i), G<T>(in, b, i))));
    };
}

// =============================================================================================
// JIT: carrega YMM0-15 + RAX de Regs, executa a instrução, salva tudo de volta.
// rcx = Regs*, rdx = área de salvamento de YMM6-15 (ABI Win64), r8 = memória de teste.
// =============================================================================================
void EmitVmovdqu(std::vector<uint8_t>& c, bool store, int reg, int rm, int32_t disp) {
    c.push_back(0xC5);
    c.push_back(static_cast<uint8_t>((reg < 8 ? 0x80 : 0x00) | 0x78 | 0x04 | 0x02));
    c.push_back(store ? 0x7F : 0x6F);
    c.push_back(static_cast<uint8_t>(0x80 | ((reg & 7) << 3) | rm));
    for (int i = 0; i < 4; ++i) c.push_back(static_cast<uint8_t>(disp >> (8 * i)));
}

struct Jit {
    uint8_t* mem = nullptr;
    size_t size = 0;
    using Fn = void (*)(Regs*, void*, uint8_t*);
    Fn Build(const std::vector<uint8_t>& instruction) {
        std::vector<uint8_t> c;
        for (int i = 6; i < 16; ++i) EmitVmovdqu(c, true, i, 2, (i - 6) * 32);
        for (int i = 0; i < 16; ++i) EmitVmovdqu(c, false, i, 1, i * 32);
        const uint8_t load_rax[] = {0x48, 0x8B, 0x81, 0x00, 0x02, 0x00, 0x00};
        c.insert(c.end(), load_rax, load_rax + sizeof(load_rax));
        c.insert(c.end(), instruction.begin(), instruction.end());
        const uint8_t store_rax[] = {0x48, 0x89, 0x81, 0x00, 0x02, 0x00, 0x00};
        c.insert(c.end(), store_rax, store_rax + sizeof(store_rax));
        for (int i = 0; i < 16; ++i) EmitVmovdqu(c, true, i, 1, i * 32);
        for (int i = 6; i < 16; ++i) EmitVmovdqu(c, false, i, 2, (i - 6) * 32);
        c.push_back(0xC5);
        c.push_back(0xF8);
        c.push_back(0x77);  // vzeroupper
        c.push_back(0xC3);  // ret
        if (!mem) {
            size = 4096;
            mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        }
        std::memcpy(mem, c.data(), c.size());
        FlushInstructionCache(GetCurrentProcess(), mem, c.size());
        return reinterpret_cast<Fn>(mem);
    }
};

std::string Diff(const Regs& got, const Regs& want, const uint8_t* mem_got, const uint8_t* mem_want) {
    for (int r = 0; r < 16; ++r)
        if (std::memcmp(got.y[r], want.y[r], 32) != 0) {
            char buf[512];
            int n = std::snprintf(buf, sizeof(buf), "ymm%d\n      obtido:   ", r);
            for (int i = 7; i >= 0; --i) n += std::snprintf(buf + n, sizeof(buf) - n, "%08X ", G<uint32_t>(got, r, i));
            n += std::snprintf(buf + n, sizeof(buf) - n, "\n      esperado: ");
            for (int i = 7; i >= 0; --i) n += std::snprintf(buf + n, sizeof(buf) - n, "%08X ", G<uint32_t>(want, r, i));
            return buf;
        }
    if (got.rax != want.rax) return "rax";
    for (int i = 0; i < kMemSize; ++i)
        if (mem_got[i] != mem_want[i]) return "memoria offset " + std::to_string(i);
    return {};
}

}  // namespace

// Exportadas por ufr_runtime.dll
using CountFn = unsigned long long (*)();
using InitFn = int (*)();
using VerFn = unsigned int (*)();

void TestV23Features(const CpuCapabilities& cpu, const std::filesystem::path& exe_dir, HMODULE runtime) {
    const ULONGLONG tStart = GetTickCount64();
    std::printf("\n[2b] v2.3: CPUID/XCR0 + BMI1/BMI2/LZCNT/MOVBE + SafeMemory + Proxy + Batch SIMD\n");

    // 1. CPUID & XCR0 spoof
    uint32_t r0[4] = {}, r1[4] = {}, r7[4] = {}, rx[4] = {};
    ComputeSpoofedCpuid(0u, 0u, kGroupAll, r0);
    ComputeSpoofedCpuid(1u, 0u, kGroupAll, r1);
    ComputeSpoofedCpuid(7u, 0u, kGroupAll, r7);
    ComputeSpoofedCpuid(0x80000001u, 0u, kGroupAll, rx);
    const uint64_t xcr0 = ComputeSpoofedXcr0(kGroupAll);
    Check(r0[0] >= 7u, "CPUID leaf 0 max >= 7");
    Check((r1[2] & (1u << 12)) && (r1[2] & (1u << 22)) && (r1[2] & (1u << 29)), "CPUID.1:ECX FMA+MOVBE+F16C");
    Check((r7[1] & (1u << 3)) && (r7[1] & (1u << 5)) && (r7[1] & (1u << 8)), "CPUID.7:EBX BMI1+AVX2+BMI2");
    Check((r7[1] & (1u << 16)) == 0 || cpu.avx512f, "CPUID.7:EBX AVX-512F not falsely spoofed");
    Check((rx[2] & (1u << 5)) != 0, "CPUID.0x80000001:ECX ABM/LZCNT");
    Check((xcr0 & 0x6ull) == 0x6ull, "XCR0[2:1] XMM+YMM set");

    // 2. CPUID 0xCE 0xA2 trap via Emulate()
    {
        EmuState st{};
        st.rip = 0x140002000ull;
        st.gpr[0] = 7;  // EAX = 7
        st.gpr[1] = 0;  // ECX = 0
        st.enabledGroups = kGroupAll;
        const uint8_t trapCpuid[] = {0xCE, 0xA2};
        const EmuResult res = Emulate(st, trapCpuid, sizeof(trapCpuid));
        Check(res.status == EmuStatus::Ok && st.rip == 0x140002002ull, "Emulate CPUID trap 0xCE 0xA2");
        Check((st.gpr[3] & ((1u << 3) | (1u << 5) | (1u << 8))) == ((1u << 3) | (1u << 5) | (1u << 8)),
              "Emulate CPUID(7) RBX BMI1+AVX2+BMI2");
    }

    // 3. BMI1 / BMI2 / LZCNT / TZCNT / MOVBE / POPCNT via Emulate() (incl. EFLAGS)
    auto runEmu = [](EmuState& st, const std::vector<uint8_t>& code) {
        st.rip = 0x140003000ull;
        st.enabledGroups = kGroupAll;
        return Emulate(st, code.data(), code.size());
    };
    {
        // SHLX RAX, RBX, RCX (C4 E2 F1 F7 C3 -> VEX.NDS=RCX(1110b), pp=01, W=1, F7 /r ModRM=C3 -> RAX=0, RBX=3)
        // Zydis encode BMI2/BMI1/MOVBE
        auto enc = [](ZydisMnemonic m, std::initializer_list<Opnd> ops, std::vector<uint8_t>& out,
                      ZydisEncodableEncoding encMask = static_cast<ZydisEncodableEncoding>(ZYDIS_ENCODABLE_ENCODING_VEX | ZYDIS_ENCODABLE_ENCODING_LEGACY)) {
            ZydisEncoderRequest req{};
            req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
            req.allowed_encodings = encMask;
            req.mnemonic = m;
            req.operand_count = static_cast<ZyanU8>(ops.size());
            size_t i = 0;
            for (const auto& o : ops) {
                auto& e = req.operands[i++];
                if (o.kind == Opnd::Reg) { e.type = ZYDIS_OPERAND_TYPE_REGISTER; e.reg.value = o.reg; }
                else if (o.kind == Opnd::Mem) {
                    e.type = ZYDIS_OPERAND_TYPE_MEMORY; e.mem.base = ZYDIS_REGISTER_R8;
                    e.mem.displacement = o.disp; e.mem.size = o.size;
                } else { e.type = ZYDIS_OPERAND_TYPE_IMMEDIATE; e.imm.u = o.imm; }
            }
            uint8_t buf[15];
            ZyanUSize len = sizeof(buf);
            if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, buf, &len))) return false;
            out.assign(buf, buf + len);
            return true;
        };

        std::vector<uint8_t> code;
        EmuState st{};

        // SHLX RAX, RDX, RCX
        Check(enc(ZYDIS_MNEMONIC_SHLX, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc shlx");
        st = {}; st.gpr[2] = 0x12345678ull; st.gpr[1] = 8;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0x1234567800ull, "shlx 64");

        // SHRX RAX, RDX, RCX
        Check(enc(ZYDIS_MNEMONIC_SHRX, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc shrx");
        st = {}; st.gpr[2] = 0x8000000000000000ull; st.gpr[1] = 4;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0x0800000000000000ull, "shrx 64");

        // SARX RAX, RDX, RCX
        Check(enc(ZYDIS_MNEMONIC_SARX, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc sarx");
        st = {}; st.gpr[2] = 0xFFFFFFFFFFFFFF00ull; st.gpr[1] = 4;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0xFFFFFFFFFFFFFFF0ull, "sarx 64");

        // BZHI RAX, RDX, RCX (idx=4 -> mask 0xF, CF=0; idx=70 -> full, CF=1)
        Check(enc(ZYDIS_MNEMONIC_BZHI, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc bzhi");
        st = {}; st.gpr[2] = 0xFFull; st.gpr[1] = 4; st.eflags = EmuContext::kFlagCF | EmuContext::kFlagOF;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0xFull && !(st.eflags & EmuContext::kFlagCF) && !(st.eflags & EmuContext::kFlagOF), "bzhi 64 idx=4");
        st = {}; st.gpr[2] = 0x123ull; st.gpr[1] = 70;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0x123ull && (st.eflags & EmuContext::kFlagCF), "bzhi 64 idx=70 CF");

        // PDEP / PEXT
        Check(enc(ZYDIS_MNEMONIC_PDEP, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc pdep");
        st = {}; st.gpr[2] = 0b1011ull; st.gpr[1] = 0b10101010ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0b10001010ull, "pdep 64");

        Check(enc(ZYDIS_MNEMONIC_PEXT, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc pext");
        st = {}; st.gpr[2] = 0b10001010ull; st.gpr[1] = 0b10101010ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0b1011ull, "pext 64");

        // MULX RAX, RBX, RCX (hi=RAX, lo=RBX, src1=RDX)
        Check(enc(ZYDIS_MNEMONIC_MULX, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RBX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc mulx");
        st = {}; st.gpr[2] = 0x100000000ull; st.gpr[1] = 0x200000003ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 2ull && st.gpr[3] == 0x300000000ull, "mulx 64");

        // RORX EAX, EDX, 4 (32-bit zero-extends RAX)
        Check(enc(ZYDIS_MNEMONIC_RORX, {{Opnd::Reg, ZYDIS_REGISTER_EAX}, {Opnd::Reg, ZYDIS_REGISTER_EDX}, I(4)}, code), "enc rorx");
        st = {}; st.gpr[0] = ~0ull; st.gpr[2] = 0x12345678ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0x81234567ull, "rorx 32");

        // ANDN / BLSI / BLSMSK / BLSR / TZCNT
        Check(enc(ZYDIS_MNEMONIC_ANDN, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc andn");
        st = {}; st.gpr[2] = 0x0Full; st.gpr[1] = 0xFFull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0xF0ull, "andn 64");

        Check(enc(ZYDIS_MNEMONIC_BLSR, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc blsr");
        st = {}; st.gpr[1] = 0b10100ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0b10000ull && !(st.eflags & EmuContext::kFlagCF), "blsr 64");

        Check(enc(ZYDIS_MNEMONIC_BLSI, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc blsi");
        st = {}; st.gpr[1] = 0b10100ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0b00100ull && (st.eflags & EmuContext::kFlagCF), "blsi 64");

        Check(enc(ZYDIS_MNEMONIC_BLSMSK, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc blsmsk");
        st = {}; st.gpr[1] = 0b10100ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0b00111ull && !(st.eflags & EmuContext::kFlagCF), "blsmsk 64");

        Check(enc(ZYDIS_MNEMONIC_TZCNT, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, code), "enc tzcnt");
        st = {}; st.gpr[1] = 0ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 64ull && (st.eflags & EmuContext::kFlagCF), "tzcnt 64 zero");

        // LZCNT trapped (0xCE 0x48 0x0F 0xBD 0xC1 = lzcnt rax, rcx)
        const uint8_t trapLzcnt[] = {0xCE, 0x48, 0x0F, 0xBD, 0xC1};
        st = {}; st.gpr[1] = 0x00100000ull;  // bit 20 -> clz = 43
        Check(runEmu(st, std::vector<uint8_t>(std::begin(trapLzcnt), std::end(trapLzcnt))).status == EmuStatus::Ok && st.gpr[0] == 43ull, "lzcnt trap 64");
        st = {}; st.gpr[1] = 0ull;
        Check(runEmu(st, std::vector<uint8_t>(std::begin(trapLzcnt), std::end(trapLzcnt))).status == EmuStatus::Ok && st.gpr[0] == 64ull && (st.eflags & EmuContext::kFlagCF), "lzcnt trap zero");

        // MOVBE load & store
        uint64_t memVal = 0x0102030405060708ull;
        Check(enc(ZYDIS_MNEMONIC_MOVBE, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, M(0, 8)}, code), "enc movbe load");
        st = {}; st.gpr[8] = reinterpret_cast<uint64_t>(&memVal);
        Check(runEmu(st, code).status == EmuStatus::Ok && st.gpr[0] == 0x0807060504030201ull, "movbe load 64");

        Check(enc(ZYDIS_MNEMONIC_MOVBE, {M(0, 8), {Opnd::Reg, ZYDIS_REGISTER_RAX}}, code), "enc movbe store");
        st = {}; st.gpr[8] = reinterpret_cast<uint64_t>(&memVal); st.gpr[0] = 0xAABBCCDDEEFF0011ull;
        Check(runEmu(st, code).status == EmuStatus::Ok && memVal == 0x1100FFEEDDCCBBAAull, "movbe store 64");

        // SafeMemory AV recovery via VEH (invalid pointer must return MemoryFault without crashing)
        Check(enc(ZYDIS_MNEMONIC_MOVBE, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, M(0, 8)}, code), "enc movbe fault");
        st = {}; st.gpr[8] = 0x00007FFF00001000ull;
        Check(runEmu(st, code).status == EmuStatus::MemoryFault, "SafeMemory bad ptr -> MemoryFault");
    }

    // 4. Live VEH JIT test of CONTROLResonant mimalloc sequence (0xCE lzcnt + sub + shrx + CPUID 0xCE 0xA2)
    if (runtime) {
        auto pInit = reinterpret_cast<InitFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrInit")));
        auto pVer = reinterpret_cast<VerFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetVersion")));
        Check(pInit && pInit() == 1, "UfrInit() == 1");
        Check(pVer && pVer() == 0x00020800u, "UfrGetVersion() == 2.8.0");

        uint8_t* jmem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        Check(jmem != nullptr, "VirtualAlloc JIT v2.3");
        if (jmem) {
            // uint64_t fn(uint64_t rcx):
            //   ba 3f 00 00 00       mov edx, 0x3f
            //   ce 48 0f bd c1       lzcnt rax, rcx (trapped)
            //   48 2b d0             sub rdx, rax
            //   48 8d 42 fe          lea rax, [rdx - 2]
            //   c4 e2 fb f7 c9       shrx rcx, rcx, rax (BMI2)
            //   48 8b c1             mov rax, rcx
            //   c3                   ret
            const uint8_t stub[] = {
                0xBA, 0x3F, 0x00, 0x00, 0x00,
                0xCE, 0x48, 0x0F, 0xBD, 0xC1,
                0x48, 0x2B, 0xD0,
                0x48, 0x8D, 0x42, 0xFE,
                0xC4, 0xE2, 0xFB, 0xF7, 0xC9,
                0x48, 0x8B, 0xC1,
                0xC3
            };
            std::memcpy(jmem, stub, sizeof(stub));
            FlushInstructionCache(GetCurrentProcess(), jmem, sizeof(stub));
            using MimallocFn = uint64_t (*)(uint64_t);
            const uint64_t res = reinterpret_cast<MimallocFn>(jmem)(0x1000ull);
            // 0x1000 = 2^12 -> lzcnt=51 -> rdx=12 -> rax=10 -> shrx(0x1000, 10)=4
            Check(res == 4ull, "Live VEH mimalloc lzcnt+shrx sequence");

            // Live CPUID trap: uint32_t cpuid7_ebx()
            const uint8_t cpuidStub[] = {
                0x53,                          // push rbx
                0xB8, 0x07, 0x00, 0x00, 0x00,  // mov eax, 7
                0x33, 0xC9,                    // xor ecx, ecx
                0xCE, 0xA2,                    // trapped cpuid
                0x89, 0xD8,                    // mov eax, ebx
                0x5B,                          // pop rbx
                0xC3                           // ret
            };
            std::memcpy(jmem + 128, cpuidStub, sizeof(cpuidStub));
            FlushInstructionCache(GetCurrentProcess(), jmem + 128, sizeof(cpuidStub));
            using CpuidFn = uint32_t (*)();
            const uint32_t ebx7 = reinterpret_cast<CpuidFn>(jmem + 128)();
            Check((ebx7 & ((1u << 3) | (1u << 5) | (1u << 8))) == ((1u << 3) | (1u << 5) | (1u << 8)),
                  "Live VEH CPUID(7) trap returns BMI1+AVX2+BMI2");
            VirtualFree(jmem, 0, MEM_RELEASE);
        }
    }

    // 5. Proxy DLL export forwarding test (ufr_proxy_version.dll)
    {
        HMODULE proxy = LoadLibraryW((exe_dir / L"ufr_proxy_version.dll").c_str());
        Check(proxy != nullptr, "carregar ufr_proxy_version.dll");
        if (proxy) {
            static const char* kVersionExports[] = {
                "GetFileVersionInfoA", "GetFileVersionInfoByHandle", "GetFileVersionInfoExA",
                "GetFileVersionInfoExW", "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeExA",
                "GetFileVersionInfoSizeExW", "GetFileVersionInfoSizeW", "GetFileVersionInfoW",
                "VerFindFileA", "VerFindFileW", "VerInstallFileA", "VerInstallFileW",
                "VerLanguageNameA", "VerLanguageNameW", "VerQueryValueA", "VerQueryValueW"
            };
            bool allExp = true;
            for (const char* name : kVersionExports) {
                if (!GetProcAddress(proxy, name)) allExp = false;
            }
            Check(allExp, "ufr_proxy_version.dll exporta todos os 17 simbolos");
            using FnGetSizeW = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
            auto pSizeW = reinterpret_cast<FnGetSizeW>(reinterpret_cast<void*>(GetProcAddress(proxy, "GetFileVersionInfoSizeW")));
            DWORD dummy = 0;
            const DWORD sz = pSizeW ? pSizeW(L"kernel32.dll", &dummy) : 0;
            Check(sz > 0, "ufr_proxy_version.dll encaminha GetFileVersionInfoSizeW");
            FreeLibrary(proxy);
        }
    }

    // 6. Batch SIMD dual-accumulator fast-path verification
    {
        alignas(32) float a[37], b[37], c[37], c_ref[37];
        for (size_t i = 0; i < 37; ++i) {
            a[i] = static_cast<float>(i) * 0.25f - 3.0f;
            b[i] = static_cast<float>(37 - i) * 0.5f;
            c[i] = c_ref[i] = 1.5f;
        }
        BatchFma231Ps(a, b, c, 37);
        float dot_ref = 0.0f;
        bool ok = true;
        for (size_t i = 0; i < 37; ++i) {
            c_ref[i] = std::fma(a[i], b[i], c_ref[i]);
            if (std::fabs(c[i] - c_ref[i]) > 1e-5f) ok = false;
            dot_ref = std::fma(a[i], b[i], dot_ref);
        }
        const float dot = BatchDotFmaPs(a, b, 37);
        Check(ok && std::fabs(dot - dot_ref) < 1e-3f, "BatchFma231Ps + BatchDotFmaPs");
    }
    std::printf("  -> v2.3 unit suite concluida em %llu ms.\n", static_cast<unsigned long long>(GetTickCount64() - tStart));
}

void TestV27Features(const CpuCapabilities& cpu, HMODULE runtime) {
    LARGE_INTEGER freq{}, q0{}, q1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q0);
    std::printf("\n[2c] v2.7: Smart DLL Exclusions + MMCSS Audio Protection + AVX1/SSE4.2 Parity\n");

    // (a) Smart DLL exclusions: Audio/Media + Signed Upscaler/Driver/DX12 vs Engine/Game
    {
        static const char* kAudioExcluded[] = {
            "MediaDecoders.WindowsDesktop.dll", "audioses.dll", "mmdevapi.dll", "XAudio2_9.dll",
            "dsound.dll", "winmm.dll", "AkSoundEngine.dll", "fmodstudio.dll"
        };
        for (const char* name : kAudioExcluded) {
            Check(PeScanner::IsAudioMediaDll(name), std::string("IsAudioMediaDll: ") + name);
            Check(PeScanner::IsDefaultExcludedDll(name), std::string("IsDefaultExcludedDll(audio): ") + name);
        }

        static const char* kSigExcluded[] = {
            "nvngx_dlss.dll", "nvngx_dlssd.dll", "nvngx_dlssg.dll",
            "sl.interposer.dll", "amd_fidelityfx_upscaler_dx12.dll",
            "D3D12Core.dll", "d3d12SDKLayers.dll"
        };
        for (const char* name : kSigExcluded) {
            Check(PeScanner::IsSignatureSensitiveDll(name), std::string("IsSignatureSensitiveDll: ") + name);
            Check(PeScanner::IsDefaultExcludedDll(name), std::string("IsDefaultExcludedDll(sig): ") + name);
        }

        static const char* kPatchIncluded[] = {
            "CONTROLResonant.exe", "NRD.dll", "NRI.dll", "NvCloth_x64.dll",
            "cohtml.WindowsDesktop.dll", "RenoirCore.WindowsDesktop.dll", "nakama-sdk.dll", "v8.dll"
        };
        for (const char* name : kPatchIncluded) {
            Check(!PeScanner::IsDefaultExcludedDll(name), std::string("Not excluded by default: ") + name);
        }

        // Config roundtrip for AudioProtect and [ExcludeDLLs]
        wchar_t tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        const auto cfgDir = std::filesystem::path(tmp) / (L"ufr_cfgtest_" + std::to_wstring(GetCurrentProcessId()));
        std::error_code ec;
        std::filesystem::remove_all(cfgDir, ec);
        std::filesystem::create_directories(cfgDir, ec);
        PatchConfig cfg;
        std::string err;
        Check(Patcher::WriteConfig(cfgDir, cfg, err), "WriteConfig v2.7: " + err);
        const PatchConfig readBack = Patcher::ReadConfig(cfgDir);
        Check(readBack.audioProtect, "ReadConfig AudioProtect=1");
        Check(PeScanner::IsExcludedByList("MediaDecoders.WindowsDesktop.dll", readBack.excludeDlls),
              "ReadConfig excludes MediaDecoders.WindowsDesktop.dll");
        Check(PeScanner::IsExcludedByList("nvngx_dlssg.dll", readBack.excludeDlls),
              "ReadConfig excludes nvngx_dlssg.dll");
        Check(!PeScanner::IsExcludedByList("NRD.dll", readBack.excludeDlls),
              "ReadConfig keeps NRD.dll enabled");
        std::filesystem::remove_all(cfgDir, ec);

        if (runtime) {
            using IsExclFn = int (*)(const char*);
            auto pIsExcl = reinterpret_cast<IsExclFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrIsDllExcluded")));
            Check(pIsExcl != nullptr, "UfrIsDllExcluded exported");
            if (pIsExcl) {
                Check(pIsExcl("MediaDecoders.WindowsDesktop.dll") == 1, "Runtime excludes MediaDecoders.WindowsDesktop.dll");
                Check(pIsExcl("XAudio2_9.dll") == 1, "Runtime excludes XAudio2_9.dll");
                Check(pIsExcl("nvngx_dlssg.dll") == 1, "Runtime excludes nvngx_dlssg.dll");
                Check(pIsExcl("D3D12Core.dll") == 1, "Runtime excludes D3D12Core.dll");
                Check(pIsExcl("NRD.dll") == 0, "Runtime keeps NRD.dll");
                Check(pIsExcl("CONTROLResonant.exe") == 0, "Runtime keeps CONTROLResonant.exe");
            }
        }
    }

    // (b) Real-time audio / MMCSS thread protection (zero yield, lock-free)
    if (runtime) {
        using IsRtFn = int (*)();
        using TestBackoffFn = int (*)(int);
        using StatsFn = void (*)(unsigned long long*);
        auto pIsRt = reinterpret_cast<IsRtFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrIsRealtimeAudioThread")));
        auto pBackoff = reinterpret_cast<TestBackoffFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrTestRetryBackoff")));
        auto pStats = reinterpret_cast<StatsFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetAudioProtectStats")));
        Check(pIsRt && pBackoff && pStats, "AudioProtect runtime exports present");

        if (pIsRt && pBackoff && pStats) {
            // Normal thread -> not protected
            {
                int normalRt = -1;
                std::thread t([&] { normalRt = pIsRt(); });
                t.join();
                Check(normalRt == 0, "Normal priority thread is not flagged as RT audio");
            }

            // THREAD_PRIORITY_HIGHEST -> zero-yield spin + lock-free VEH fast-path
            {
                int rtFlag = 0, backoffRet = 0;
                double elapsedMs = 999.0;
                unsigned long long stBefore[4]{}, stAfter[4]{};
                bool jitOk = true;
                std::thread t([&] {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                    rtFlag = pIsRt();
                    pStats(stBefore);
                    LARGE_INTEGER b0{}, b1{};
                    QueryPerformanceCounter(&b0);
                    backoffRet = pBackoff(128);
                    QueryPerformanceCounter(&b1);
                    elapsedMs = (static_cast<double>(b1.QuadPart - b0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);

                    if (cpu.avx) {
                        // Execute vpaddd ymm0, ymm1, ymm2 on RT audio thread via VEH (lock-free, no Sleep(2))
                        const std::vector<uint8_t> vpaddd = {0xC5, 0xF5, 0xFE, 0xC2};
                        Jit jit;
                        alignas(32) uint8_t save_area[10 * 32]{};
                        alignas(32) uint8_t mem[kMemSize]{};
                        Regs regs{};
                        for (int i = 0; i < 8; ++i) {
                            S<uint32_t>(regs, 1, i, static_cast<uint32_t>(10 + i));
                            S<uint32_t>(regs, 2, i, static_cast<uint32_t>(20 + i * 2));
                        }
                        jit.Build(vpaddd)(&regs, save_area, mem);
                        for (int i = 0; i < 8; ++i) {
                            if (G<uint32_t>(regs, 0, i) != static_cast<uint32_t>(30 + i * 3)) jitOk = false;
                        }
                        VirtualFree(jit.mem, 0, MEM_RELEASE);
                    }
                    pStats(stAfter);
                });
                t.join();
                Check(rtFlag == 1, "THREAD_PRIORITY_HIGHEST detected as RT audio thread");
                Check(backoffRet == 1, "UfrTestRetryBackoff ran in RT audio mode");
                Check(elapsedMs < 5.0, "RT audio retry backoff completed in < 5ms (zero Sleep/SwitchToThread)");
                Check(stAfter[1] - stBefore[1] >= 128, "g_rtAudioYieldsAvoided incremented by 128");
                Check(jitOk, "Live AVX2 instruction executed accurately on RT audio thread");
                if (!cpu.avx2 && cpu.avx) {
                    Check(stAfter[0] > stBefore[0], "g_rtAudioFastPathHits incremented on RT audio thread");
                }
            }

            // MMCSS Pro Audio thread test (avrt.dll)
            if (HMODULE avrt = LoadLibraryW(L"avrt.dll")) {
                using AvSetFn = HANDLE(WINAPI*)(LPCWSTR, LPDWORD);
                using AvRevFn = BOOL(WINAPI*)(HANDLE);
                auto pAvSet = reinterpret_cast<AvSetFn>(reinterpret_cast<void*>(GetProcAddress(avrt, "AvSetMmThreadCharacteristicsW")));
                auto pAvRev = reinterpret_cast<AvRevFn>(reinterpret_cast<void*>(GetProcAddress(avrt, "AvRevertMmThreadCharacteristics")));
                if (pAvSet && pAvRev) {
                    int mmcssRt = -1;
                    double mmcssMs = 999.0;
                    unsigned long long bStats[4]{}, aStats[4]{};
                    std::thread t([&] {
                        DWORD taskIdx = 0;
                        HANDLE hTask = pAvSet(L"Pro Audio", &taskIdx);
                        if (hTask) {
                            mmcssRt = pIsRt();
                            pStats(bStats);
                            LARGE_INTEGER tA{}, tB{};
                            QueryPerformanceCounter(&tA);
                            pBackoff(64);
                            QueryPerformanceCounter(&tB);
                            mmcssMs = (static_cast<double>(tB.QuadPart - tA.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
                            pStats(aStats);
                            pAvRev(hTask);
                        }
                    });
                    t.join();
                    if (mmcssRt >= 0) {
                        Check(mmcssRt == 1, "MMCSS Pro Audio thread detected as RT audio thread");
                        Check(mmcssMs < 5.0, "MMCSS Pro Audio backoff < 5ms");
                        Check(aStats[1] - bStats[1] >= 64, "MMCSS Pro Audio avoided yields tracked");
                    }
                }
                FreeLibrary(avrt);
            }
        }
    }

    // (c) AVX1/SSE4.2 kernel parity across AVX2 / F16C / FMA3 / BMI1 / BMI2 / LZCNT / MOVBE
    {
        auto encVex = [](ZydisMnemonic m, std::initializer_list<Opnd> ops, std::vector<uint8_t>& out) {
            ZydisEncoderRequest req{};
            req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
            req.allowed_encodings = static_cast<ZydisEncodableEncoding>(ZYDIS_ENCODABLE_ENCODING_VEX | ZYDIS_ENCODABLE_ENCODING_LEGACY);
            req.mnemonic = m;
            req.operand_count = static_cast<ZyanU8>(ops.size());
            size_t i = 0;
            for (const auto& o : ops) {
                auto& e = req.operands[i];
                if (o.kind == Opnd::Reg) {
                    e.type = ZYDIS_OPERAND_TYPE_REGISTER;
                    e.reg.value = o.reg;
                    if (i == 3) e.reg.is4 = ZYAN_TRUE;
                }
                else if (o.kind == Opnd::Mem) {
                    e.type = ZYDIS_OPERAND_TYPE_MEMORY;
                    e.mem.base = ZYDIS_REGISTER_R8;
                    e.mem.displacement = o.disp;
                    e.mem.size = o.size;
                }
                else if (o.kind == Opnd::Imm) { e.type = ZYDIS_OPERAND_TYPE_IMMEDIATE; e.imm.u = o.imm; }
                ++i;
            }
            uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
            ZyanUSize len = sizeof(buf);
            if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, buf, &len))) return false;
            out.assign(buf, buf + len);
            return true;
        };

        auto runVec = [&](ZydisMnemonic m, std::initializer_list<Opnd> ops, const EmuState& initSt, EmuState& outSt) {
            std::vector<uint8_t> code;
            if (!encVex(m, ops, code)) return false;
            outSt = initSt;
            outSt.rip = 0x140005000ull;
            outSt.upperAvailable = true;
            outSt.enabledGroups = kGroupAll;
            return Emulate(outSt, code.data(), code.size()).status == EmuStatus::Ok;
        };

        // 256-bit SSE4.2/SSSE3/AVX1 dual-lane AVX2 ops parity
        EmuState base{}, out{};
        for (int i = 0; i < 32; ++i) {
            base.ymm[1].b[i] = static_cast<uint8_t>((i * 29 + 17) & 0xFF);
            base.ymm[2].b[i] = static_cast<uint8_t>((i * 53 + 101) & 0xFF);
            base.ymm[3].b[i] = static_cast<uint8_t>((i & 1) ? 0x80 : 0x00);
        }
        // VPADDSB / VPSUBSB / VPADDUSB / VPADDUSW / VPSUBUSB / VPSUBUSW
        Check(runVec(ZYDIS_MNEMONIC_VPADDSB, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpaddsb");
        for (int i = 0; i < 32; ++i) {
            const int s = int(static_cast<int8_t>(base.ymm[1].b[i])) + int(static_cast<int8_t>(base.ymm[2].b[i]));
            const int8_t want = static_cast<int8_t>(s > 127 ? 127 : s < -128 ? -128 : s);
            if (static_cast<int8_t>(out.ymm[0].b[i]) != want) Check(false, "vpaddsb parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPADDUSW, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpaddusw");
        for (int i = 0; i < 16; ++i) {
            const uint32_t s = uint32_t(base.ymm[1].Get<uint16_t>(i)) + uint32_t(base.ymm[2].Get<uint16_t>(i));
            if (out.ymm[0].Get<uint16_t>(i) != static_cast<uint16_t>(s > 65535u ? 65535u : s)) Check(false, "vpaddusw parity");
        }
        // VPMINSD / VPMAXUD / VPABSB / VPSIGND / VPCMPEQQ / VPCMPGTQ / VPACKSSDW / VPUNPCKLWD
        Check(runVec(ZYDIS_MNEMONIC_VPMINSD, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpminsd");
        for (int i = 0; i < 8; ++i) {
            const int32_t want = std::min(base.ymm[1].Get<int32_t>(i), base.ymm[2].Get<int32_t>(i));
            if (out.ymm[0].Get<int32_t>(i) != want) Check(false, "vpminsd parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPMAXUD, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpmaxud");
        for (int i = 0; i < 8; ++i) {
            const uint32_t want = std::max(base.ymm[1].Get<uint32_t>(i), base.ymm[2].Get<uint32_t>(i));
            if (out.ymm[0].Get<uint32_t>(i) != want) Check(false, "vpmaxud parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPABSB, {Y(0), Y(1)}, base, out), "v2.7 vpabsb");
        for (int i = 0; i < 32; ++i) {
            const int8_t x = static_cast<int8_t>(base.ymm[1].b[i]);
            const uint8_t want = static_cast<uint8_t>(x < 0 ? -static_cast<int>(x) : static_cast<int>(x));
            if (out.ymm[0].b[i] != want) Check(false, "vpabsb parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPCMPEQQ, {Y(0), Y(1), Y(1)}, base, out), "v2.7 vpcmpeqq");
        for (int i = 0; i < 4; ++i) {
            if (out.ymm[0].Get<uint64_t>(i) != ~0ull) Check(false, "vpcmpeqq parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPCMPGTQ, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpcmpgtq");
        for (int i = 0; i < 4; ++i) {
            const uint64_t want = base.ymm[1].Get<int64_t>(i) > base.ymm[2].Get<int64_t>(i) ? ~0ull : 0ull;
            if (out.ymm[0].Get<uint64_t>(i) != want) Check(false, "vpcmpgtq parity");
        }
        Check(runVec(ZYDIS_MNEMONIC_VPACKSSDW, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpackssdw");
        for (int l = 0; l < 2; ++l) {
            for (int i = 0; i < 4; ++i) {
                auto sat16 = [](int32_t v) { return static_cast<int16_t>(v > 32767 ? 32767 : v < -32768 ? -32768 : v); };
                if (out.ymm[0].Get<int16_t>(l * 8 + i) != sat16(base.ymm[1].Get<int32_t>(l * 4 + i))) Check(false, "vpackssdw lo parity");
                if (out.ymm[0].Get<int16_t>(l * 8 + 4 + i) != sat16(base.ymm[2].Get<int32_t>(l * 4 + i))) Check(false, "vpackssdw hi parity");
            }
        }
        Check(runVec(ZYDIS_MNEMONIC_VPUNPCKLWD, {Y(0), Y(1), Y(2)}, base, out), "v2.7 vpunpcklwd");
        for (int l = 0; l < 2; ++l) {
            for (int i = 0; i < 4; ++i) {
                if (out.ymm[0].Get<uint16_t>(l * 8 + 2 * i) != base.ymm[1].Get<uint16_t>(l * 8 + i)) Check(false, "vpunpcklwd a parity");
                if (out.ymm[0].Get<uint16_t>(l * 8 + 2 * i + 1) != base.ymm[2].Get<uint16_t>(l * 8 + i)) Check(false, "vpunpcklwd b parity");
            }
        }
        Check(runVec(ZYDIS_MNEMONIC_VPBLENDVB, {Y(0), Y(1), Y(2), Y(3)}, base, out), "v2.7 vpblendvb");
        for (int i = 0; i < 32; ++i) {
            const uint8_t want = (base.ymm[3].b[i] & 0x80) ? base.ymm[2].b[i] : base.ymm[1].b[i];
            if (out.ymm[0].b[i] != want) Check(false, "vpblendvb parity");
        }

        // F16C SimdCvtPh2Ps (normals + subnormals + Inf + NaN + 0)
        {
            Vec256 hsrc = Vec256::Zero(), fout = Vec256::Zero();
            const uint16_t vals[8] = {0x3C00, 0xC100, 0x2E66, 0x7BFF, 0x0000, 0x0001, 0x7C00, 0x7D00};
            for (int i = 0; i < 8; ++i) hsrc.Set<uint16_t>(i, vals[i]);
            SimdCvtPh2Ps(hsrc, fout, 32);
            bool f16ok = true;
            for (int i = 0; i < 8; ++i) {
                if (fout.Get<uint32_t>(i) != RefHalfToFloat(vals[i])) f16ok = false;
            }
            Check(f16ok, "SimdCvtPh2Ps bit-exact parity (normal + edge cases)");
        }

        // FMA3 + Batch AVX1 parity
        {
            EmuState fst{};
            for (int i = 0; i < 8; ++i) {
                fst.ymm[1].Set<float>(i, static_cast<float>(i) + 1.25f);
                fst.ymm[2].Set<float>(i, 2.5f);
                fst.ymm[0].Set<float>(i, -0.5f * static_cast<float>(i));
            }
            Check(runVec(ZYDIS_MNEMONIC_VFMADD231PS, {Y(0), Y(1), Y(2)}, fst, out), "v2.7 vfmadd231ps");
            bool fmaOk = true;
            for (int i = 0; i < 8; ++i) {
                const float want = std::fmaf(fst.ymm[1].Get<float>(i), fst.ymm[2].Get<float>(i), fst.ymm[0].Get<float>(i));
                if (out.ymm[0].Get<float>(i) != want) fmaOk = false;
            }
            Check(fmaOk, "v2.7 vfmadd231ps exact parity");
        }

        // BMI1 / BMI2 parity check
        {
            EmuState bst{};
            bst.gpr[2] = 0xDEADBEEFCAFEBABEull;  // RDX
            bst.gpr[1] = 16;                      // RCX
            Check(runVec(ZYDIS_MNEMONIC_BZHI, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, {Opnd::Reg, ZYDIS_REGISTER_RCX}}, bst, out), "v2.7 bzhi");
            Check(out.gpr[0] == 0xBABEull, "v2.7 bzhi parity");
            Check(runVec(ZYDIS_MNEMONIC_RORX, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RDX}, I(8)}, bst, out), "v2.7 rorx");
            Check(out.gpr[0] == 0xBEDEADBEEFCAFEBAull, "v2.7 rorx parity");
        }
    }

    QueryPerformanceCounter(&q1);
    const double totalMs = (static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
    std::printf("  -> v2.7 unit suite concluida em %.2f ms.\n", totalMs);
    Check(totalMs < 100.0, "v2.7 unit suite < 100 ms");
}

// =============================================================================================
// v2.8: ABI/estado bit-exato através de VEH + stub nativo + stub genérico, zero syscall no caminho quente,
// boost de threads de áudio em DLL_THREAD_ATTACH, fila de patch diferido, exclusão de DLLs assinadas.
// =============================================================================================
namespace v28 {

struct alignas(32) Snap {
    uint8_t yin[16][32];
    uint64_t gin[16];
    uint8_t yout[16][32];
    uint64_t gout[16];
    uint32_t mxIn, mxOut;
    uint64_t flIn, flOut;
};
static_assert(offsetof(Snap, yout) == 640 && offsetof(Snap, gout) == 1152 && offsetof(Snap, mxIn) == 1280 &&
              offsetof(Snap, flIn) == 1288 && offsetof(Snap, flOut) == 1296, "layout do harness");

constexpr int kSavedGpr[] = {0, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};  // RAX,RBX,RBP,RSI,RDI,R8..R15
constexpr uint32_t kMxcsrIn = 0xBFC0;   // RC=baixo + FTZ + DAZ + todas as exceções mascaradas
constexpr uint64_t kFlagsIn = 0xED7;    // CF PF AF ZF SF DF OF + IF + bit 1 (sem TF = single-step). DF=1 exercita o cld do thunk e o popfq
constexpr uint64_t kFlagsMask = 0xCD5;  // CF PF AF ZF SF DF OF

struct StateJit {
    uint8_t* mem = nullptr;
    size_t instrOffset = 0;
    using Fn = void (*)(Snap*, void*);
    // Nunca libera: o registro de sites do hot-patch guarda enderecos; reutilizar o mesmo endereco com outro codigo
    // faria um novo #UD cair num site "patcheado" obsoleto (retentativas de ~30 s). Cada JIT recebe um endereco novo.
    Fn Build(const std::vector<uint8_t>& ins) {
        std::vector<uint8_t> c;
        auto b = [&](std::initializer_list<int> v) { for (int x : v) c.push_back(static_cast<uint8_t>(x)); };
        auto d32 = [&](int32_t v) { for (int i = 0; i < 4; ++i) c.push_back(static_cast<uint8_t>(v >> (8 * i))); };
        b({0x53, 0x55, 0x57, 0x56, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57});  // push rbx,rbp,rdi,rsi,r12-r15
        b({0x48, 0x83, 0xEC, 0x28});                                                    // sub rsp,0x28
        b({0x0F, 0xAE, 0x5C, 0x24, 0x00});                                              // stmxcsr [rsp]
        for (int i = 6; i < 16; ++i) EmitVmovdqu(c, true, i, 2, (i - 6) * 32);          // salva YMM6-15 do chamador (rdx)
        for (int i = 0; i < 16; ++i) EmitVmovdqu(c, false, i, 1, i * 32);               // sentinelas -> YMM0-15
        b({0x0F, 0xAE, 0x91}); d32(offsetof(Snap, mxIn));                               // ldmxcsr [rcx+mxIn]
        for (int g : kSavedGpr) {                                                       // mov r64,[rcx+gin+8g]
            b({g >= 8 ? 0x4C : 0x48, 0x8B, 0x81 | ((g & 7) << 3)});
            d32(static_cast<int32_t>(offsetof(Snap, gin) + 8 * g));
        }
        b({0xFF, 0xB1}); d32(offsetof(Snap, flIn));                                     // push qword [rcx+flIn]
        b({0x9D});                                                                      // popfq
        instrOffset = c.size();
        c.insert(c.end(), ins.begin(), ins.end());                                      // <-- instrução emulada
        b({0x9C});                                                                      // pushfq
        b({0x8F, 0x81}); d32(offsetof(Snap, flOut));                                    // pop qword [rcx+flOut]
        b({0xFC});                                                                      // cld: devolve ao C++ com DF=0 (ABI Win64)
        for (int g : kSavedGpr) {                                                       // mov [rcx+gout+8g],r64
            b({g >= 8 ? 0x4C : 0x48, 0x89, 0x81 | ((g & 7) << 3)});
            d32(static_cast<int32_t>(offsetof(Snap, gout) + 8 * g));
        }
        b({0x0F, 0xAE, 0x99}); d32(offsetof(Snap, mxOut));                              // stmxcsr [rcx+mxOut]
        for (int i = 0; i < 16; ++i) EmitVmovdqu(c, true, i, 1, static_cast<int32_t>(offsetof(Snap, yout) + 32 * i));
        b({0x0F, 0xAE, 0x54, 0x24, 0x00});                                              // ldmxcsr [rsp]
        for (int i = 6; i < 16; ++i) EmitVmovdqu(c, false, i, 2, (i - 6) * 32);
        b({0xC5, 0xF8, 0x77});                                                          // vzeroupper
        b({0x48, 0x83, 0xC4, 0x28});                                                    // add rsp,0x28
        b({0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5E, 0x5F, 0x5D, 0x5B, 0xC3});
        if (!mem) mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        std::memcpy(mem, c.data(), c.size());
        FlushInstructionCache(GetCurrentProcess(), mem, c.size());
        codeSize = c.size();
        return reinterpret_cast<Fn>(mem);
    }
    size_t codeSize = 0;
};

bool Encode(ZydisMnemonic m, const std::vector<Opnd>& ops, std::vector<uint8_t>& out) {
    ZydisEncoderRequest req{};
    req.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
    req.allowed_encodings = static_cast<ZydisEncodableEncoding>(ZYDIS_ENCODABLE_ENCODING_VEX | ZYDIS_ENCODABLE_ENCODING_LEGACY);
    req.mnemonic = m;
    req.operand_count = static_cast<ZyanU8>(ops.size());
    size_t i = 0;
    for (const auto& o : ops) {
        auto& e = req.operands[i++];
        if (o.kind == Opnd::Reg) { e.type = ZYDIS_OPERAND_TYPE_REGISTER; e.reg.value = o.reg; }
        else if (o.kind == Opnd::Imm) { e.type = ZYDIS_OPERAND_TYPE_IMMEDIATE; e.imm.u = o.imm; }
    }
    uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
    ZyanUSize len = sizeof(buf);
    if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, buf, &len))) return false;
    out.assign(buf, buf + len);
    return true;
}

void FillSnap(Snap& s, uint32_t seed, bool fmaFloats) {
    std::mt19937 rng(seed);
    for (auto& r : s.yin) for (auto& x : r) x = static_cast<uint8_t>(rng());
    for (auto& g : s.gin) g = (static_cast<uint64_t>(rng()) << 32) | rng();
    s.mxIn = kMxcsrIn;
    s.flIn = kFlagsIn;
    if (fmaFloats) {  // inteiros pequenos: produto/soma exatos -> FMA fundido == mul+add (independe do NativeFma)
        for (int r = 0; r < 3; ++r)
            for (int i = 0; i < 8; ++i) {
                const float f = static_cast<float>((r + 1) * (i + 1)) * 0.5f;
                std::memcpy(s.yin[r] + 4 * i, &f, 4);
            }
    }
    if (true) {  // vcvtph2ps: meias finitas em xmm1
        for (int i = 0; i < 8; ++i) { const uint16_t h = static_cast<uint16_t>(0x3C00 + i * 37); std::memcpy(s.yin[1] + 2 * i, &h, 2); }
        if (fmaFloats) for (int r = 0; r < 3; ++r) for (int i = 0; i < 8; ++i) {
            const float f = static_cast<float>((r + 1) * (i + 1)) * 0.5f; std::memcpy(s.yin[r] + 4 * i, &f, 4); }
    }
}

struct Case {
    const char* name;
    ZydisMnemonic mn;
    std::vector<Opnd> ops;
    bool floats;
    bool writesFlags;
};

const char* KindName(int k) { return k == 1 ? "nativo" : k == 2 ? "generico" : k == 0 ? "so-excecao" : k == 3 ? "revertido" : "sem-registro"; }

}  // namespace v28

void TestV28Features(const CpuCapabilities& cpu, HMODULE runtime, const std::filesystem::path& exeDir) {
    using namespace v28;
    LARGE_INTEGER freq{}, q0{}, q1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q0);
    std::printf("\n[2d] v2.8: estado bit-exato (YMM0-15/GPR/RFLAGS/MXCSR), zero syscall no caminho quente, boost de audio, DLLs assinadas\n");
    if (!runtime) { Check(false, "v2.8: runtime carregado"); return; }

    using QryFn = unsigned long long (*)();
    using SiteKindFn = int (*)(unsigned long long);
    using Cached = int (*)();
    using StatsFn = void (*)(unsigned long long*);
    auto pQry = reinterpret_cast<QryFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetRtQueryCount")));
    auto pBoost = reinterpret_cast<QryFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetRtBoostCount")));
    auto pDrain = reinterpret_cast<QryFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrDrainDeferred")));
    auto pKind = reinterpret_cast<SiteKindFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrSiteKind")));
    auto pCached = reinterpret_cast<Cached>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrIsRealtimeAudioThreadCached")));
    auto pThunk = reinterpret_cast<const void* (*)()>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetThunkBase")));
    auto pStats = reinterpret_cast<StatsFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetAudioProtectStats")));
    auto pVer = reinterpret_cast<unsigned (*)()>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetVersion")));
    Check(pQry && pBoost && pDrain && pKind && pCached && pThunk && pStats && pVer, "v2.8 exports presentes");
    if (!(pQry && pBoost && pDrain && pKind && pCached && pThunk && pStats && pVer)) return;
    Check(pVer() == 0x00020800u, "UfrGetVersion() == 2.8.0");

    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatter fmt;
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);

    // (a) estado preservado bit a bit: VEH (1ª execução), stub (2ª/3ª) -----------------------------------
    std::vector<Case> cases = {
        {"vfmadd231ps ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VFMADD231PS, {Y(0), Y(1), Y(2)}, true, false},
        {"vpermq ymm0,ymm1,0x1B", ZYDIS_MNEMONIC_VPERMQ, {Y(0), Y(1), I(0x1B)}, false, false},
        {"vcvtph2ps ymm0,xmm1", ZYDIS_MNEMONIC_VCVTPH2PS, {Y(0), {Opnd::Reg, ZYDIS_REGISTER_XMM1}}, false, false},
        {"andn rax,rbx,rdi", ZYDIS_MNEMONIC_ANDN, {{Opnd::Reg, ZYDIS_REGISTER_RAX}, {Opnd::Reg, ZYDIS_REGISTER_RBX}, {Opnd::Reg, ZYDIS_REGISTER_RDI}}, false, true},
    };
    int caseIdx = 0;
    StateJit keepForAsm;  // 1º caso patcheado (nativo): ASM do stub + laco quente
    StateJit keepGeneric;  // caso com stub generico (vcvtph2ps): laco quente que dispara o tick de 4096 chamadas
    int keepKind = -1;
    for (const auto& cs : cases) {
        std::vector<uint8_t> code;
        if (!Encode(cs.mn, cs.ops, code)) { Check(false, std::string("encode ") + cs.name); continue; }
        StateJit jit;
        auto fn = jit.Build(code);
        const uint64_t siteAddr = reinterpret_cast<uint64_t>(jit.mem) + jit.instrOffset;
        alignas(32) uint8_t saveArea[10 * 32]{};
        int kinds[3] = {-9, -9, -9};
        for (int run = 0; run < 3; ++run) {
            alignas(32) Snap snap{};
            FillSnap(snap, 0xC0FFEE + caseIdx, cs.floats);
            fn(&snap, saveArea);
            kinds[run] = pKind(siteAddr);

            // referência: núcleo Emulate() com o MESMO estado inicial (inclui MXCSR do convidado)
            EmuState st{};
            for (int i = 0; i < 16; ++i) st.gpr[i] = snap.gin[i];
            st.rip = 0x140005000ull;
            st.mxcsr = snap.mxIn;
            st.eflags = static_cast<uint32_t>(snap.flIn);
            for (int i = 0; i < 16; ++i) std::memcpy(st.ymm[i].b, snap.yin[i], 32);
            st.upperAvailable = true;
            st.enabledGroups = kGroupAll;
            const bool emuOk = Emulate(st, code.data(), code.size()).status == EmuStatus::Ok;
            const std::string tag = std::string(cs.name) + " run" + std::to_string(run);
            Check(emuOk, "ref Emulate " + tag);

            bool ymmOk = true, gprOk = true;
            for (int i = 0; i < 16; ++i)
                if (std::memcmp(snap.yout[i], st.ymm[i].b, 32) != 0) ymmOk = false;
            for (int g : kSavedGpr)
                if (snap.gout[g] != st.gpr[g]) gprOk = false;
            Check(ymmOk, "YMM0-15 bit-exatos (YMM6-15 nao-volateis + destino) " + tag);
            Check(gprOk, "GPRs (RBX/RBP/RDI/RSI/R12-R15 + temporarios) bit-exatos " + tag);
            bool xmm615 = true;
            for (int i = 6; i < 16; ++i)
                if (std::memcmp(snap.yout[i], snap.yin[i], 32) != 0) xmm615 = false;
            Check(xmm615, "XMM6-XMM15 (256 bits) intactos " + tag);
            Check((snap.mxOut & 0xFFC0u) == (snap.mxIn & 0xFFC0u), "MXCSR (RC/FTZ/DAZ/mascaras) preservado " + tag);
            const uint64_t mask = cs.writesFlags ? 0x0CC1ull : kFlagsMask;  // ANDN: AF/PF indefinidos
            Check((snap.flOut & mask) == (cs.writesFlags ? (st.eflags & mask) : (snap.flIn & mask)),
                  "RFLAGS preservado (CF/ZF/SF/OF/DF) " + tag);
        }
        std::printf("  %-28s sitio: run0=%s run1=%s run2=%s\n", cs.name, KindName(kinds[0]), KindName(kinds[1]), KindName(kinds[2]));
        if (!cpu.avx2 && cpu.avx) Check(kinds[2] == 1 || kinds[2] == 2, std::string("sitio patcheado apos 1ª execucao: ") + cs.name);
        if (caseIdx == 0 && (kinds[2] == 1 || kinds[2] == 2)) { keepKind = kinds[2]; std::swap(keepForAsm.mem, jit.mem); keepForAsm.instrOffset = jit.instrOffset; }
        else if (!keepGeneric.mem && kinds[2] == 2) { std::swap(keepGeneric.mem, jit.mem); keepGeneric.instrOffset = jit.instrOffset; }
        ++caseIdx;
    }

    // (b) zero syscall no caminho quente ---------------------------------------------------------------------
    if (keepForAsm.mem) {
        StateJit& jit = keepForAsm;
        auto fn = reinterpret_cast<StateJit::Fn>(jit.mem);
        alignas(32) uint8_t saveArea[10 * 32]{};
        alignas(32) Snap snap{};
        FillSnap(snap, 7, true);
        const unsigned long long q0n = pQry();
        LARGE_INTEGER h0{}, h1{};
        QueryPerformanceCounter(&h0);
        constexpr int kIter = 20000;
        for (int i = 0; i < kIter; ++i) fn(&snap, saveArea);
        QueryPerformanceCounter(&h1);
        const double ns = (static_cast<double>(h1.QuadPart - h0.QuadPart) * 1e9) / static_cast<double>(freq.QuadPart) / kIter;
        std::printf("  stub %s: %.0f ns/chamada (harness com 32 vmovdqu inclusos)\n", KindName(keepKind), ns);
        Check(pQry() - q0n == 0, "zero consultas ao kernel (GetThreadPriority/NtQuery) em 20000 execucoes via stub");
        const unsigned long long q1n = pQry();
        constexpr int kCalls = 100000;
        int rtAny = 0;
        for (int i = 0; i < kCalls; ++i) rtAny |= pCached();
        const unsigned long long used = pQry() - q1n;
        Check(used <= kCalls / 256 + 3, "classificacao em cache: <= 1 consulta por 256 entradas do VEH (usadas=" + std::to_string(used) + ", v2.7 = " + std::to_string(2 * kCalls) + ")");
        (void)rtAny;
    }
    // O tick de 4096 chamadas (MaybeLogStats) vive no stub GENERICO; foi la que a v2.7 fazia 2 syscalls por tick.
    if (keepGeneric.mem) {
        auto fn = reinterpret_cast<StateJit::Fn>(keepGeneric.mem);
        alignas(32) uint8_t saveArea[10 * 32]{};
        alignas(32) Snap snap{};
        FillSnap(snap, 11, false);
        fn(&snap, saveArea);
        const unsigned long long g0 = pQry();
        constexpr int kGenIter = 20000;  // >= 4 ticks de 4096
        for (int i = 0; i < kGenIter; ++i) fn(&snap, saveArea);
        Check(pKind(reinterpret_cast<uint64_t>(keepGeneric.mem) + keepGeneric.instrOffset) == 2, "laco quente usa stub generico");
        Check(pQry() - g0 == 0, "zero consultas ao kernel em 20000 execucoes via stub GENERICO (>= 4 ticks de log; v2.7 fazia 2 syscalls por tick)");
    } else if (!cpu.avx2 && cpu.avx) {
        Check(false, "nenhum caso gerou stub generico para o laco quente");
    }

    // (c) ASM do stub (prova de que o corpo e AVX1/SSE4.2, sem FMA/AVX2/BMI/syscall e preserva estado) ------------
    if (keepForAsm.mem && (keepKind == 1 || keepKind == 2)) {
        const uint8_t* site = keepForAsm.mem + keepForAsm.instrOffset;
        Check(site[0] == 0xE9, "sitio patcheado comeca com JMP rel32");
        if (site[0] == 0xE9) {
            int32_t rel = 0;
            std::memcpy(&rel, site + 1, 4);
            const uint8_t* p = site + 5 + rel;
            std::printf("  --- stub %s (desmontado do codigo realmente gerado em tempo de execucao) ---\n", KindName(keepKind));
            bool badIsa = false, sawSyscall = false, sawCall = false;
            int spills = 0, leaDown = 0, leaUp = 0, restores = 0;
            for (int n = 0; n < 96; ++n) {
                ZydisDecodedInstruction ins;
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 15, &ins, ops))) break;
                char text[160];
                ZydisFormatterFormatInstruction(&fmt, &ins, ops, ins.operand_count_visible, text, sizeof(text), reinterpret_cast<ZyanU64>(p), nullptr);
                std::printf("    %s\n", text);
                switch (ins.meta.isa_set) {
                    case ZYDIS_ISA_SET_FMA: case ZYDIS_ISA_SET_AVX2: case ZYDIS_ISA_SET_BMI1: case ZYDIS_ISA_SET_BMI2:
                    case ZYDIS_ISA_SET_F16C: case ZYDIS_ISA_SET_AVX2GATHER: case ZYDIS_ISA_SET_LZCNT: badIsa = true; break;
                    default: break;
                }
                if (ins.mnemonic == ZYDIS_MNEMONIC_SYSCALL || ins.mnemonic == ZYDIS_MNEMONIC_SYSENTER || ins.mnemonic == ZYDIS_MNEMONIC_INT) sawSyscall = true;
                if (ins.mnemonic == ZYDIS_MNEMONIC_CALL) sawCall = true;
                if (ins.mnemonic == ZYDIS_MNEMONIC_LEA && ops[0].reg.value == ZYDIS_REGISTER_RSP) (ops[1].mem.disp.value < 0 ? leaDown : leaUp)++;
                if (ins.mnemonic == ZYDIS_MNEMONIC_VMOVUPS && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) ++spills;
                if (ins.mnemonic == ZYDIS_MNEMONIC_VMOVUPS && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) ++restores;
                p += ins.length;
                if (ins.mnemonic == ZYDIS_MNEMONIC_JMP) break;
            }
            Check(!badIsa, "stub: nenhuma instrucao FMA/AVX2/BMI/F16C/LZCNT (so AVX1/SSE4.2/GPR)");
            Check(!sawSyscall, "stub: zero SYSCALL/INT");
            if (keepKind == 1) {
                Check(!sawCall, "stub nativo: zero CALL (sem pilha de chamadas, sem syscall)");
                Check(leaDown == 1 && leaUp == 1, "stub nativo: LEA rsp aloca/libera sem tocar RFLAGS (sem sub/add rsp)");
                Check(spills >= 1 && spills == restores, "stub nativo: todo YMM temporario salvo e restaurado (sem vazamento de estado)");
            }
        }
    }
    if (const uint8_t* th = static_cast<const uint8_t*>(pThunk())) {
        int vstm = 0, vldm = 0, saves = 0, extracts = 0, inserts = 0, calls = 0, pushfq = 0, popfq = 0, vzu = 0, n = 0;
        bool badIsa = false, sawSyscall = false;
        const uint8_t* p = th;
        for (; n < 400; ++n) {
            ZydisDecodedInstruction ins;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 15, &ins, ops))) break;
            switch (ins.mnemonic) {
                case ZYDIS_MNEMONIC_VSTMXCSR: ++vstm; break;
                case ZYDIS_MNEMONIC_VLDMXCSR: ++vldm; break;
                case ZYDIS_MNEMONIC_VEXTRACTF128: ++extracts; break;
                case ZYDIS_MNEMONIC_VINSERTF128: ++inserts; break;
                case ZYDIS_MNEMONIC_VMOVUPS: if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) ++saves; break;
                case ZYDIS_MNEMONIC_CALL: ++calls; break;
                case ZYDIS_MNEMONIC_PUSHFQ: ++pushfq; break;
                case ZYDIS_MNEMONIC_POPFQ: ++popfq; break;
                case ZYDIS_MNEMONIC_VZEROUPPER: ++vzu; break;
                case ZYDIS_MNEMONIC_SYSCALL: case ZYDIS_MNEMONIC_SYSENTER: case ZYDIS_MNEMONIC_INT: sawSyscall = true; break;
                default: break;
            }
            switch (ins.meta.isa_set) {
                case ZYDIS_ISA_SET_FMA: case ZYDIS_ISA_SET_AVX2: case ZYDIS_ISA_SET_BMI1: case ZYDIS_ISA_SET_BMI2:
                case ZYDIS_ISA_SET_F16C: case ZYDIS_ISA_SET_AVX2GATHER: case ZYDIS_ISA_SET_LZCNT: badIsa = true; break;
                default: break;
            }
            p += ins.length;
            if (ins.mnemonic == ZYDIS_MNEMONIC_RET) break;
        }
        std::printf("  thunk generico: %d instrucoes, %zu bytes | vstmxcsr=%d vldmxcsr=%d vmovups-save=%d vextractf128=%d vinsertf128=%d pushfq=%d popfq=%d vzeroupper=%d call=%d\n",
                    n + 1, static_cast<size_t>(p - th), vstm, vldm, saves, extracts, inserts, pushfq, popfq, vzu, calls);
        Check(vstm == 1 && vldm == 1, "thunk generico: MXCSR salvo (1x vstmxcsr) e restaurado (1x vldmxcsr)");
        Check(saves >= 16 && extracts == 16 && inserts == 16, "thunk generico: YMM0-15 completos salvos/restaurados (16x xmm + 16x vextractf128/vinsertf128)");
        Check(pushfq == 1 && popfq == 1, "thunk generico: RFLAGS salvo/restaurado (pushfq/popfq)");
        Check(calls == 1, "thunk generico: um unico CALL (despachante C++), sem outros");
        Check(!badIsa && !sawSyscall, "thunk generico: sem FMA/AVX2/BMI/F16C e sem SYSCALL");
    }

    // (d) boost de threads de audio em DLL_THREAD_ATTACH (uma vez por thread) -----------------------------------
    {
        auto prioSeen = [&](int setPrio) {
            int seen = -99;
            HANDLE h = CreateThread(nullptr, 0, [](LPVOID p) -> DWORD { *static_cast<int*>(p) = GetThreadPriority(GetCurrentThread()); return 0; },
                                    &seen, CREATE_SUSPENDED, nullptr);
            if (!h) return seen;
            SetThreadPriority(h, setPrio);
            ResumeThread(h);
            WaitForSingleObject(h, INFINITE);
            CloseHandle(h);
            return seen;
        };
        const unsigned long long b0 = pBoost();
        (void)b0;
        Check(prioSeen(THREAD_PRIORITY_ABOVE_NORMAL) == THREAD_PRIORITY_TIME_CRITICAL, "THREAD_ATTACH: ABOVE_NORMAL -> TIME_CRITICAL");
        Check(prioSeen(THREAD_PRIORITY_HIGHEST) == THREAD_PRIORITY_TIME_CRITICAL, "THREAD_ATTACH: HIGHEST -> TIME_CRITICAL");
        Check(prioSeen(THREAD_PRIORITY_NORMAL) == THREAD_PRIORITY_NORMAL, "THREAD_ATTACH: NORMAL intacta");
        Check(prioSeen(THREAD_PRIORITY_BELOW_NORMAL) == THREAD_PRIORITY_BELOW_NORMAL, "THREAD_ATTACH: BELOW_NORMAL intacta");
    }

    // (e) sitio frio visto por thread de audio: sem bloqueio, nao descartado (fila + thread patcher) -------------
    if (!cpu.avx2 && cpu.avx) {
        std::vector<uint8_t> code;
        Encode(ZYDIS_MNEMONIC_VPERMQ, {Y(0), Y(1), I(0xB1)}, code);
        StateJit jit;
        auto fn = jit.Build(code);
        const uint64_t siteAddr = reinterpret_cast<uint64_t>(jit.mem) + jit.instrOffset;
        struct Ctx { StateJit::Fn fn; Snap* snap; } ctx{fn, nullptr};
        alignas(32) Snap snap{};
        FillSnap(snap, 99, false);
        ctx.snap = &snap;
        double coldMs = 999.0;
        struct Arg { Ctx* c; double* ms; LARGE_INTEGER f; } arg{&ctx, &coldMs, freq};
        HANDLE h = CreateThread(nullptr, 0, [](LPVOID p) -> DWORD {
            auto* a = static_cast<Arg*>(p);
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            alignas(32) uint8_t save[10 * 32]{};
            LARGE_INTEGER t0, t1;
            QueryPerformanceCounter(&t0);
            a->c->fn(a->c->snap, save);
            QueryPerformanceCounter(&t1);
            *a->ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(a->f.QuadPart);
            return 0;
        }, &arg, 0, nullptr);
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
        EmuState st{};
        for (int i = 0; i < 16; ++i) { st.gpr[i] = snap.gin[i]; std::memcpy(st.ymm[i].b, snap.yin[i], 32); }
        st.rip = 0x140005000ull; st.mxcsr = snap.mxIn; st.upperAvailable = true; st.enabledGroups = kGroupAll;
        Emulate(st, code.data(), code.size());
        Check(std::memcmp(snap.yout[0], st.ymm[0].b, 32) == 0, "sitio frio em thread de audio: resultado correto via VEH");
        pDrain();
        int kind = pKind(siteAddr);
        for (int i = 0; i < 100 && kind != 1 && kind != 2; ++i) { Sleep(5); pDrain(); kind = pKind(siteAddr); }
        Check(kind == 1 || kind == 2, std::string("sitio frio de thread de audio foi patcheado depois (nao descartado como na v2.7), tipo=") + KindName(kind));
        std::printf("  1ª execucao em thread de audio (VEH, sem Sleep(2)/lock): %.3f ms | patch diferido -> %s\n", coldMs, KindName(kind));
        Check(coldMs < 2.0, "1ª execucao fria em thread de audio < 2 ms (sem carencia Sleep(2))");
    }

    // (e2) modulo excluido: o VEH emula mas NUNCA patcheia (nem fila diferida) -------------------------------------
    if (!cpu.avx2 && cpu.avx) {
        using ExclFn = void (*)(unsigned long long, unsigned long long);
        auto pExcl = reinterpret_cast<ExclFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrExcludeRange")));
        Check(pExcl != nullptr, "UfrExcludeRange exportada");
        if (pExcl) {
            std::vector<uint8_t> code;
            Encode(ZYDIS_MNEMONIC_VPERMQ, {Y(0), Y(1), I(0x4E)}, code);
            StateJit jit;
            auto fn = jit.Build(code);
            pExcl(reinterpret_cast<unsigned long long>(jit.mem), 4096);
            alignas(32) uint8_t save[10 * 32]{};
            alignas(32) Snap snap{};
            FillSnap(snap, 5, false);
            fn(&snap, save);
            fn(&snap, save);
            pDrain();
            Sleep(20);
            EmuState st{};
            for (int i = 0; i < 16; ++i) { st.gpr[i] = snap.gin[i]; std::memcpy(st.ymm[i].b, snap.yin[i], 32); }
            st.rip = 0x140005000ull; st.mxcsr = snap.mxIn; st.upperAvailable = true; st.enabledGroups = kGroupAll;
            Emulate(st, code.data(), code.size());
            Check(std::memcmp(snap.yout[0], st.ymm[0].b, 32) == 0, "modulo excluido: resultado correto via VEH");
            Check(pKind(reinterpret_cast<uint64_t>(jit.mem) + jit.instrOffset) == -1, "modulo excluido: sitio NUNCA registrado/patcheado (.text intocado)");
            Check(std::memcmp(jit.mem + jit.instrOffset, code.data(), code.size()) == 0, "modulo excluido: bytes da instrucao originais apos 2 execucoes + drain");
        }
    }

    // (f) DLLs assinadas/excluidas permanecem intocadas; DLLs normais da pasta do jogo continuam sendo varridas ----
    {
        const auto src = exeDir / L"ufr_proxy_version.dll";
        const auto exName = exeDir / L"nvngx_dlss_ufrtest.dll";
        const auto okName = exeDir / L"ufrtest_allowed.dll";
        std::error_code ec;
        std::filesystem::copy_file(src, exName, std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::copy_file(src, okName, std::filesystem::copy_options::overwrite_existing, ec);
        auto readAll = [](const std::filesystem::path& f) {
            std::vector<uint8_t> v;
            if (FILE* fp = _wfopen(f.c_str(), L"rb")) {
                uint8_t buf[8192]; size_t n;
                while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) v.insert(v.end(), buf, buf + n);
                fclose(fp);
            }
            return v;
        };
        const auto srcBytes = readAll(src);
        unsigned long long s0[4]{}, s1[4]{}, s2[4]{};
        pStats(s0);
        HMODULE hEx = LoadLibraryW(exName.c_str());
        pStats(s1);
        HMODULE hOk = LoadLibraryW(okName.c_str());
        pStats(s2);
        if (hEx && hOk) {
            Check(s1[2] == s0[2] + 1, "nvngx_dlss_*.dll excluida pelo notificador de carga (contador de exclusoes +1)");
            Check(s2[2] == s1[2], "DLL nao excluida (ufrtest_allowed.dll) NAO conta como excluida");
        } else {
            std::printf("  (aviso: LoadLibrary da copia de teste falhou; verificacao de exclusao em runtime ignorada)\n");
        }
        Check(readAll(exName) == srcBytes, "arquivo da DLL excluida: bytes em disco identicos (o runtime nunca grava arquivos)");
        if (hEx) FreeLibrary(hEx);
        if (hOk) FreeLibrary(hOk);
        std::filesystem::remove(exName, ec);
        std::filesystem::remove(okName, ec);
        for (const char* n : {"nvngx_dlss.dll", "nvngx_dlssg.dll", "amd_fidelityfx_dx12.dll", "D3D12Core.dll", "d3d12SDKLayers.dll", "MediaDecoders.WindowsDesktop.dll"})
            Check(PeScanner::IsDefaultExcludedDll(n), std::string("excluida por padrao: ") + n);
        for (const char* n : {"CONTROLResonant.exe", "NRD.dll", "NRI.dll", "NvCloth_x64.dll", "cohtml.WindowsDesktop.dll", "RenoirCore.WindowsDesktop.dll", "nakama-sdk.dll", "v8.dll"})
            Check(!PeScanner::IsDefaultExcludedDll(n), std::string("continua patcheada: ") + n);
    }

    QueryPerformanceCounter(&q1);
    const double totalMs = (static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
    std::printf("  -> v2.8 suite concluida em %.2f ms.\n", totalMs);
}

int main(int argc, char** argv) {
    const ULONGLONG t0 = GetTickCount64();
    std::setvbuf(stdout, nullptr, _IONBF, 0);  // sem buffer: mostra o progresso mesmo se um teste derrubar o processo
    SetConsoleOutputCP(CP_UTF8);
    const CpuCapabilities cpu = DetectCpu();
    std::printf("UltraFX Reborn v%s self-test\nCPU: %s | AVX=%d AVX2=%d F16C=%d FMA=%d BMI1=%d BMI2=%d LZCNT=%d MOVBE=%d\n\n",
                kAppVersion, cpu.brand.c_str(), cpu.avx, cpu.avx2, cpu.f16c, cpu.fma, cpu.bmi1, cpu.bmi2, cpu.lzcnt, cpu.movbe);

    bool v27Only = false, v28Only = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--v27") == 0) v27Only = true;
        if (std::strcmp(argv[i], "--v28") == 0) v28Only = true;
    }

    const auto exe_dir = ExecutableDirectory();
    HMODULE runtime = LoadLibraryW((exe_dir / L"ufr_runtime.dll").c_str());
    Check(runtime != nullptr, "carregar ufr_runtime.dll");

    if (v28Only) {
        TestV28Features(cpu, runtime, exe_dir);
        std::printf("\n%d verificações, %d falha(s) em %llu ms.\n", g_checks, g_failures,
                    static_cast<unsigned long long>(GetTickCount64() - t0));
        return g_failures == 0 ? 0 : 1;
    }
    if (v27Only) {
        TestV27Features(cpu, runtime);
        std::printf("\n%d verificações, %d falha(s) em %llu ms.\n", g_checks, g_failures,
                    static_cast<unsigned long long>(GetTickCount64() - t0));
        return g_failures == 0 ? 0 : 1;
    }

    TestFp16();

    CountFn emulated_count = runtime ? reinterpret_cast<CountFn>(reinterpret_cast<void*>(GetProcAddress(runtime, "UfrGetEmulatedCount"))) : nullptr;
    const bool can_jit = cpu.avx;  // o stub usa vmovdqu ymm (AVX1)

    TestV23Features(cpu, exe_dir, runtime);
    TestV27Features(cpu, runtime);
    TestV28Features(cpu, runtime, exe_dir);

    // ------------------------------------------------------------------------------------------
    std::vector<TestCase> tests;
    auto add = [&](TestCase t) { tests.push_back(std::move(t)); };

    // ---- AVX2 aritmética / lógica ----
    add({"vpaddd ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VPADDD, {Y(0), Y(1), Y(2)}, Init::Int,
         Ref3<uint32_t>(0, 1, 2, 32, [](uint32_t a, uint32_t b) { return a + b; })});
    add({"vpaddq ymm11,ymm12,ymm13", ZYDIS_MNEMONIC_VPADDQ, {Y(11), Y(12), Y(13)}, Init::Int,
         Ref3<uint64_t>(11, 12, 13, 32, [](uint64_t a, uint64_t b) { return a + b; })});
    add({"vpaddb ymm3,ymm4,[r8+0x20]", ZYDIS_MNEMONIC_VPADDB, {Y(3), Y(4), M(0x20, 32)}, Init::Int,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 32; ++i) out.y[3][i] = static_cast<uint8_t>(in.y[4][i] + m[0x20 + i]);
         }});
    add({"vpsubw ymm5,ymm6,ymm7", ZYDIS_MNEMONIC_VPSUBW, {Y(5), Y(6), Y(7)}, Init::Int,
         Ref3<uint16_t>(5, 6, 7, 32, [](uint16_t a, uint16_t b) { return a - b; })});
    add({"vpmulld ymm9,ymm10,ymm11", ZYDIS_MNEMONIC_VPMULLD, {Y(9), Y(10), Y(11)}, Init::Int,
         Ref3<uint32_t>(9, 10, 11, 32, [](uint32_t a, uint32_t b) { return a * b; })});
    add({"vpmullw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMULLW, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint16_t>(1, 2, 3, 32, [](uint16_t a, uint16_t b) { return static_cast<uint16_t>(a * b); })});
    add({"vpmulhrsw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMULHRSW, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<int16_t>(1, 2, 3, 32, [](int16_t a, int16_t b) { return static_cast<int16_t>(((a * b) + 0x4000) >> 15); })});
    add({"vpmuludq ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMULUDQ, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 4; ++i) S<uint64_t>(out, 1, i, uint64_t(G<uint32_t>(in, 2, 2 * i)) * G<uint32_t>(in, 3, 2 * i));
         }});
    add({"vpmuldq ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMULDQ, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 4; ++i) S<int64_t>(out, 1, i, int64_t(G<int32_t>(in, 2, 2 * i)) * G<int32_t>(in, 3, 2 * i));
         }});
    add({"vpaddusb ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPADDUSB, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint8_t>(1, 2, 3, 32, [](uint8_t a, uint8_t b) { return a + b > 255 ? 255 : a + b; })});
    add({"vpsubsw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSUBSW, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<int16_t>(1, 2, 3, 32, [](int16_t a, int16_t b) { int v = a - b; return v > 32767 ? 32767 : v < -32768 ? -32768 : v; })});
    add({"vpavgb ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPAVGB, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint8_t>(1, 2, 3, 32, [](uint8_t a, uint8_t b) { return (a + b + 1) / 2; })});
    add({"vpminsd ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMINSD, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<int32_t>(1, 2, 3, 32, [](int32_t a, int32_t b) { return a < b ? a : b; })});
    add({"vpmaxub ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMAXUB, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint8_t>(1, 2, 3, 32, [](uint8_t a, uint8_t b) { return a > b ? a : b; })});
    add({"vpabsw ymm1,ymm2", ZYDIS_MNEMONIC_VPABSW, {Y(1), Y(2)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 16; ++i) { int v = G<int16_t>(in, 2, i); S<uint16_t>(out, 1, i, static_cast<uint16_t>(v < 0 ? -v : v)); }
         }});
    add({"vpsignb ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSIGNB, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<int8_t>(1, 2, 3, 32, [](int8_t a, int8_t b) { return b < 0 ? static_cast<int8_t>(-a) : b == 0 ? 0 : a; })});
    add({"vpand ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPAND, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint64_t>(1, 2, 3, 32, [](uint64_t a, uint64_t b) { return a & b; })});
    add({"vpandn ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPANDN, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint64_t>(1, 2, 3, 32, [](uint64_t a, uint64_t b) { return ~a & b; })});
    add({"vpor ymm14,ymm15,ymm0", ZYDIS_MNEMONIC_VPOR, {Y(14), Y(15), Y(0)}, Init::Int,
         Ref3<uint64_t>(14, 15, 0, 32, [](uint64_t a, uint64_t b) { return a | b; })});
    add({"vpxor ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPXOR, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint64_t>(1, 2, 3, 32, [](uint64_t a, uint64_t b) { return a ^ b; })});
    add({"vpcmpeqd ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPCMPEQD, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<uint32_t>(1, 2, 3, 32, [](uint32_t a, uint32_t b) { return a == b ? 0xFFFFFFFFu : 0u; }),
         [](Regs& r, uint8_t*) { for (int i = 0; i < 8; i += 2) S<uint32_t>(r, 3, i, G<uint32_t>(r, 2, i)); }});
    add({"vpcmpgtq ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPCMPGTQ, {Y(1), Y(2), Y(3)}, Init::Int,
         Ref3<int64_t>(1, 2, 3, 32, [](int64_t a, int64_t b) { return a > b ? int64_t(-1) : int64_t(0); })});
    add({"vpmaddwd ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMADDWD, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i)
                 S<uint32_t>(out, 1, i, static_cast<uint32_t>(int64_t(G<int16_t>(in, 2, 2 * i)) * G<int16_t>(in, 3, 2 * i) +
                                                              int64_t(G<int16_t>(in, 2, 2 * i + 1)) * G<int16_t>(in, 3, 2 * i + 1)));
         }});
    add({"vpmaddubsw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPMADDUBSW, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 16; ++i) {
                 int v = G<uint8_t>(in, 2, 2 * i) * G<int8_t>(in, 3, 2 * i) + G<uint8_t>(in, 2, 2 * i + 1) * G<int8_t>(in, 3, 2 * i + 1);
                 S<int16_t>(out, 1, i, static_cast<int16_t>(v > 32767 ? 32767 : v < -32768 ? -32768 : v));
             }
         }});
    add({"vpsadbw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSADBW, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int q = 0; q < 4; ++q) {
                 uint64_t s = 0;
                 for (int k = 0; k < 8; ++k) s += std::abs(int(in.y[2][q * 8 + k]) - int(in.y[3][q * 8 + k]));
                 S<uint64_t>(out, 1, q, s);
             }
         }});
    add({"vphaddd ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPHADDD, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) {
                 S<uint32_t>(out, 1, l * 4 + 0, G<uint32_t>(in, 2, l * 4 + 0) + G<uint32_t>(in, 2, l * 4 + 1));
                 S<uint32_t>(out, 1, l * 4 + 1, G<uint32_t>(in, 2, l * 4 + 2) + G<uint32_t>(in, 2, l * 4 + 3));
                 S<uint32_t>(out, 1, l * 4 + 2, G<uint32_t>(in, 3, l * 4 + 0) + G<uint32_t>(in, 3, l * 4 + 1));
                 S<uint32_t>(out, 1, l * 4 + 3, G<uint32_t>(in, 3, l * 4 + 2) + G<uint32_t>(in, 3, l * 4 + 3));
             }
         }});
    add({"vmpsadbw ymm1,ymm2,ymm3,0x2D", ZYDIS_MNEMONIC_VMPSADBW, {Y(1), Y(2), Y(3), I(0x2D)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             const int imm = 0x2D;
             for (int l = 0; l < 2; ++l) {
                 const int sel = (imm >> (3 * l)) & 7, bo = (sel & 3) * 4, ao = ((sel >> 2) & 1) * 4;
                 for (int j = 0; j < 8; ++j) {
                     int s = 0;
                     for (int k = 0; k < 4; ++k) s += std::abs(int(in.y[2][l * 16 + ao + j + k]) - int(in.y[3][l * 16 + bo + k]));
                     S<uint16_t>(out, 1, l * 8 + j, static_cast<uint16_t>(s));
                 }
             }
         }});

    // ---- shifts ----
    add({"vpslld ymm1,ymm2,5", ZYDIS_MNEMONIC_VPSLLD, {Y(1), Y(2), I(5)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 1, i, G<uint32_t>(in, 2, i) << 5); }});
    add({"vpslld ymm1,ymm2,40 (zera)", ZYDIS_MNEMONIC_VPSLLD, {Y(1), Y(2), I(40)}, Init::Int,
         [](const Regs&, const uint8_t*, Regs& out, uint8_t*) { ZeroReg(out, 1); }});
    add({"vpsrlq ymm1,ymm2,xmm3", ZYDIS_MNEMONIC_VPSRLQ, {Y(1), Y(2), X(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             const uint64_t c = G<uint64_t>(in, 3, 0);
             for (int i = 0; i < 4; ++i) S<uint64_t>(out, 1, i, c > 63 ? 0 : G<uint64_t>(in, 2, i) >> c);
         },
         [](Regs& r, uint8_t*) { S<uint64_t>(r, 3, 0, 13); }});
    add({"vpsraw ymm1,ymm2,3", ZYDIS_MNEMONIC_VPSRAW, {Y(1), Y(2), I(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 16; ++i) S<int16_t>(out, 1, i, static_cast<int16_t>(G<int16_t>(in, 2, i) >> 3)); }});
    add({"vpsllvd ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSLLVD, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i) { uint32_t c = G<uint32_t>(in, 3, i); S<uint32_t>(out, 1, i, c > 31 ? 0 : G<uint32_t>(in, 2, i) << c); }
         },
         [](Regs& r, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(r, 3, i, static_cast<uint32_t>(i * 5)); }});
    add({"vpsravd xmm9,xmm10,xmm11", ZYDIS_MNEMONIC_VPSRAVD, {X(9), X(10), X(11)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             ZeroReg(out, 9);
             for (int i = 0; i < 4; ++i) { uint32_t c = G<uint32_t>(in, 11, i); S<int32_t>(out, 9, i, G<int32_t>(in, 10, i) >> (c > 31 ? 31 : c)); }
         },
         [](Regs& r, uint8_t*) { for (int i = 0; i < 4; ++i) S<uint32_t>(r, 11, i, static_cast<uint32_t>(i * 13)); }});
    add({"vpsrlvq ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSRLVQ, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 4; ++i) { uint64_t c = G<uint64_t>(in, 3, i); S<uint64_t>(out, 1, i, c > 63 ? 0 : G<uint64_t>(in, 2, i) >> c); }
         },
         [](Regs& r, uint8_t*) { const uint64_t c[4] = {0, 7, 63, 64}; for (int i = 0; i < 4; ++i) S<uint64_t>(r, 3, i, c[i]); }});
    add({"vpslldq ymm1,ymm2,3", ZYDIS_MNEMONIC_VPSLLDQ, {Y(1), Y(2), I(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 16; ++i) out.y[1][l * 16 + i] = i < 3 ? 0 : in.y[2][l * 16 + i - 3];
         }});

    // ---- shuffles / pack / unpack ----
    add({"vpshufb ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPSHUFB, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 16; ++i) {
                 uint8_t s = in.y[3][l * 16 + i];
                 out.y[1][l * 16 + i] = (s & 0x80) ? 0 : in.y[2][l * 16 + (s & 15)];
             }
         }});
    add({"vpshufd ymm1,[r8+0x40],0x9C", ZYDIS_MNEMONIC_VPSHUFD, {Y(1), M(0x40, 32), I(0x9C)}, Init::Int,
         [](const Regs&, const uint8_t* m, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 4; ++i) S<uint32_t>(out, 1, l * 4 + i, GM<uint32_t>(m, 0x40 + 4 * (l * 4 + ((0x9C >> (2 * i)) & 3))));
         }});
    add({"vpalignr ymm1,ymm2,ymm3,5", ZYDIS_MNEMONIC_VPALIGNR, {Y(1), Y(2), Y(3), I(5)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 16; ++i) {
                 int k = i + 5;
                 out.y[1][l * 16 + i] = k < 16 ? in.y[3][l * 16 + k] : in.y[2][l * 16 + k - 16];
             }
         }});
    add({"vpunpcklbw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPUNPCKLBW, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 8; ++i) {
                 out.y[1][l * 16 + 2 * i] = in.y[2][l * 16 + i];
                 out.y[1][l * 16 + 2 * i + 1] = in.y[3][l * 16 + i];
             }
         }});
    add({"vpunpckhdq ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPUNPCKHDQ, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 2; ++i) {
                 S<uint32_t>(out, 1, l * 4 + 2 * i, G<uint32_t>(in, 2, l * 4 + 2 + i));
                 S<uint32_t>(out, 1, l * 4 + 2 * i + 1, G<uint32_t>(in, 3, l * 4 + 2 + i));
             }
         }});
    add({"vpacksswb ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPACKSSWB, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             auto sat = [](int v) { return static_cast<int8_t>(v > 127 ? 127 : v < -128 ? -128 : v); };
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 8; ++i) {
                 S<int8_t>(out, 1, l * 16 + i, sat(G<int16_t>(in, 2, l * 8 + i)));
                 S<int8_t>(out, 1, l * 16 + 8 + i, sat(G<int16_t>(in, 3, l * 8 + i)));
             }
         },
         [](Regs& r, uint8_t*) { for (int i = 0; i < 16; i += 3) S<int16_t>(r, 2, i, static_cast<int16_t>(i * 7 - 50)); }});
    add({"vpackusdw ymm1,ymm2,ymm3", ZYDIS_MNEMONIC_VPACKUSDW, {Y(1), Y(2), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             auto sat = [](int64_t v) { return static_cast<uint16_t>(v > 65535 ? 65535 : v < 0 ? 0 : v); };
             for (int l = 0; l < 2; ++l) for (int i = 0; i < 4; ++i) {
                 S<uint16_t>(out, 1, l * 8 + i, sat(G<int32_t>(in, 2, l * 4 + i)));
                 S<uint16_t>(out, 1, l * 8 + 4 + i, sat(G<int32_t>(in, 3, l * 4 + i)));
             }
         },
         [](Regs& r, uint8_t*) { S<int32_t>(r, 2, 1, 1234); S<int32_t>(r, 3, 6, 70000); }});
    add({"vpblendd ymm1,ymm2,ymm3,0xA5", ZYDIS_MNEMONIC_VPBLENDD, {Y(1), Y(2), Y(3), I(0xA5)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i) S<uint32_t>(out, 1, i, ((0xA5 >> i) & 1) ? G<uint32_t>(in, 3, i) : G<uint32_t>(in, 2, i));
         }});
    add({"vpblendd xmm1,xmm2,xmm3,0x0A", ZYDIS_MNEMONIC_VPBLENDD, {X(1), X(2), X(3), I(0x0A)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             ZeroReg(out, 1);
             for (int i = 0; i < 4; ++i) S<uint32_t>(out, 1, i, ((0x0A >> i) & 1) ? G<uint32_t>(in, 3, i) : G<uint32_t>(in, 2, i));
         }});
    add({"vpblendvb ymm1,ymm2,ymm3,ymm4", ZYDIS_MNEMONIC_VPBLENDVB, {Y(1), Y(2), Y(3), Y(4)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 32; ++i) out.y[1][i] = (in.y[4][i] & 0x80) ? in.y[3][i] : in.y[2][i];
         }});
    add({"vpblendw ymm1,ymm2,ymm3,0x6C", ZYDIS_MNEMONIC_VPBLENDW, {Y(1), Y(2), Y(3), I(0x6C)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             for (int i = 0; i < 16; ++i) S<uint16_t>(out, 1, i, ((0x6C >> (i & 7)) & 1) ? G<uint16_t>(in, 3, i) : G<uint16_t>(in, 2, i));
         }});

    // ---- permutações / broadcast / insert / extract ----
    add({"vpermd ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VPERMD, {Y(0), Y(1), Y(2)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 0, i, G<uint32_t>(in, 2, G<uint32_t>(in, 1, i) & 7)); }});
    add({"vpermps ymm0,ymm1,[r8]", ZYDIS_MNEMONIC_VPERMPS, {Y(0), Y(1), M(0, 32)}, Init::Int,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 0, i, GM<uint32_t>(m, 4 * (G<uint32_t>(in, 1, i) & 7))); }});
    add({"vpermq ymm0,ymm1,0x1B", ZYDIS_MNEMONIC_VPERMQ, {Y(0), Y(1), I(0x1B)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 4; ++i) S<uint64_t>(out, 0, i, G<uint64_t>(in, 1, 3 - i)); }});
    add({"vpermpd ymm0,ymm1,0xD8", ZYDIS_MNEMONIC_VPERMPD, {Y(0), Y(1), I(0xD8)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { const int s[4] = {0, 2, 1, 3}; for (int i = 0; i < 4; ++i) S<uint64_t>(out, 0, i, G<uint64_t>(in, 1, s[i])); }});
    add({"vperm2i128 ymm0,ymm1,ymm2,0x21", ZYDIS_MNEMONIC_VPERM2I128, {Y(0), Y(1), Y(2), I(0x21)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             std::memcpy(out.y[0], in.y[1] + 16, 16);
             std::memcpy(out.y[0] + 16, in.y[2], 16);
         }});
    add({"vperm2i128 ymm0,ymm1,ymm2,0x83", ZYDIS_MNEMONIC_VPERM2I128, {Y(0), Y(1), Y(2), I(0x83)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             std::memcpy(out.y[0], in.y[2] + 16, 16);
             std::memset(out.y[0] + 16, 0, 16);
         }});
    add({"vbroadcastss ymm0,xmm1", ZYDIS_MNEMONIC_VBROADCASTSS, {Y(0), X(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 0, i, G<uint32_t>(in, 1, 0)); }});
    add({"vbroadcastsd ymm0,xmm1", ZYDIS_MNEMONIC_VBROADCASTSD, {Y(0), X(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 4; ++i) S<uint64_t>(out, 0, i, G<uint64_t>(in, 1, 0)); }});
    add({"vpbroadcastb ymm0,xmm1", ZYDIS_MNEMONIC_VPBROADCASTB, {Y(0), X(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { std::memset(out.y[0], in.y[1][0], 32); }});
    add({"vpbroadcastd xmm5,xmm6", ZYDIS_MNEMONIC_VPBROADCASTD, {X(5), X(6)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { ZeroReg(out, 5); for (int i = 0; i < 4; ++i) S<uint32_t>(out, 5, i, G<uint32_t>(in, 6, 0)); }});
    add({"vpbroadcastq ymm0,[r8+8]", ZYDIS_MNEMONIC_VPBROADCASTQ, {Y(0), M(8, 8)}, Init::Int,
         [](const Regs&, const uint8_t* m, Regs& out, uint8_t*) { for (int i = 0; i < 4; ++i) S<uint64_t>(out, 0, i, GM<uint64_t>(m, 8)); }});
    add({"vbroadcasti128 ymm0,[r8+0x30]", ZYDIS_MNEMONIC_VBROADCASTI128, {Y(0), M(0x30, 16)}, Init::Int,
         [](const Regs&, const uint8_t* m, Regs& out, uint8_t*) { std::memcpy(out.y[0], m + 0x30, 16); std::memcpy(out.y[0] + 16, m + 0x30, 16); }});
    add({"vinserti128 ymm0,ymm1,xmm2,1", ZYDIS_MNEMONIC_VINSERTI128, {Y(0), Y(1), X(2), I(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { std::memcpy(out.y[0], in.y[1], 16); std::memcpy(out.y[0] + 16, in.y[2], 16); }});
    add({"vextracti128 xmm0,ymm1,1", ZYDIS_MNEMONIC_VEXTRACTI128, {X(0), Y(1), I(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { std::memcpy(out.y[0], in.y[1] + 16, 16); ZeroUpper(out, 0); }});
    add({"vextracti128 [r8+0x40],ymm1,0", ZYDIS_MNEMONIC_VEXTRACTI128, {M(0x40, 16), Y(1), I(0)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs&, uint8_t* mo) { std::memcpy(mo + 0x40, in.y[1], 16); }});

    // ---- movimentação ----
    add({"vpmovmskb eax,ymm3", ZYDIS_MNEMONIC_VPMOVMSKB, {EAX(), Y(3)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             uint32_t m = 0;
             for (int i = 0; i < 32; ++i) if (in.y[3][i] & 0x80) m |= 1u << i;
             out.rax = m;
         }});
    add({"vpmovzxbd ymm1,xmm2", ZYDIS_MNEMONIC_VPMOVZXBD, {Y(1), X(2)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 1, i, in.y[2][i]); }});
    add({"vpmovsxwq ymm1,[r8+0x10]", ZYDIS_MNEMONIC_VPMOVSXWQ, {Y(1), M(0x10, 8)}, Init::Int,
         [](const Regs&, const uint8_t* m, Regs& out, uint8_t*) { for (int i = 0; i < 4; ++i) S<int64_t>(out, 1, i, GM<int16_t>(m, 0x10 + 2 * i)); }});
    add({"vpmaskmovd ymm0,ymm1,[r8]", ZYDIS_MNEMONIC_VPMASKMOVD, {Y(0), Y(1), M(0, 32)}, Init::Int,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i) S<uint32_t>(out, 0, i, (G<uint32_t>(in, 1, i) >> 31) ? GM<uint32_t>(m, 4 * i) : 0u);
         }});
    add({"vpmaskmovq [r8+0x20],ymm1,ymm2", ZYDIS_MNEMONIC_VPMASKMOVQ, {M(0x20, 32), Y(1), Y(2)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs&, uint8_t* mo) {
             for (int i = 0; i < 4; ++i) if (G<uint64_t>(in, 1, i) >> 63) SM<uint64_t>(mo, 0x20 + 8 * i, G<uint64_t>(in, 2, i));
         }});

    // ---- gathers ----
    add({"vpgatherdd ymm0,[r8+ymm1*4+0x10],ymm2", ZYDIS_MNEMONIC_VPGATHERDD, {Y(0), V(ZYDIS_REGISTER_YMM1, 4, 0x10, 4), Y(2)}, Init::GatherD,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i)
                 if (G<uint32_t>(in, 2, i) >> 31) S<uint32_t>(out, 0, i, GM<uint32_t>(m, 0x10 + 4 * G<int32_t>(in, 1, i)));
             ZeroReg(out, 2);
         }});
    add({"vgatherdpd ymm0,[r8+xmm1*8],ymm2", ZYDIS_MNEMONIC_VGATHERDPD, {Y(0), V(ZYDIS_REGISTER_XMM1, 8, 0, 8), Y(2)}, Init::GatherD,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 4; ++i)
                 if (G<uint64_t>(in, 2, i) >> 63) S<uint64_t>(out, 0, i, GM<uint64_t>(m, 8 * G<int32_t>(in, 1, i)));
             ZeroReg(out, 2);
         }});
    add({"vpgatherqq ymm0,[r8+ymm1*8+8],ymm2", ZYDIS_MNEMONIC_VPGATHERQQ, {Y(0), V(ZYDIS_REGISTER_YMM1, 8, 8, 8), Y(2)}, Init::GatherQ,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 4; ++i)
                 if (G<uint64_t>(in, 2, i) >> 63) S<uint64_t>(out, 0, i, GM<uint64_t>(m, 8 + 8 * static_cast<int>(G<int64_t>(in, 1, i))));
             ZeroReg(out, 2);
         }});
    add({"vpgatherqd xmm0,[r8+ymm1*4],xmm2", ZYDIS_MNEMONIC_VPGATHERQD, {X(0), V(ZYDIS_REGISTER_YMM1, 4, 0, 4), X(2)}, Init::GatherQ,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             ZeroUpper(out, 0);
             for (int i = 0; i < 4; ++i)
                 if (G<uint32_t>(in, 2, i) >> 31) S<uint32_t>(out, 0, i, GM<uint32_t>(m, 4 * static_cast<int>(G<int64_t>(in, 1, i))));
             ZeroReg(out, 2);
         }});

    // ---- F16C ----
    add({"vcvtph2ps ymm0,xmm1", ZYDIS_MNEMONIC_VCVTPH2PS, {Y(0), X(1)}, Init::Int,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) { for (int i = 0; i < 8; ++i) S<uint32_t>(out, 0, i, RefHalfToFloat(G<uint16_t>(in, 1, i))); }});
    add({"vcvtph2ps xmm2,[r8+0x18]", ZYDIS_MNEMONIC_VCVTPH2PS, {X(2), M(0x18, 8)}, Init::Int,
         [](const Regs&, const uint8_t* m, Regs& out, uint8_t*) { ZeroReg(out, 2); for (int i = 0; i < 4; ++i) S<uint32_t>(out, 2, i, RefHalfToFloat(GM<uint16_t>(m, 0x18 + 2 * i))); }});
    for (int imm = 0; imm <= 4; ++imm) {
        static const char* names[] = {"vcvtps2ph xmm0,ymm1,0 (RNE)", "vcvtps2ph xmm0,ymm1,1 (RD)", "vcvtps2ph xmm0,ymm1,2 (RU)",
                                      "vcvtps2ph xmm0,ymm1,3 (RZ)", "vcvtps2ph xmm0,ymm1,4 (MXCSR)"};
        add({names[imm], ZYDIS_MNEMONIC_VCVTPS2PH, {X(0), Y(1), I(static_cast<uint64_t>(imm))}, Init::F16,
             [imm](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
                 ZeroReg(out, 0);
                 for (int i = 0; i < 8; ++i) S<uint16_t>(out, 0, i, RefFloatToHalf(G<uint32_t>(in, 1, i), imm == 4 ? 0 : imm));
             }});
    }
    add({"vcvtps2ph [r8+0x10],xmm3,0", ZYDIS_MNEMONIC_VCVTPS2PH, {M(0x10, 8), X(3), I(0)}, Init::F16,
         [](const Regs& in, const uint8_t*, Regs&, uint8_t* mo) { for (int i = 0; i < 4; ++i) SM<uint16_t>(mo, 0x10 + 2 * i, RefFloatToHalf(G<uint32_t>(in, 3, i), 0)); }});

    // ---- FMA3 ----
    auto fma_ps = [](int d, int a, int b, int c, int n, bool neg, bool sub, int alt) {
        return [=](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
            if (n < 8) ZeroUpper(out, d);
            for (int i = 0; i < n; ++i) {
                bool s = sub;
                if (alt == 1) s = (i % 2 == 0);  // maddsub
                if (alt == 2) s = (i % 2 == 1);  // msubadd
                const float x = G<float>(in, a, i), y = G<float>(in, b, i), z = G<float>(in, c, i);
                S<float>(out, d, i, std::fmaf(neg ? -x : x, y, s ? -z : z));
            }
        };
    };
    auto fma_pd = [](int d, int a, int b, int c, int n, bool neg, bool sub, int alt) {
        return [=](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
            if (n < 4) ZeroUpper(out, d);
            for (int i = 0; i < n; ++i) {
                bool s = sub;
                if (alt == 1) s = (i % 2 == 0);
                if (alt == 2) s = (i % 2 == 1);
                const double x = G<double>(in, a, i), y = G<double>(in, b, i), z = G<double>(in, c, i);
                S<double>(out, d, i, std::fma(neg ? -x : x, y, s ? -z : z));
            }
        };
    };
    // 132: d = d*op3 + op2 | 213: d = op2*d + op3 | 231: d = op2*op3 + d
    add({"vfmadd132ps ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VFMADD132PS, {Y(0), Y(1), Y(2)}, Init::Float, fma_ps(0, 0, 2, 1, 8, false, false, 0)});
    add({"vfmadd213ps ymm3,ymm4,ymm5", ZYDIS_MNEMONIC_VFMADD213PS, {Y(3), Y(4), Y(5)}, Init::Float, fma_ps(3, 4, 3, 5, 8, false, false, 0)});
    add({"vfmadd231ps ymm8,ymm9,[r8+0x20]", ZYDIS_MNEMONIC_VFMADD231PS, {Y(8), Y(9), M(0x20, 32)}, Init::Float,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             for (int i = 0; i < 8; ++i) S<float>(out, 8, i, std::fmaf(G<float>(in, 9, i), GM<float>(m, 0x20 + 4 * i), G<float>(in, 8, i)));
         }});
    add({"vfmsub231pd ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VFMSUB231PD, {Y(0), Y(1), Y(2)}, Init::Double, fma_pd(0, 1, 2, 0, 4, false, true, 0)});
    add({"vfnmadd213ps xmm6,xmm7,xmm8", ZYDIS_MNEMONIC_VFNMADD213PS, {X(6), X(7), X(8)}, Init::Float, fma_ps(6, 7, 6, 8, 4, true, false, 0)});
    add({"vfnmsub132pd ymm10,ymm11,ymm12", ZYDIS_MNEMONIC_VFNMSUB132PD, {Y(10), Y(11), Y(12)}, Init::Double, fma_pd(10, 10, 12, 11, 4, true, true, 0)});
    add({"vfmaddsub213ps ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VFMADDSUB213PS, {Y(0), Y(1), Y(2)}, Init::Float, fma_ps(0, 1, 0, 2, 8, false, false, 1)});
    add({"vfmsubadd231pd ymm0,ymm1,ymm2", ZYDIS_MNEMONIC_VFMSUBADD231PD, {Y(0), Y(1), Y(2)}, Init::Double, fma_pd(0, 1, 2, 0, 4, false, false, 2)});
    add({"vfmadd231ss xmm0,xmm1,xmm2", ZYDIS_MNEMONIC_VFMADD231SS, {X(0), X(1), X(2)}, Init::Float,
         [](const Regs& in, const uint8_t*, Regs& out, uint8_t*) {
             ZeroUpper(out, 0);  // bits 127:32 preservados do destino, 255:128 zerados
             S<float>(out, 0, 0, std::fmaf(G<float>(in, 1, 0), G<float>(in, 2, 0), G<float>(in, 0, 0)));
         }});
    add({"vfnmsub213sd xmm3,xmm4,[r8+0x8]", ZYDIS_MNEMONIC_VFNMSUB213SD, {X(3), X(4), M(8, 8)}, Init::Double,
         [](const Regs& in, const uint8_t* m, Regs& out, uint8_t*) {
             ZeroUpper(out, 3);
             S<double>(out, 3, 0, std::fma(-G<double>(in, 4, 0), G<double>(in, 3, 0), -GM<double>(m, 8)));
         }});

    // ------------------------------------------------------------------------------------------
    std::printf("\n[2] Instruções (%zu casos x 25 iterações) — núcleo direto + execução real%s\n", tests.size(),
                cpu.avx2 && cpu.fma && cpu.f16c ? " (nativa nesta CPU)" : " (via VEH do ufr_runtime.dll)");
    std::mt19937 rng(42);
    Jit jit;
    alignas(32) uint8_t save_area[10 * 32];
    const unsigned long long emulated_before = emulated_count ? emulated_count() : 0;

    for (const auto& t : tests) {
        std::vector<uint8_t> code;
        if (!Encode(t, code)) {
            Check(false, std::string(t.name) + ": encoder do Zydis recusou a instrução");
            continue;
        }
        const int failures_before = g_failures;
        for (int iter = 0; iter < 25 && g_failures == failures_before; ++iter) {
            Regs in;
            alignas(32) uint8_t mem_in[kMemSize];
            InitState(t.init, rng, in, mem_in);
            if (t.tweak) t.tweak(in, mem_in);

            Regs want = in;
            alignas(32) uint8_t mem_want[kMemSize];
            std::memcpy(mem_want, mem_in, kMemSize);
            t.ref(in, mem_in, want, mem_want);

            // (a) núcleo direto
            {
                alignas(32) uint8_t mem[kMemSize];
                std::memcpy(mem, mem_in, kMemSize);
                EmuState st{};
                for (int r = 0; r < 16; ++r) std::memcpy(st.ymm[r].b, in.y[r], 32);
                st.gpr[0] = in.rax;
                st.gpr[8] = reinterpret_cast<uint64_t>(mem);
                st.rip = 0x140001000ull;
                st.mxcsr = 0x1F80;
                st.upperAvailable = true;
                st.enabledGroups = kGroupAll;
                const EmuResult r = Emulate(st, code.data(), code.size());
                Regs got{};
                for (int k = 0; k < 16; ++k) std::memcpy(got.y[k], st.ymm[k].b, 32);
                got.rax = st.gpr[0];
                if (r.status != EmuStatus::Ok) {
                    Check(false, std::string(t.name) + " [núcleo]: " + StatusName(r.status));
                } else {
                    const std::string d = Diff(got, want, mem, mem_want);
                    Check(d.empty() && st.rip == 0x140001000ull + code.size(), std::string(t.name) + " [núcleo]: " + d);
                }
            }
            // (b) execução real (nativa ou via VEH)
            if (can_jit && runtime) {
                alignas(32) uint8_t mem[kMemSize];
                std::memcpy(mem, mem_in, kMemSize);
                Regs got = in;
                jit.Build(code)(&got, save_area, mem);
                const std::string d = Diff(got, want, mem, mem_want);
                Check(d.empty(), std::string(t.name) + " [execução real]: " + d);
            }
        }
        std::printf("  %-44s %s\n", t.name, g_failures == failures_before ? "OK" : "FALHOU");
    }
    if (emulated_count) {
        const unsigned long long n = emulated_count() - emulated_before;
        std::printf("  -> instruções interceptadas e emuladas pelo VEH: %llu\n", n);
        if (!(cpu.avx2 && cpu.fma && cpu.f16c) && can_jit) Check(n > 0, "o VEH deve ter emulado instruções nesta CPU");
    }

    // ------------------------------------------------------------------------------------------
    // [3] Ponta a ponta: scanner -> backup -> patch -> executar -> restaurar
    // ------------------------------------------------------------------------------------------
    std::printf("\n[3] Scanner + Backup + Patcher + Restauração\n");
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    const auto game_dir = std::filesystem::path(tmp) / (L"ufr_selftest_" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(game_dir, ec);
    std::filesystem::create_directories(game_dir / L"bin", ec);
    const auto game_exe = game_dir / L"game.exe";
    Check(CopyFileW((exe_dir / L"ufr_patch_target.exe").c_str(), game_exe.c_str(), FALSE) != 0, "copiar ufr_patch_target.exe");

    auto run = [](const std::filesystem::path& exe) -> DWORD {
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + exe.wstring() + L"\"";
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, exe.parent_path().c_str(), &si, &pi)) return 0xFFFFFFFF;
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 0xFFFFFFFF;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return code;
    };

    {
        ScanResult scan = PeScanner::ScanGame(game_exe, nullptr, nullptr);
        Check(scan.ok, "ScanGame: " + scan.error);
        if (scan.ok) {
            std::printf("  scanner: game.exe AVX2=%llu F16C=%llu FMA=%llu\n", static_cast<unsigned long long>(scan.modules[0].counts[0]),
                        static_cast<unsigned long long>(scan.modules[0].counts[1]), static_cast<unsigned long long>(scan.modules[0].counts[2]));
            Check(scan.modules[0].counts[0] >= 2, "scanner deve encontrar vpaddd/vpermq ymm em game.exe");
        }

        const DWORD before = run(game_exe);
        std::printf("  game.exe ANTES do patch: código de saída 0x%08lX (%s)\n", before,
                    before == 0xC000001D ? "instrução ilegal, esperado sem AVX2" : before == 2 ? "rodou nativo, sem runtime" : "?");
        if (!cpu.avx2) Check(before == 0xC000001D, "sem patch o jogo deve falhar com 0xC000001D nesta CPU");

        BackupManager bm(game_dir);
        std::string err;
        Check(bm.Load(err), "manifest load");
        const auto sha_orig = Sha256::HashFile(game_exe, &err);
        Check(sha_orig.has_value(), "hash original");
        Check(bm.BackupFile(game_exe, *sha_orig, err), "BackupFile: " + err);
        Check(std::filesystem::exists(game_dir / L"_UFR_Backup" / L"game.exe.ufrbak"), "game.exe.ufrbak existe");
        Check(bm.Save(err), "manifest save: " + err);

        std::string msg;
        Check(Patcher::AddRuntimeImport(game_exe, msg) == PatchResult::Patched, "AddRuntimeImport: " + msg);
        size_t nCpuid = 0, nLzcnt = 0;
        std::string trapMsg;
        Check(Patcher::ApplyTrapPatches(game_exe, scan.modules[0].cpuidRvas,
                                        scan.modules[0].rvas[static_cast<int>(InstrGroup::LZCNT)], nCpuid, nLzcnt, trapMsg),
              "ApplyTrapPatches: " + trapMsg);
        std::printf("  patcher: %s (%s)\n", msg.c_str(), trapMsg.c_str());
        Check(Patcher::AddRuntimeImport(game_exe, msg) == PatchResult::AlreadyPatched, "segundo patch deve ser idempotente");
        Check(Patcher::IsPatched(game_exe), "IsPatched");
        const auto sha_patched = Sha256::HashFile(game_exe, &err);
        bm.SetPatched("game.exe", *sha_patched);
        Check(Patcher::InstallRuntime(exe_dir / L"ufr_runtime.dll", game_dir, err), "InstallRuntime: " + err);
        PatchConfig cfg;
        Check(Patcher::WriteConfig(game_dir, cfg, err), "WriteConfig: " + err);
        bm.AddRuntimeFile("ufr_runtime.dll");
        bm.AddRuntimeFile("ufr_config.ini");
        bm.AddRuntimeFile("ufr_runtime.log");
        Check(bm.Save(err), "manifest save 2: " + err);
        Check(bm.GetState("game.exe", *sha_patched) == FileState::Patched, "estado Patched");
        Check(bm.GetState("game.exe", "deadbeef") == FileState::UpdateDetected, "estado ATUALIZAÇÃO DETECTADA");

        const DWORD after = run(game_exe);
        std::printf("  game.exe DEPOIS do patch: código de saída %lu (0 = runtime carregado e AVX2 correto)\n", after);
        Check(after == 0, "jogo patcheado deve rodar com ufr_runtime.dll");

        BackupManager bm2(game_dir);
        Check(bm2.Load(err) && bm2.HasValidBackup(), "manifesto relido + backup válido");
        const auto report = bm2.RestoreOriginal([](bool e, const std::string& s) { std::printf("    %s%s\n", e ? "ERRO: " : "", s.c_str()); });
        Check(report.ok && report.restored == 1, "RestoreOriginal");
        const auto sha_restored = Sha256::HashFile(game_exe, &err);
        Check(sha_restored && *sha_restored == *sha_orig, "hash restaurado == original");
        Check(!std::filesystem::exists(game_dir / L"ufr_runtime.dll"), "ufr_runtime.dll removida");
        Check(!std::filesystem::exists(game_dir / L"_UFR_Backup"), "_UFR_Backup removida");
    }
    std::filesystem::remove_all(game_dir, ec);

    std::printf("\n%d verificações, %d falha(s) em %llu ms.\n", g_checks, g_failures,
                static_cast<unsigned long long>(GetTickCount64() - t0));
    return g_failures == 0 ? 0 : 1;
}
