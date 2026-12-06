// AVX2: operações inteiras de 256 bits, permutações, broadcasts, inserção/extração, máscaras e gathers.
// Semântica "in-lane" (por bloco de 128 bits) respeitada onde o ISA define assim.
#include "emulation/EmuContext.hpp"
#include "emulation/SimdFastPaths.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <type_traits>

namespace ufr::emu {
namespace {

// ---- saturação ------------------------------------------------------------------------------
int16_t SatS16(int v) { return static_cast<int16_t>(std::clamp(v, -32768, 32767)); }

// ---- mapas elemento a elemento --------------------------------------------------------------
template <class T, class F>
Vec256 Map2(const Vec256& a, const Vec256& b, int bytes, F f) {
    Vec256 r = Vec256::Zero();
    const int n = bytes / static_cast<int>(sizeof(T));
    for (int i = 0; i < n; ++i) r.Set<T>(i, static_cast<T>(f(a.Get<T>(i), b.Get<T>(i))));
    return r;
}

template <class T, class F>
Vec256 Map1(const Vec256& a, int bytes, F f) {
    Vec256 r = Vec256::Zero();
    const int n = bytes / static_cast<int>(sizeof(T));
    for (int i = 0; i < n; ++i) r.Set<T>(i, static_cast<T>(f(a.Get<T>(i))));
    return r;
}

// ---- shifts ---------------------------------------------------------------------------------
template <class U>
Vec256 ShiftLeft(const Vec256& a, uint64_t count, int bytes) {
    if (count >= sizeof(U) * 8) return Vec256::Zero();
    return Map1<U>(a, bytes, [count](U x) { return static_cast<U>(x << count); });
}
template <class U>
Vec256 ShiftRightLogical(const Vec256& a, uint64_t count, int bytes) {
    if (count >= sizeof(U) * 8) return Vec256::Zero();
    return Map1<U>(a, bytes, [count](U x) { return static_cast<U>(x >> count); });
}
template <class S>
Vec256 ShiftRightArith(const Vec256& a, uint64_t count, int bytes) {
    const uint64_t c = std::min<uint64_t>(count, sizeof(S) * 8 - 1);
    return Map1<S>(a, bytes, [c](S x) { return static_cast<S>(x >> c); });
}

template <class U, int Kind>  // 0 = SLL, 1 = SRL, 2 = SRA
Vec256 ShiftVariable(const Vec256& a, const Vec256& counts, int bytes) {
    using S = std::make_signed_t<U>;
    constexpr uint64_t bits = sizeof(U) * 8;
    return Map2<U>(a, counts, bytes, [](U x, U cnt) -> U {
        const uint64_t c = static_cast<uint64_t>(cnt);
        if (Kind == 0) return c >= bits ? U(0) : static_cast<U>(x << c);
        if (Kind == 1) return c >= bits ? U(0) : static_cast<U>(x >> c);
        return static_cast<U>(static_cast<S>(x) >> std::min<uint64_t>(c, bits - 1));
    });
}

template <class T, class F>
Vec256 Horizontal(const Vec256& a, const Vec256& b, int vl, F f) {
    Vec256 r = Vec256::Zero();
    constexpr int n = 16 / sizeof(T);
    constexpr int half = n / 2;
    for (int lane = 0; lane < vl / 16; ++lane) {
        const int o = lane * n;
        for (int i = 0; i < half; ++i) {
            r.Set<T>(o + i, static_cast<T>(f(a.Get<T>(o + 2 * i), a.Get<T>(o + 2 * i + 1))));
            r.Set<T>(o + half + i, static_cast<T>(f(b.Get<T>(o + 2 * i), b.Get<T>(o + 2 * i + 1))));
        }
    }
    return r;
}

template <class T>
Vec256 Broadcast(const Vec256& src, int vl) {
    Vec256 r = Vec256::Zero();
    const T v = src.Get<T>(0);
    for (int i = 0; i < vl / static_cast<int>(sizeof(T)); ++i) r.Set<T>(i, v);
    return r;
}

template <class S, class D>
Vec256 Extend(const Vec256& src, int vl) {
    Vec256 r = Vec256::Zero();
    for (int i = 0; i < vl / static_cast<int>(sizeof(D)); ++i) r.Set<D>(i, static_cast<D>(src.Get<S>(i)));
    return r;
}

bool MsbSet(const Vec256& v, int index, int esz) { return (v.b[index * esz + esz - 1] & 0x80) != 0; }

int RegBytes(ZydisRegister r) { return ZydisRegisterGetClass(r) == ZYDIS_REGCLASS_YMM ? 32 : 16; }

// ---- padrões de leitura/escrita -------------------------------------------------------------
template <void (*Fn)(const Vec256&, const Vec256&, Vec256&, int)>
bool BinSimd(EmuContext& c) {
    Vec256 a, b;
    if (!c.Read(1, a) || !c.Read(2, b)) return true;
    Vec256 out;
    Fn(a, b, out, c.VL());
    c.Write(0, out);
    return true;
}

template <void (*Fn)(const Vec256&, Vec256&, int)>
bool UnSimd(EmuContext& c) {
    Vec256 a;
    if (!c.Read(1, a)) return true;
    Vec256 out;
    Fn(a, out, c.VL());
    c.Write(0, out);
    return true;
}

template <void (*Fn)(const Vec256&, const Vec256&, const Vec256&, Vec256&, int)>
bool TernSimd(EmuContext& c) {
    Vec256 a, b, m;
    if (!c.Read(1, a) || !c.Read(2, b) || !c.Read(3, m)) return true;
    Vec256 out;
    Fn(a, b, m, out, c.VL());
    c.Write(0, out);
    return true;
}

uint64_t ShiftCount(EmuContext& c) {
    if (c.IsImm(2)) return c.Imm8(2);
    Vec256 cnt;
    if (!c.Read(2, cnt)) return 0;
    return cnt.Get<uint64_t>(0);
}

template <class U, int Kind>
bool ShiftUniform(EmuContext& c) {
    Vec256 a;
    if (!c.Read(1, a)) return true;
    const uint64_t count = ShiftCount(c);
    if (c.status != EmuStatus::Ok) return true;
    using S = std::make_signed_t<U>;
    if (Kind == 0) c.Write(0, ShiftLeft<U>(a, count, c.VL()));
    else if (Kind == 1) c.Write(0, ShiftRightLogical<U>(a, count, c.VL()));
    else c.Write(0, ShiftRightArith<S>(a, count, c.VL()));
    return true;
}

template <class U, int Kind>
bool ShiftVar(EmuContext& c) {
    Vec256 a, cnt;
    if (!c.Read(1, a) || !c.Read(2, cnt)) return true;
    c.Write(0, ShiftVariable<U, Kind>(a, cnt, c.VL()));
    return true;
}

template <class S, class D>
bool ExtendOp(EmuContext& c) {
    Vec256 src;
    if (!c.Read(1, src)) return true;
    c.Write(0, Extend<S, D>(src, c.VL()));
    return true;
}

template <class T>
bool BroadcastOp(EmuContext& c) {
    Vec256 src;
    if (!c.Read(1, src)) return true;
    c.Write(0, Broadcast<T>(src, c.VL()));
    return true;
}

bool MaskMove(EmuContext& c, int esz) {
    const int vl = c.VL();
    const int n = vl / esz;
    Vec256 mask;
    if (!c.Read(1, mask)) return true;
    if (c.IsMem(0)) {  // store: VPMASKMOVD m, mask, src
        Vec256 src;
        if (!c.Read(2, src)) return true;
        const uint64_t addr = c.Address(0);
        for (int i = 0; i < n; ++i)
            if (MsbSet(mask, i, esz) && !c.WriteMem(addr + static_cast<uint64_t>(i) * esz, src.b + i * esz, esz)) return true;
        return true;
    }
    // load: VPMASKMOVD reg, mask, m — elementos não selecionados viram zero e não são acessados.
    Vec256 r = Vec256::Zero();
    const uint64_t addr = c.Address(2);
    for (int i = 0; i < n; ++i)
        if (MsbSet(mask, i, esz) && !c.ReadMem(addr + static_cast<uint64_t>(i) * esz, r.b + i * esz, esz)) return true;
    c.Write(0, r);
    return true;
}

bool Gather(EmuContext& c, int indexSize, int dataSize) {
    if (c.OpCount() < 3 || !c.IsReg(0) || !c.IsMem(1) || !c.IsReg(2)) return false;
    const auto& mem = c.Op(1).mem;
    const ZydisRegister dst_reg = c.Op(0).reg.value;
    const ZydisRegister mask_reg = c.Op(2).reg.value;
    const int dst_bytes = RegBytes(dst_reg);
    const int idx_bytes = RegBytes(mem.index);
    const int n = std::min(dst_bytes / dataSize, idx_bytes / indexSize);

    const Vec256 index = c.VecReg(mem.index);
    const Vec256 mask = c.VecReg(mask_reg);
    Vec256 dst = c.VecReg(dst_reg);
    const uint64_t base = c.VsibBase(1);
    const uint64_t scale = mem.scale ? mem.scale : 1;

    Vec256 out = Vec256::Zero();
    for (int i = 0; i < n; ++i) {
        std::memcpy(out.b + i * dataSize, dst.b + i * dataSize, dataSize);
        if (!MsbSet(mask, i, dataSize)) continue;
        const int64_t idx = indexSize == 4 ? static_cast<int64_t>(index.Get<int32_t>(i)) : index.Get<int64_t>(i);
        uint64_t addr = base + static_cast<uint64_t>(idx) * scale;
        if (c.Ins().address_width == 32) addr &= 0xFFFFFFFFull;
        if (!c.ReadMem(addr, out.b + i * dataSize, dataSize)) return true;
    }
    c.SetVecReg(dst_reg, out);              // elementos além de n e bits acima de VL zerados
    c.SetVecReg(mask_reg, Vec256::Zero());  // máscara é zerada ao concluir
    return true;
}

}  // namespace

bool HandleAvx2(EmuContext& c) {
    const int vl = c.VL();
    switch (c.Mnemonic()) {
        // ---------------- aritmética inteira ----------------
        case ZYDIS_MNEMONIC_VPADDB: return BinSimd<SimdAddI8>(c);
        case ZYDIS_MNEMONIC_VPADDW: return BinSimd<SimdAddI16>(c);
        case ZYDIS_MNEMONIC_VPADDD: return BinSimd<SimdAddI32>(c);
        case ZYDIS_MNEMONIC_VPADDQ: return BinSimd<SimdAddI64>(c);
        case ZYDIS_MNEMONIC_VPSUBB: return BinSimd<SimdSubI8>(c);
        case ZYDIS_MNEMONIC_VPSUBW: return BinSimd<SimdSubI16>(c);
        case ZYDIS_MNEMONIC_VPSUBD: return BinSimd<SimdSubI32>(c);
        case ZYDIS_MNEMONIC_VPSUBQ: return BinSimd<SimdSubI64>(c);
        case ZYDIS_MNEMONIC_VPADDSB: return BinSimd<SimdAddSatS8>(c);
        case ZYDIS_MNEMONIC_VPADDSW: return BinSimd<SimdAddSatS16>(c);
        case ZYDIS_MNEMONIC_VPADDUSB: return BinSimd<SimdAddSatU8>(c);
        case ZYDIS_MNEMONIC_VPADDUSW: return BinSimd<SimdAddSatU16>(c);
        case ZYDIS_MNEMONIC_VPSUBSB: return BinSimd<SimdSubSatS8>(c);
        case ZYDIS_MNEMONIC_VPSUBSW: return BinSimd<SimdSubSatS16>(c);
        case ZYDIS_MNEMONIC_VPSUBUSB: return BinSimd<SimdSubSatU8>(c);
        case ZYDIS_MNEMONIC_VPSUBUSW: return BinSimd<SimdSubSatU16>(c);
        case ZYDIS_MNEMONIC_VPMULLW: return BinSimd<SimdMulLoI16>(c);
        case ZYDIS_MNEMONIC_VPMULLD: return BinSimd<SimdMulLoI32>(c);
        case ZYDIS_MNEMONIC_VPMULHW: return BinSimd<SimdMulHiS16>(c);
        case ZYDIS_MNEMONIC_VPMULHUW: return BinSimd<SimdMulHiU16>(c);
        case ZYDIS_MNEMONIC_VPMULHRSW: return BinSimd<SimdMulHrsI16>(c);
        case ZYDIS_MNEMONIC_VPMULUDQ: return BinSimd<SimdMulUDQ>(c);
        case ZYDIS_MNEMONIC_VPMULDQ: return BinSimd<SimdMulDQ>(c);
        case ZYDIS_MNEMONIC_VPAVGB: return BinSimd<SimdAvgU8>(c);
        case ZYDIS_MNEMONIC_VPAVGW: return BinSimd<SimdAvgU16>(c);
        case ZYDIS_MNEMONIC_VPMINSB: return BinSimd<SimdMinS8>(c);
        case ZYDIS_MNEMONIC_VPMINSW: return BinSimd<SimdMinS16>(c);
        case ZYDIS_MNEMONIC_VPMINSD: return BinSimd<SimdMinS32>(c);
        case ZYDIS_MNEMONIC_VPMINUB: return BinSimd<SimdMinU8>(c);
        case ZYDIS_MNEMONIC_VPMINUW: return BinSimd<SimdMinU16>(c);
        case ZYDIS_MNEMONIC_VPMINUD: return BinSimd<SimdMinU32>(c);
        case ZYDIS_MNEMONIC_VPMAXSB: return BinSimd<SimdMaxS8>(c);
        case ZYDIS_MNEMONIC_VPMAXSW: return BinSimd<SimdMaxS16>(c);
        case ZYDIS_MNEMONIC_VPMAXSD: return BinSimd<SimdMaxS32>(c);
        case ZYDIS_MNEMONIC_VPMAXUB: return BinSimd<SimdMaxU8>(c);
        case ZYDIS_MNEMONIC_VPMAXUW: return BinSimd<SimdMaxU16>(c);
        case ZYDIS_MNEMONIC_VPMAXUD: return BinSimd<SimdMaxU32>(c);
        case ZYDIS_MNEMONIC_VPABSB: return UnSimd<SimdAbsI8>(c);
        case ZYDIS_MNEMONIC_VPABSW: return UnSimd<SimdAbsI16>(c);
        case ZYDIS_MNEMONIC_VPABSD: return UnSimd<SimdAbsI32>(c);
        case ZYDIS_MNEMONIC_VPSIGNB: return BinSimd<SimdSignI8>(c);
        case ZYDIS_MNEMONIC_VPSIGNW: return BinSimd<SimdSignI16>(c);
        case ZYDIS_MNEMONIC_VPSIGND: return BinSimd<SimdSignI32>(c);

        case ZYDIS_MNEMONIC_VPMADDWD: return BinSimd<SimdMaddWD>(c);
        case ZYDIS_MNEMONIC_VPMADDUBSW: return BinSimd<SimdMaddUbsw>(c);
        case ZYDIS_MNEMONIC_VPSADBW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            Vec256 r = Vec256::Zero();
            for (int q = 0; q < vl / 8; ++q) {
                uint64_t sum = 0;
                for (int k = 0; k < 8; ++k) sum += static_cast<uint64_t>(std::abs(int(a.b[q * 8 + k]) - int(b.b[q * 8 + k])));
                r.Set<uint64_t>(q, sum);
            }
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VMPSADBW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            const uint8_t imm = c.Imm8(3);
            Vec256 r = Vec256::Zero();
            for (int lane = 0; lane < vl / 16; ++lane) {
                const int sel = (imm >> (3 * lane)) & 7;
                const int blk_b = (sel & 3) * 4, blk_a = ((sel >> 2) & 1) * 4;
                for (int j = 0; j < 8; ++j) {
                    int sum = 0;
                    for (int k = 0; k < 4; ++k) sum += std::abs(int(a.b[lane * 16 + blk_a + j + k]) - int(b.b[lane * 16 + blk_b + k]));
                    r.Set<uint16_t>(lane * 8 + j, static_cast<uint16_t>(sum));
                }
            }
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPHADDW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<uint16_t>(a, b, vl, [](uint16_t x, uint16_t y) { return x + y; }));
            return true;
        }
        case ZYDIS_MNEMONIC_VPHADDD: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<uint32_t>(a, b, vl, [](uint32_t x, uint32_t y) { return x + y; }));
            return true;
        }
        case ZYDIS_MNEMONIC_VPHADDSW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<int16_t>(a, b, vl, [](int16_t x, int16_t y) { return SatS16(x + y); }));
            return true;
        }
        case ZYDIS_MNEMONIC_VPHSUBW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<uint16_t>(a, b, vl, [](uint16_t x, uint16_t y) { return x - y; }));
            return true;
        }
        case ZYDIS_MNEMONIC_VPHSUBD: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<uint32_t>(a, b, vl, [](uint32_t x, uint32_t y) { return x - y; }));
            return true;
        }
        case ZYDIS_MNEMONIC_VPHSUBSW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            c.Write(0, Horizontal<int16_t>(a, b, vl, [](int16_t x, int16_t y) { return SatS16(x - y); }));
            return true;
        }

        // ---------------- lógica e comparação ----------------
        case ZYDIS_MNEMONIC_VPAND: return BinSimd<SimdAnd>(c);
        case ZYDIS_MNEMONIC_VPANDN: return BinSimd<SimdAndNot>(c);
        case ZYDIS_MNEMONIC_VPOR: return BinSimd<SimdOr>(c);
        case ZYDIS_MNEMONIC_VPXOR: return BinSimd<SimdXor>(c);
        case ZYDIS_MNEMONIC_VPCMPEQB: return BinSimd<SimdCmpEqI8>(c);
        case ZYDIS_MNEMONIC_VPCMPEQW: return BinSimd<SimdCmpEqI16>(c);
        case ZYDIS_MNEMONIC_VPCMPEQD: return BinSimd<SimdCmpEqI32>(c);
        case ZYDIS_MNEMONIC_VPCMPEQQ: return BinSimd<SimdCmpEqI64>(c);
        case ZYDIS_MNEMONIC_VPCMPGTB: return BinSimd<SimdCmpGtI8>(c);
        case ZYDIS_MNEMONIC_VPCMPGTW: return BinSimd<SimdCmpGtI16>(c);
        case ZYDIS_MNEMONIC_VPCMPGTD: return BinSimd<SimdCmpGtI32>(c);
        case ZYDIS_MNEMONIC_VPCMPGTQ: return BinSimd<SimdCmpGtI64>(c);

        // ---------------- shifts ----------------
        case ZYDIS_MNEMONIC_VPSLLW: return ShiftUniform<uint16_t, 0>(c);
        case ZYDIS_MNEMONIC_VPSLLD: return ShiftUniform<uint32_t, 0>(c);
        case ZYDIS_MNEMONIC_VPSLLQ: return ShiftUniform<uint64_t, 0>(c);
        case ZYDIS_MNEMONIC_VPSRLW: return ShiftUniform<uint16_t, 1>(c);
        case ZYDIS_MNEMONIC_VPSRLD: return ShiftUniform<uint32_t, 1>(c);
        case ZYDIS_MNEMONIC_VPSRLQ: return ShiftUniform<uint64_t, 1>(c);
        case ZYDIS_MNEMONIC_VPSRAW: return ShiftUniform<uint16_t, 2>(c);
        case ZYDIS_MNEMONIC_VPSRAD: return ShiftUniform<uint32_t, 2>(c);
        case ZYDIS_MNEMONIC_VPSLLVD: return ShiftVar<uint32_t, 0>(c);
        case ZYDIS_MNEMONIC_VPSLLVQ: return ShiftVar<uint64_t, 0>(c);
        case ZYDIS_MNEMONIC_VPSRLVD: return ShiftVar<uint32_t, 1>(c);
        case ZYDIS_MNEMONIC_VPSRLVQ: return ShiftVar<uint64_t, 1>(c);
        case ZYDIS_MNEMONIC_VPSRAVD: return ShiftVar<uint32_t, 2>(c);
        case ZYDIS_MNEMONIC_VPSLLDQ:
        case ZYDIS_MNEMONIC_VPSRLDQ: {
            Vec256 a;
            if (!c.Read(1, a)) return true;
            const int n = std::min<int>(c.Imm8(2), 16);
            const bool left = c.Mnemonic() == ZYDIS_MNEMONIC_VPSLLDQ;
            Vec256 r = Vec256::Zero();
            for (int lane = 0; lane < vl / 16; ++lane)
                for (int i = 0; i < 16; ++i) {
                    const int src = left ? i - n : i + n;
                    r.b[lane * 16 + i] = (src >= 0 && src < 16) ? a.b[lane * 16 + src] : 0;
                }
            c.Write(0, r);
            return true;
        }

        // ---------------- unpack / pack ----------------
        case ZYDIS_MNEMONIC_VPUNPCKLBW: return BinSimd<SimdUnpackLoBW>(c);
        case ZYDIS_MNEMONIC_VPUNPCKLWD: return BinSimd<SimdUnpackLoWD>(c);
        case ZYDIS_MNEMONIC_VPUNPCKLDQ: return BinSimd<SimdUnpackLoDQ>(c);
        case ZYDIS_MNEMONIC_VPUNPCKLQDQ: return BinSimd<SimdUnpackLoQDQ>(c);
        case ZYDIS_MNEMONIC_VPUNPCKHBW: return BinSimd<SimdUnpackHiBW>(c);
        case ZYDIS_MNEMONIC_VPUNPCKHWD: return BinSimd<SimdUnpackHiWD>(c);
        case ZYDIS_MNEMONIC_VPUNPCKHDQ: return BinSimd<SimdUnpackHiDQ>(c);
        case ZYDIS_MNEMONIC_VPUNPCKHQDQ: return BinSimd<SimdUnpackHiQDQ>(c);
        case ZYDIS_MNEMONIC_VPACKSSWB: return BinSimd<SimdPackSSWB>(c);
        case ZYDIS_MNEMONIC_VPACKSSDW: return BinSimd<SimdPackSSDW>(c);
        case ZYDIS_MNEMONIC_VPACKUSWB: return BinSimd<SimdPackUSWB>(c);
        case ZYDIS_MNEMONIC_VPACKUSDW: return BinSimd<SimdPackUSDW>(c);

        // ---------------- shuffles / alinhamento / blends ----------------
        case ZYDIS_MNEMONIC_VPSHUFB: return BinSimd<SimdShuffleB>(c);
        case ZYDIS_MNEMONIC_VPSHUFD: {
            Vec256 a;
            if (!c.Read(1, a)) return true;
            const uint8_t imm = c.Imm8(2);
            Vec256 r = Vec256::Zero();
            for (int lane = 0; lane < vl / 16; ++lane)
                for (int i = 0; i < 4; ++i) r.Set<uint32_t>(lane * 4 + i, a.Get<uint32_t>(lane * 4 + ((imm >> (2 * i)) & 3)));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPSHUFHW:
        case ZYDIS_MNEMONIC_VPSHUFLW: {
            Vec256 a;
            if (!c.Read(1, a)) return true;
            const uint8_t imm = c.Imm8(2);
            const int off = c.Mnemonic() == ZYDIS_MNEMONIC_VPSHUFHW ? 4 : 0;
            Vec256 r = a;
            if (vl == 16) std::memset(r.b + 16, 0, 16);
            for (int lane = 0; lane < vl / 16; ++lane)
                for (int i = 0; i < 4; ++i)
                    r.Set<uint16_t>(lane * 8 + off + i, a.Get<uint16_t>(lane * 8 + off + ((imm >> (2 * i)) & 3)));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPALIGNR: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            const int imm = c.Imm8(3);
            Vec256 r = Vec256::Zero();
            for (int lane = 0; lane < vl / 16; ++lane) {
                uint8_t tmp[32];
                std::memcpy(tmp, b.b + lane * 16, 16);       // parte baixa: src2
                std::memcpy(tmp + 16, a.b + lane * 16, 16);  // parte alta: src1
                for (int i = 0; i < 16; ++i) r.b[lane * 16 + i] = (imm + i < 32) ? tmp[imm + i] : 0;
            }
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPBLENDW: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            const uint8_t imm = c.Imm8(3);
            Vec256 r = Vec256::Zero();
            for (int i = 0; i < vl / 2; ++i) r.Set<uint16_t>(i, ((imm >> (i % 8)) & 1) ? b.Get<uint16_t>(i) : a.Get<uint16_t>(i));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPBLENDD: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            const uint8_t imm = c.Imm8(3);
            Vec256 r = Vec256::Zero();
            for (int i = 0; i < vl / 4; ++i) r.Set<uint32_t>(i, ((imm >> i) & 1) ? b.Get<uint32_t>(i) : a.Get<uint32_t>(i));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPBLENDVB: return TernSimd<SimdBlendVB>(c);

        // ---------------- permutações entre lanes ----------------
        case ZYDIS_MNEMONIC_VPERMD:
        case ZYDIS_MNEMONIC_VPERMPS: {
            Vec256 idx, src;
            if (!c.Read(1, idx) || !c.Read(2, src)) return true;
            Vec256 r = Vec256::Zero();
            for (int i = 0; i < 8; ++i) r.Set<uint32_t>(i, src.Get<uint32_t>(idx.Get<uint32_t>(i) & 7));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPERMQ:
        case ZYDIS_MNEMONIC_VPERMPD: {
            Vec256 src;
            if (!c.Read(1, src)) return true;
            const uint8_t imm = c.Imm8(2);
            Vec256 r = Vec256::Zero();
            for (int i = 0; i < 4; ++i) r.Set<uint64_t>(i, src.Get<uint64_t>((imm >> (2 * i)) & 3));
            c.Write(0, r);
            return true;
        }
        case ZYDIS_MNEMONIC_VPERM2I128: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            const uint8_t imm = c.Imm8(3);
            Vec256 r = Vec256::Zero();
            for (int half = 0; half < 2; ++half) {
                const int ctl = (imm >> (half * 4)) & 0xF;
                if (ctl & 8) continue;  // zera a lane
                const Vec256& src = (ctl & 2) ? b : a;
                std::memcpy(r.b + half * 16, src.b + (ctl & 1) * 16, 16);
            }
            c.Write(0, r);
            return true;
        }

        // ---------------- broadcasts / insert / extract ----------------
        case ZYDIS_MNEMONIC_VBROADCASTSS:
        case ZYDIS_MNEMONIC_VPBROADCASTD: return BroadcastOp<uint32_t>(c);
        case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTQ: return BroadcastOp<uint64_t>(c);
        case ZYDIS_MNEMONIC_VPBROADCASTB: return BroadcastOp<uint8_t>(c);
        case ZYDIS_MNEMONIC_VPBROADCASTW: return BroadcastOp<uint16_t>(c);
        case ZYDIS_MNEMONIC_VBROADCASTI128: {
            Vec256 src;
            if (!c.Read(1, src)) return true;
            std::memcpy(src.b + 16, src.b, 16);
            c.Write(0, src);
            return true;
        }
        case ZYDIS_MNEMONIC_VINSERTI128: {
            Vec256 a, b;
            if (!c.Read(1, a) || !c.Read(2, b)) return true;
            std::memcpy(a.b + (c.Imm8(3) & 1) * 16, b.b, 16);
            c.Write(0, a);
            return true;
        }
        case ZYDIS_MNEMONIC_VEXTRACTI128: {
            Vec256 src;
            if (!c.Read(1, src)) return true;
            Vec256 r = Vec256::Zero();
            std::memcpy(r.b, src.b + (c.Imm8(2) & 1) * 16, 16);
            c.Write(0, r);
            return true;
        }

        // ---------------- movimentação ----------------
        case ZYDIS_MNEMONIC_VPMOVMSKB: {
            Vec256 src;
            if (!c.Read(1, src)) return true;
            c.SetGpr(c.Op(0).reg.value, SimdMoveMaskB(src, vl));
            return true;
        }
        case ZYDIS_MNEMONIC_VMOVNTDQA: {
            Vec256 src;
            if (!c.Read(1, src)) return true;
            c.Write(0, src);
            return true;
        }
        case ZYDIS_MNEMONIC_VPMOVSXBW: return ExtendOp<int8_t, int16_t>(c);
        case ZYDIS_MNEMONIC_VPMOVSXBD: return ExtendOp<int8_t, int32_t>(c);
        case ZYDIS_MNEMONIC_VPMOVSXBQ: return ExtendOp<int8_t, int64_t>(c);
        case ZYDIS_MNEMONIC_VPMOVSXWD: return ExtendOp<int16_t, int32_t>(c);
        case ZYDIS_MNEMONIC_VPMOVSXWQ: return ExtendOp<int16_t, int64_t>(c);
        case ZYDIS_MNEMONIC_VPMOVSXDQ: return ExtendOp<int32_t, int64_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXBW: return ExtendOp<uint8_t, uint16_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXBD: return ExtendOp<uint8_t, uint32_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXBQ: return ExtendOp<uint8_t, uint64_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXWD: return ExtendOp<uint16_t, uint32_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXWQ: return ExtendOp<uint16_t, uint64_t>(c);
        case ZYDIS_MNEMONIC_VPMOVZXDQ: return ExtendOp<uint32_t, uint64_t>(c);
        case ZYDIS_MNEMONIC_VPMASKMOVD: return MaskMove(c, 4);
        case ZYDIS_MNEMONIC_VPMASKMOVQ: return MaskMove(c, 8);

        // ---------------- gathers ----------------
        case ZYDIS_MNEMONIC_VPGATHERDD:
        case ZYDIS_MNEMONIC_VGATHERDPS: return Gather(c, 4, 4);
        case ZYDIS_MNEMONIC_VPGATHERDQ:
        case ZYDIS_MNEMONIC_VGATHERDPD: return Gather(c, 4, 8);
        case ZYDIS_MNEMONIC_VPGATHERQD:
        case ZYDIS_MNEMONIC_VGATHERQPS: return Gather(c, 8, 4);
        case ZYDIS_MNEMONIC_VPGATHERQQ:
        case ZYDIS_MNEMONIC_VGATHERQPD: return Gather(c, 8, 8);

        default: return false;
    }
}

}  // namespace ufr::emu
