// BMI1, BMI2, LZCNT, TZCNT, POPCNT, MOVBE, and CPUID/XGETBV emulation handlers.
#include "emulation/CpuidSpoof.hpp"
#include "emulation/EmuContext.hpp"

#include <cstdint>
#include <cstring>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace ufr::emu {
namespace {

void HostCpuid(uint32_t leaf, uint32_t subleaf, uint32_t out[4]) {
#if defined(_MSC_VER)
    int tmp[4] = {};
    __cpuidex(tmp, static_cast<int>(leaf), static_cast<int>(subleaf));
    std::memcpy(out, tmp, sizeof(tmp));
#else
    __asm__ volatile("cpuid"
                     : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
                     : "a"(leaf), "c"(subleaf));
#endif
}

uint64_t HostXgetbv(uint32_t xcr) {
#if defined(_MSC_VER)
    return _xgetbv(xcr);
#else
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(xcr));
    return (static_cast<uint64_t>(hi) << 32) | lo;
#endif
}

uint64_t WidthMask(int bits) {
    if (bits >= 64) return ~0ull;
    return (1ull << bits) - 1ull;
}

bool SignBit(uint64_t val, int bits) {
    return ((val >> (bits - 1)) & 1ull) != 0;
}

uint16_t Bswap16(uint16_t v) {
#if defined(_MSC_VER)
    return _byteswap_ushort(v);
#else
    return __builtin_bswap16(v);
#endif
}

uint32_t Bswap32(uint32_t v) {
#if defined(_MSC_VER)
    return _byteswap_ulong(v);
#else
    return __builtin_bswap32(v);
#endif
}

uint64_t Bswap64(uint64_t v) {
#if defined(_MSC_VER)
    return _byteswap_uint64(v);
#else
    return __builtin_bswap64(v);
#endif
}

int Clz64(uint64_t v) {
#if defined(_MSC_VER)
    unsigned long idx = 0;
    return _BitScanReverse64(&idx, v) ? static_cast<int>(63 - idx) : 64;
#else
    return v ? __builtin_clzll(v) : 64;
#endif
}

int Ctz64(uint64_t v) {
#if defined(_MSC_VER)
    unsigned long idx = 0;
    return _BitScanForward64(&idx, v) ? static_cast<int>(idx) : 64;
#else
    return v ? __builtin_ctzll(v) : 64;
#endif
}

int Popcnt64(uint64_t v) {
#if defined(_MSC_VER)
    return static_cast<int>(__popcnt64(v));
#else
    return __builtin_popcountll(v);
#endif
}

void UpdateZfSfCfOf(EmuContext& c, uint64_t res, int bits, bool cf, bool of) {
    uint32_t setBits = 0;
    if ((res & WidthMask(bits)) == 0) setBits |= EmuContext::kFlagZF;
    if (SignBit(res, bits)) setBits |= EmuContext::kFlagSF;
    if (cf) setBits |= EmuContext::kFlagCF;
    if (of) setBits |= EmuContext::kFlagOF;
    c.UpdateFlags(EmuContext::kFlagZF | EmuContext::kFlagSF | EmuContext::kFlagCF | EmuContext::kFlagOF, setBits);
}

}  // namespace

void ComputeSpoofedCpuid(uint32_t leaf, uint32_t subleaf, uint32_t enabledGroups, uint32_t regs[4]) {
    HostCpuid(leaf, subleaf, regs);

    if (leaf == 0u) {
        if ((enabledGroups & (kGroupAVX2 | kGroupBMI1 | kGroupBMI2)) && regs[0] < 7u) {
            regs[0] = 7u;
        }
    } else if (leaf == 1u) {
        if (enabledGroups & kGroupFMA) regs[2] |= (1u << 12);    // FMA3
        if (enabledGroups & kGroupMOVBE) regs[2] |= (1u << 22);  // MOVBE
        if (enabledGroups & kGroupF16C) regs[2] |= (1u << 29);   // F16C
        if (enabledGroups & (kGroupAVX2 | kGroupF16C | kGroupFMA)) {
            regs[2] |= (1u << 27) | (1u << 28);  // OSXSAVE + AVX1 visibility
        }
    } else if (leaf == 7u && subleaf == 0u) {
        if (enabledGroups & kGroupBMI1) regs[1] |= (1u << 3);  // BMI1
        if (enabledGroups & kGroupAVX2) regs[1] |= (1u << 5);  // AVX2
        if (enabledGroups & kGroupBMI2) regs[1] |= (1u << 8);  // BMI2
    } else if (leaf == 0x80000001u) {
        if (enabledGroups & kGroupLZCNT) regs[2] |= (1u << 5);  // ABM / LZCNT
    }
}

uint64_t ComputeSpoofedXcr0(uint32_t enabledGroups) {
    uint32_t leaf1[4] = {};
    HostCpuid(1u, 0u, leaf1);
    uint64_t xcr0 = (leaf1[2] & (1u << 27)) ? HostXgetbv(0u) : 0ull;
    if (enabledGroups & (kGroupAVX2 | kGroupF16C | kGroupFMA)) {
        xcr0 |= 0x6ull;  // XMM + YMM state bits (never set AVX-512 bits 5..7)
    }
    return xcr0;
}

bool HandleSystem(EmuContext& c) {
    switch (c.Mnemonic()) {
        case ZYDIS_MNEMONIC_CPUID: {
            const uint32_t leaf = static_cast<uint32_t>(c.Gpr(ZYDIS_REGISTER_EAX));
            const uint32_t subleaf = static_cast<uint32_t>(c.Gpr(ZYDIS_REGISTER_ECX));
            uint32_t regs[4] = {};
            ComputeSpoofedCpuid(leaf, subleaf, c.State().enabledGroups, regs);
            c.SetGpr(ZYDIS_REGISTER_EAX, regs[0]);
            c.SetGpr(ZYDIS_REGISTER_EBX, regs[1]);
            c.SetGpr(ZYDIS_REGISTER_ECX, regs[2]);
            c.SetGpr(ZYDIS_REGISTER_EDX, regs[3]);
            return true;
        }
        case ZYDIS_MNEMONIC_XGETBV: {
            const uint32_t xcr = static_cast<uint32_t>(c.Gpr(ZYDIS_REGISTER_ECX));
            const uint64_t val = (xcr == 0u) ? ComputeSpoofedXcr0(c.State().enabledGroups) : HostXgetbv(xcr);
            c.SetGpr(ZYDIS_REGISTER_EAX, val & 0xFFFFFFFFull);
            c.SetGpr(ZYDIS_REGISTER_EDX, val >> 32);
            return true;
        }
        default: return false;
    }
}

bool HandleBmiAndMisc(EmuContext& c) {
    const int bits = c.Op(0).size;
    if (bits != 16 && bits != 32 && bits != 64) return false;
    const uint64_t mask = WidthMask(bits);

    switch (c.Mnemonic()) {
        // ---- BMI1 ----
        case ZYDIS_MNEMONIC_ANDN: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const uint64_t res = ((~s1) & s2) & mask;
            c.WriteIntOp(0, res);
            UpdateZfSfCfOf(c, res, bits, false, false);
            return true;
        }
        case ZYDIS_MNEMONIC_BEXTR: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const unsigned start = static_cast<unsigned>(s2 & 0xFFu);
            const unsigned len = static_cast<unsigned>((s2 >> 8) & 0xFFu);
            uint64_t res = 0;
            if (start < static_cast<unsigned>(bits) && len > 0u) {
                const uint64_t lmask = (len >= 64u) ? ~0ull : ((1ull << len) - 1ull);
                res = ((s1 & mask) >> start) & lmask;
            }
            c.WriteIntOp(0, res);
            c.UpdateFlags(EmuContext::kFlagZF | EmuContext::kFlagCF | EmuContext::kFlagOF,
                          (res == 0) ? EmuContext::kFlagZF : 0u);
            return true;
        }
        case ZYDIS_MNEMONIC_BLSI: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = ((0ull - s) & s) & mask;
            c.WriteIntOp(0, res);
            UpdateZfSfCfOf(c, res, bits, s != 0, false);
            return true;
        }
        case ZYDIS_MNEMONIC_BLSMSK: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = ((s - 1ull) ^ s) & mask;
            c.WriteIntOp(0, res);
            UpdateZfSfCfOf(c, res, bits, s == 0, false);
            return true;
        }
        case ZYDIS_MNEMONIC_BLSR: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = ((s - 1ull) & s) & mask;
            c.WriteIntOp(0, res);
            UpdateZfSfCfOf(c, res, bits, s == 0, false);
            return true;
        }
        case ZYDIS_MNEMONIC_TZCNT: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = (s == 0) ? static_cast<uint64_t>(bits) : static_cast<uint64_t>(Ctz64(s));
            c.WriteIntOp(0, res);
            uint32_t f = 0;
            if (s == 0) f |= EmuContext::kFlagCF;
            if (res == 0) f |= EmuContext::kFlagZF;
            c.UpdateFlags(EmuContext::kFlagCF | EmuContext::kFlagZF, f);
            return true;
        }

        // ---- BMI2 ----
        case ZYDIS_MNEMONIC_BZHI: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const unsigned idx = static_cast<unsigned>(s2 & 0xFFu);
            const bool cf = idx >= static_cast<unsigned>(bits);
            const uint64_t bmask = cf ? mask : ((idx == 0u) ? 0ull : ((1ull << idx) - 1ull));
            const uint64_t res = (s1 & bmask) & mask;
            c.WriteIntOp(0, res);
            UpdateZfSfCfOf(c, res, bits, cf, false);
            return true;
        }
        case ZYDIS_MNEMONIC_MULX: {
            if (bits != 32 && bits != 64) return false;
            uint64_t s2 = 0;
            if (!c.ReadIntOp(2, s2)) return true;
            uint64_t hi = 0, lo = 0;
            if (bits == 64) {
                const uint64_t s1 = c.Gpr(ZYDIS_REGISTER_RDX);
#if defined(_MSC_VER)
                lo = _umul128(s1, s2, &hi);
#else
                const unsigned __int128 prod = static_cast<unsigned __int128>(s1) * static_cast<unsigned __int128>(s2);
                lo = static_cast<uint64_t>(prod);
                hi = static_cast<uint64_t>(prod >> 64);
#endif
            } else {
                const uint64_t s1 = c.Gpr(ZYDIS_REGISTER_EDX) & 0xFFFFFFFFull;
                const uint64_t prod = s1 * (s2 & 0xFFFFFFFFull);
                lo = prod & 0xFFFFFFFFull;
                hi = prod >> 32;
            }
            // Intel SDM: write hi (op0) first, then lo (op1) so lo wins if op0 == op1.
            c.WriteIntOp(0, hi);
            c.WriteIntOp(1, lo);
            return true;
        }
        case ZYDIS_MNEMONIC_PDEP: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            uint64_t res = 0, bit = 1ull;
            for (uint64_t m = s2 & mask; m != 0; m &= m - 1ull) {
                if (s1 & bit) res |= (m & (0ull - m));
                bit <<= 1;
            }
            c.WriteIntOp(0, res & mask);
            return true;
        }
        case ZYDIS_MNEMONIC_PEXT: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            uint64_t res = 0, bit = 1ull;
            for (uint64_t m = s2 & mask; m != 0; m &= m - 1ull) {
                if (s1 & (m & (0ull - m))) res |= bit;
                bit <<= 1;
            }
            c.WriteIntOp(0, res & mask);
            return true;
        }
        case ZYDIS_MNEMONIC_RORX: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const unsigned cnt = static_cast<unsigned>(c.Imm8(2)) & static_cast<unsigned>(bits - 1);
            const uint64_t res = (cnt == 0u) ? s : (((s >> cnt) | (s << (bits - cnt))) & mask);
            c.WriteIntOp(0, res);
            return true;
        }
        case ZYDIS_MNEMONIC_SHLX: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const unsigned cnt = static_cast<unsigned>(s2) & static_cast<unsigned>(bits - 1);
            c.WriteIntOp(0, ((s1 & mask) << cnt) & mask);
            return true;
        }
        case ZYDIS_MNEMONIC_SHRX: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const unsigned cnt = static_cast<unsigned>(s2) & static_cast<unsigned>(bits - 1);
            c.WriteIntOp(0, (s1 & mask) >> cnt);
            return true;
        }
        case ZYDIS_MNEMONIC_SARX: {
            uint64_t s1 = 0, s2 = 0;
            if (!c.ReadIntOp(1, s1) || !c.ReadIntOp(2, s2)) return true;
            const unsigned cnt = static_cast<unsigned>(s2) & static_cast<unsigned>(bits - 1);
            uint64_t res = 0;
            if (bits == 64) {
                res = static_cast<uint64_t>(static_cast<int64_t>(s1) >> cnt);
            } else {
                res = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(s1) >> cnt));
            }
            c.WriteIntOp(0, res & mask);
            return true;
        }

        // ---- LZCNT / POPCNT / MOVBE ----
        case ZYDIS_MNEMONIC_LZCNT: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = (s == 0) ? static_cast<uint64_t>(bits) : static_cast<uint64_t>(Clz64(s) - (64 - bits));
            c.WriteIntOp(0, res);
            uint32_t f = 0;
            if (s == 0) f |= EmuContext::kFlagCF;
            if (res == 0) f |= EmuContext::kFlagZF;
            c.UpdateFlags(EmuContext::kFlagCF | EmuContext::kFlagZF, f);
            return true;
        }
        case ZYDIS_MNEMONIC_POPCNT: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            s &= mask;
            const uint64_t res = static_cast<uint64_t>(Popcnt64(s));
            c.WriteIntOp(0, res);
            c.UpdateFlags(EmuContext::kFlagCF | EmuContext::kFlagPF | EmuContext::kFlagAF |
                              EmuContext::kFlagZF | EmuContext::kFlagSF | EmuContext::kFlagOF,
                          (s == 0) ? EmuContext::kFlagZF : 0u);
            return true;
        }
        case ZYDIS_MNEMONIC_MOVBE: {
            uint64_t s = 0;
            if (!c.ReadIntOp(1, s)) return true;
            uint64_t res = 0;
            if (bits == 16) res = Bswap16(static_cast<uint16_t>(s));
            else if (bits == 32) res = Bswap32(static_cast<uint32_t>(s));
            else res = Bswap64(s);
            c.WriteIntOp(0, res);
            return true;
        }
        default: return false;
    }
}

}  // namespace ufr::emu
