#include "emulation/Fp16.hpp"

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace ufr::emu {

uint32_t HalfToFloatBits(uint16_t h) {
    const uint32_t sign = static_cast<uint32_t>(h & 0x8000u) << 16;
    const uint32_t exp = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x3FFu;

    if (exp == 0x1F) {  // Inf / NaN (NaN sempre sai quieto)
        if (mant == 0) return sign | 0x7F800000u;
        return sign | 0x7FC00000u | (mant << 13);
    }
    if (exp == 0) {
        if (mant == 0) return sign;  // ±0
        // Denormal half: normaliza.
        int e = -1;
        do {
            mant <<= 1;
            ++e;
        } while ((mant & 0x400u) == 0);
        mant &= 0x3FFu;
        return sign | (static_cast<uint32_t>(127 - 15 - e) << 23) | (mant << 13);
    }
    return sign | ((exp + (127 - 15)) << 23) | (mant << 13);
}

uint16_t FloatBitsToHalf(uint32_t f, int roundMode, bool daz) {
    const uint16_t sign = static_cast<uint16_t>((f >> 16) & 0x8000u);
    const bool negative = sign != 0;
    const uint32_t exp = (f >> 23) & 0xFFu;
    const uint32_t mant = f & 0x7FFFFFu;

    if (exp == 0xFF) {
        if (mant == 0) return sign | 0x7C00u;                                  // ±Inf
        return static_cast<uint16_t>(sign | 0x7E00u | (mant >> 13));           // NaN quieto, payload truncado
    }
    if (exp == 0 && (mant == 0 || daz)) return sign;  // ±0 (ou denormal com DAZ)

    // valor = sig * 2^e  (inteiro exato)
    uint32_t sig;
    int e;
    if (exp == 0) {
        sig = mant;
        e = -149;
    } else {
        sig = mant | 0x800000u;
        e = static_cast<int>(exp) - 150;
    }
#if defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanReverse(&idx, sig);
    const int msb = static_cast<int>(idx);
#else
    const int msb = 31 - __builtin_clz(sig);
#endif
    const int value_exp = msb + e;  // floor(log2(|valor|))

    // Expoente do LSB no destino: normal -> value_exp - 10; denormal fixo em -24.
    const int target_lsb = value_exp >= -14 ? value_exp - 10 : -24;
    const int shift = target_lsb - e;

    uint32_t hsig;
    if (shift <= 0) {
        hsig = sig << (-shift);  // exato (não ocorre na prática, float tem mais precisão)
    } else {
        uint32_t rem_hi = 0;      // indica se o resto é > metade, == metade, < metade
        bool rem_nonzero;
        if (shift >= 32) {
            hsig = 0;
            rem_nonzero = sig != 0;
            rem_hi = 0;  // resto < metade (shift > 32 implica sig < 2^shift-1)
            const bool exactly_half = (shift == 32) && sig == 0x80000000u;
            const bool above_half = (shift == 32) && sig > 0x80000000u;
            rem_hi = above_half ? 2u : exactly_half ? 1u : 0u;
        } else {
            hsig = sig >> shift;
            const uint32_t rem = sig & ((1u << shift) - 1u);
            const uint32_t half = 1u << (shift - 1);
            rem_nonzero = rem != 0;
            rem_hi = rem > half ? 2u : rem == half ? 1u : 0u;
        }
        bool round_up = false;
        switch (roundMode & 3) {
            case kRoundNearestEven: round_up = rem_hi == 2 || (rem_hi == 1 && (hsig & 1u)); break;
            case kRoundDown: round_up = rem_nonzero && negative; break;
            case kRoundUp: round_up = rem_nonzero && !negative; break;
            case kRoundTowardZero: round_up = false; break;
        }
        if (round_up) ++hsig;
    }

    int half_lsb = target_lsb;
    if (hsig >= 2048u) {  // arredondamento estourou a mantissa
        hsig >>= 1;
        ++half_lsb;
    }
    if (hsig == 0) return sign;
    if (hsig < 1024u) return static_cast<uint16_t>(sign | hsig);  // denormal

    const int hexp = half_lsb + 25;  // valor = hsig * 2^(hexp-25), hsig em [1024, 2047]
    if (hexp >= 31) {                // overflow
        switch (roundMode & 3) {
            case kRoundNearestEven: return sign | 0x7C00u;
            case kRoundTowardZero: return sign | 0x7BFFu;
            case kRoundUp: return negative ? static_cast<uint16_t>(0xFBFFu) : static_cast<uint16_t>(0x7C00u);
            case kRoundDown: return negative ? static_cast<uint16_t>(0xFC00u) : static_cast<uint16_t>(0x7BFFu);
        }
    }
    return static_cast<uint16_t>(sign | (static_cast<uint32_t>(hexp) << 10) | (hsig - 1024u));
}

}  // namespace ufr::emu
