// Sandy Bridge AVX1 + SSE4.2 dual-lane SIMD fast-paths + safe runtime dispatcher.
// Compiled with -march=sandybridge / /arch:AVX (VEX-encoded AVX1/SSE4.2; zero AVX2/FMA/BMI instructions).
#include "emulation/SimdFastPaths.hpp"
#include "emulation/Fp16.hpp"

#include <immintrin.h>

#include <cmath>
#include <cstring>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace ufr::emu {
namespace {

bool DetectHostAvx2Fma() {
    uint32_t r1[4] = {}, r7[4] = {};
#if defined(_MSC_VER)
    int t[4] = {};
    __cpuidex(t, 0, 0);
    if (t[0] < 7) return false;
    __cpuidex(t, 1, 0);
    std::memcpy(r1, t, sizeof(r1));
    if ((r1[2] & ((1u << 27) | (1u << 28) | (1u << 12))) != ((1u << 27) | (1u << 28) | (1u << 12))) return false;
    if ((_xgetbv(0) & 0x6ull) != 0x6ull) return false;
    __cpuidex(t, 7, 0);
    std::memcpy(r7, t, sizeof(r7));
    return (r7[1] & (1u << 5)) != 0;
#else
    uint32_t maxLeaf = 0, b = 0, c = 0, d = 0;
    __asm__ volatile("cpuid" : "=a"(maxLeaf), "=b"(b), "=c"(c), "=d"(d) : "a"(0), "c"(0));
    if (maxLeaf < 7u) return false;
    __asm__ volatile("cpuid" : "=a"(r1[0]), "=b"(r1[1]), "=c"(r1[2]), "=d"(r1[3]) : "a"(1), "c"(0));
    const uint32_t need1 = (1u << 27) | (1u << 28) | (1u << 12);
    if ((r1[2] & need1) != need1) return false;
    uint32_t xlo = 0, xhi = 0;
    __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
    if ((xlo & 0x6u) != 0x6u) return false;
    __asm__ volatile("cpuid" : "=a"(r7[0]), "=b"(r7[1]), "=c"(r7[2]), "=d"(r7[3]) : "a"(7), "c"(0));
    return (r7[1] & (1u << 5)) != 0;
#endif
}

template <class Op>
inline void DualLane128(const Vec256& a, const Vec256& b, Vec256& out, int vl, Op op) {
    const __m128i a0 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b));
    const __m128i b0 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b));
    _mm_store_si128(reinterpret_cast<__m128i*>(out.b), op(a0, b0));
    if (vl == 32) {
        const __m128i a1 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b + 16));
        const __m128i b1 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b + 16));
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), op(a1, b1));
    } else {
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), _mm_setzero_si128());
    }
}

template <class Op>
inline void DualLane128Unary(const Vec256& a, Vec256& out, int vl, Op op) {
    const __m128i a0 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b));
    _mm_store_si128(reinterpret_cast<__m128i*>(out.b), op(a0));
    if (vl == 32) {
        const __m128i a1 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b + 16));
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), op(a1));
    } else {
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), _mm_setzero_si128());
    }
}

template <class Op>
inline void DualLane128Ternary(const Vec256& a, const Vec256& b, const Vec256& c, Vec256& out, int vl, Op op) {
    const __m128i a0 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b));
    const __m128i b0 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b));
    const __m128i c0 = _mm_load_si128(reinterpret_cast<const __m128i*>(c.b));
    _mm_store_si128(reinterpret_cast<__m128i*>(out.b), op(a0, b0, c0));
    if (vl == 32) {
        const __m128i a1 = _mm_load_si128(reinterpret_cast<const __m128i*>(a.b + 16));
        const __m128i b1 = _mm_load_si128(reinterpret_cast<const __m128i*>(b.b + 16));
        const __m128i c1 = _mm_load_si128(reinterpret_cast<const __m128i*>(c.b + 16));
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), op(a1, b1, c1));
    } else {
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), _mm_setzero_si128());
    }
}

#if defined(__AVX__)
void BatchFma231Ps_Avx1(const float* __restrict a, const float* __restrict b, float* __restrict c, size_t n) {
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        const __m256 a0 = _mm256_loadu_ps(a + i);
        const __m256 b0 = _mm256_loadu_ps(b + i);
        const __m256 c0 = _mm256_loadu_ps(c + i);
        const __m256 a1 = _mm256_loadu_ps(a + i + 8);
        const __m256 b1 = _mm256_loadu_ps(b + i + 8);
        const __m256 c1 = _mm256_loadu_ps(c + i + 8);
        _mm256_storeu_ps(c + i, _mm256_add_ps(_mm256_mul_ps(a0, b0), c0));
        _mm256_storeu_ps(c + i + 8, _mm256_add_ps(_mm256_mul_ps(a1, b1), c1));
    }
    for (; i + 8 <= n; i += 8) {
        _mm256_storeu_ps(c + i, _mm256_add_ps(_mm256_mul_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i)), _mm256_loadu_ps(c + i)));
    }
    _mm256_zeroupper();
    for (; i < n; ++i) c[i] = std::fma(a[i], b[i], c[i]);
}

float BatchDotFmaPs_Avx1(const float* __restrict a, const float* __restrict b, size_t n) {
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i)));
        acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8)));
    }
    acc0 = _mm256_add_ps(acc0, acc1);
    for (; i + 8 <= n; i += 8) {
        acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i)));
    }
    const __m128 lo = _mm256_castps256_ps128(acc0);
    const __m128 hi = _mm256_extractf128_ps(acc0, 1);
    __m128 sum4 = _mm_add_ps(lo, hi);
    sum4 = _mm_add_ps(sum4, _mm_movehl_ps(sum4, sum4));
    sum4 = _mm_add_ss(sum4, _mm_shuffle_ps(sum4, sum4, 1));
    float sum = _mm_cvtss_f32(sum4);
    _mm256_zeroupper();
    for (; i < n; ++i) sum = std::fma(a[i], b[i], sum);
    return sum;
}
#else
void BatchFma231Ps_Sse2(const float* __restrict a, const float* __restrict b, float* __restrict c, size_t n) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m128 a0 = _mm_loadu_ps(a + i);
        const __m128 b0 = _mm_loadu_ps(b + i);
        const __m128 c0 = _mm_loadu_ps(c + i);
        const __m128 a1 = _mm_loadu_ps(a + i + 4);
        const __m128 b1 = _mm_loadu_ps(b + i + 4);
        const __m128 c1 = _mm_loadu_ps(c + i + 4);
        _mm_storeu_ps(c + i, _mm_add_ps(_mm_mul_ps(a0, b0), c0));
        _mm_storeu_ps(c + i + 4, _mm_add_ps(_mm_mul_ps(a1, b1), c1));
    }
    for (; i < n; ++i) c[i] = std::fma(a[i], b[i], c[i]);
}

float BatchDotFmaPs_Sse2(const float* __restrict a, const float* __restrict b, size_t n) {
    __m128 acc0 = _mm_setzero_ps();
    __m128 acc1 = _mm_setzero_ps();
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        acc0 = _mm_add_ps(acc0, _mm_mul_ps(_mm_loadu_ps(a + i), _mm_loadu_ps(b + i)));
        acc1 = _mm_add_ps(acc1, _mm_mul_ps(_mm_loadu_ps(a + i + 4), _mm_loadu_ps(b + i + 4)));
    }
    acc0 = _mm_add_ps(acc0, acc1);
    float tmp[4];
    _mm_storeu_ps(tmp, acc0);
    float sum = tmp[0] + tmp[1] + tmp[2] + tmp[3];
    for (; i < n; ++i) sum = std::fma(a[i], b[i], sum);
    return sum;
}
#endif

}  // namespace

bool HostHasAvx2Fma() {
    static const bool has = DetectHostAvx2Fma();
    return has;
}

void SimdAddI8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_add_epi8(x, y); });
}
void SimdAddI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_add_epi16(x, y); });
}
void SimdAddI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_add_epi32(x, y); });
}
void SimdAddI64(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_add_epi64(x, y); });
}

void SimdAddSatS8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_adds_epi8(x, y); });
}
void SimdAddSatS16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_adds_epi16(x, y); });
}
void SimdAddSatU8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_adds_epu8(x, y); });
}
void SimdAddSatU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_adds_epu16(x, y); });
}

void SimdSubI8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sub_epi8(x, y); });
}
void SimdSubI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sub_epi16(x, y); });
}
void SimdSubI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sub_epi32(x, y); });
}
void SimdSubI64(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sub_epi64(x, y); });
}

void SimdSubSatS8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_subs_epi8(x, y); });
}
void SimdSubSatS16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_subs_epi16(x, y); });
}
void SimdSubSatU8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_subs_epu8(x, y); });
}
void SimdSubSatU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_subs_epu16(x, y); });
}

void SimdMulLoI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mullo_epi16(x, y); });
}
void SimdMulHiS16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mulhi_epi16(x, y); });
}
void SimdMulHiU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mulhi_epu16(x, y); });
}
void SimdMulHrsI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mulhrs_epi16(x, y); });
}
void SimdMulLoI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mullo_epi32(x, y); });
}
void SimdMulUDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mul_epu32(x, y); });
}
void SimdMulDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_mul_epi32(x, y); });
}
void SimdMaddWD(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_madd_epi16(x, y); });
}
void SimdMaddUbsw(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_maddubs_epi16(x, y); });
}

void SimdAvgU8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_avg_epu8(x, y); });
}
void SimdAvgU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_avg_epu16(x, y); });
}

void SimdMinS8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epi8(x, y); });
}
void SimdMinS16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epi16(x, y); });
}
void SimdMinS32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epi32(x, y); });
}
void SimdMinU8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epu8(x, y); });
}
void SimdMinU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epu16(x, y); });
}
void SimdMinU32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_min_epu32(x, y); });
}

void SimdMaxS8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epi8(x, y); });
}
void SimdMaxS16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epi16(x, y); });
}
void SimdMaxS32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epi32(x, y); });
}
void SimdMaxU8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epu8(x, y); });
}
void SimdMaxU16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epu16(x, y); });
}
void SimdMaxU32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_max_epu32(x, y); });
}

void SimdAbsI8(const Vec256& a, Vec256& out, int vl) {
    DualLane128Unary(a, out, vl, [](__m128i x) { return _mm_abs_epi8(x); });
}
void SimdAbsI16(const Vec256& a, Vec256& out, int vl) {
    DualLane128Unary(a, out, vl, [](__m128i x) { return _mm_abs_epi16(x); });
}
void SimdAbsI32(const Vec256& a, Vec256& out, int vl) {
    DualLane128Unary(a, out, vl, [](__m128i x) { return _mm_abs_epi32(x); });
}

void SimdSignI8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sign_epi8(x, y); });
}
void SimdSignI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sign_epi16(x, y); });
}
void SimdSignI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_sign_epi32(x, y); });
}

void SimdAnd(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_and_si128(x, y); });
}
void SimdAndNot(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_andnot_si128(x, y); });
}
void SimdOr(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_or_si128(x, y); });
}
void SimdXor(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_xor_si128(x, y); });
}

void SimdCmpEqI8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpeq_epi8(x, y); });
}
void SimdCmpEqI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpeq_epi16(x, y); });
}
void SimdCmpEqI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpeq_epi32(x, y); });
}
void SimdCmpEqI64(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpeq_epi64(x, y); });
}

void SimdCmpGtI8(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpgt_epi8(x, y); });
}
void SimdCmpGtI16(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpgt_epi16(x, y); });
}
void SimdCmpGtI32(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpgt_epi32(x, y); });
}
void SimdCmpGtI64(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_cmpgt_epi64(x, y); });
}

void SimdShuffleB(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_shuffle_epi8(x, y); });
}
void SimdBlendVB(const Vec256& a, const Vec256& b, const Vec256& mask, Vec256& out, int vl) {
    DualLane128Ternary(a, b, mask, out, vl, [](__m128i x, __m128i y, __m128i m) { return _mm_blendv_epi8(x, y, m); });
}

void SimdPackSSWB(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_packs_epi16(x, y); });
}
void SimdPackSSDW(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_packs_epi32(x, y); });
}
void SimdPackUSWB(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_packus_epi16(x, y); });
}
void SimdPackUSDW(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_packus_epi32(x, y); });
}

void SimdUnpackLoBW(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpacklo_epi8(x, y); });
}
void SimdUnpackLoWD(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpacklo_epi16(x, y); });
}
void SimdUnpackLoDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpacklo_epi32(x, y); });
}
void SimdUnpackLoQDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpacklo_epi64(x, y); });
}
void SimdUnpackHiBW(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpackhi_epi8(x, y); });
}
void SimdUnpackHiWD(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpackhi_epi16(x, y); });
}
void SimdUnpackHiDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpackhi_epi32(x, y); });
}
void SimdUnpackHiQDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl) {
    DualLane128(a, b, out, vl, [](__m128i x, __m128i y) { return _mm_unpackhi_epi64(x, y); });
}

void SimdCvtPh2Ps(const Vec256& src, Vec256& out, int vl) {
    const int lanes = vl / 16;
    const __m128i kAbsMask = _mm_set1_epi32(0x7FFF);
    const __m128i kSignMask = _mm_set1_epi32(0x8000);
    const __m128i kMinNorm = _mm_set1_epi32(0x03FF);
    const __m128i kInfOrNan = _mm_set1_epi32(0x7C00);
    const __m128i kExpBias = _mm_set1_epi32(112 << 23);

    for (int lane = 0; lane < lanes; ++lane) {
        const __m128i raw16 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(src.b + lane * 8));
        const __m128i h = _mm_cvtepu16_epi32(raw16);
        const __m128i mag = _mm_and_si128(h, kAbsMask);
        const __m128i isNorm = _mm_and_si128(_mm_cmpgt_epi32(mag, kMinNorm), _mm_cmplt_epi32(mag, kInfOrNan));
        if (_mm_movemask_ps(_mm_castsi128_ps(isNorm)) == 0xF) {
            const __m128i sign = _mm_slli_epi32(_mm_and_si128(h, kSignMask), 16);
            const __m128i body = _mm_add_epi32(_mm_slli_epi32(mag, 13), kExpBias);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(out.b + lane * 16), _mm_or_si128(sign, body));
        } else {
            for (int i = 0; i < 4; ++i) {
                const int idx = lane * 4 + i;
                out.Set<uint32_t>(idx, HalfToFloatBits(src.Get<uint16_t>(idx)));
            }
        }
    }
    if (vl == 16) {
        _mm_store_si128(reinterpret_cast<__m128i*>(out.b + 16), _mm_setzero_si128());
    }
}

uint32_t SimdMoveMaskB(const Vec256& a, int vl) {
    const uint32_t lo = static_cast<uint32_t>(_mm_movemask_epi8(_mm_load_si128(reinterpret_cast<const __m128i*>(a.b))));
    if (vl == 32) {
        const uint32_t hi = static_cast<uint32_t>(_mm_movemask_epi8(_mm_load_si128(reinterpret_cast<const __m128i*>(a.b + 16))));
        return lo | (hi << 16);
    }
    return lo;
}

void BatchFma231Ps(const float* a, const float* b, float* c, size_t n) {
    if (HostHasAvx2Fma())
        BatchFma231Ps_Avx2Fma(a, b, c, n);
    else
#if defined(__AVX__)
        BatchFma231Ps_Avx1(a, b, c, n);
#else
        BatchFma231Ps_Sse2(a, b, c, n);
#endif
}

float BatchDotFmaPs(const float* a, const float* b, size_t n) {
    if (HostHasAvx2Fma())
        return BatchDotFmaPs_Avx2Fma(a, b, n);
#if defined(__AVX__)
    return BatchDotFmaPs_Avx1(a, b, n);
#else
    return BatchDotFmaPs_Sse2(a, b, n);
#endif
}

}  // namespace ufr::emu
