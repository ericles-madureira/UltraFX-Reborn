// AVX2 + FMA3 dual-accumulator SIMD kernels (compiled with -O3 -mavx2 -mfma -mbmi2 -fno-math-errno).
// Strictly gated behind HostHasAvx2Fma() at runtime.
#include "emulation/SimdFastPaths.hpp"

#include <immintrin.h>

#include <cmath>

namespace ufr::emu {

void BatchFma231Ps_Avx2Fma(const float* __restrict a, const float* __restrict b, float* __restrict c, size_t n) {
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        const __m256 a0 = _mm256_loadu_ps(a + i);
        const __m256 b0 = _mm256_loadu_ps(b + i);
        __m256 c0 = _mm256_loadu_ps(c + i);
        const __m256 a1 = _mm256_loadu_ps(a + i + 8);
        const __m256 b1 = _mm256_loadu_ps(b + i + 8);
        __m256 c1 = _mm256_loadu_ps(c + i + 8);
        c0 = _mm256_fmadd_ps(a0, b0, c0);
        c1 = _mm256_fmadd_ps(a1, b1, c1);
        _mm256_storeu_ps(c + i, c0);
        _mm256_storeu_ps(c + i + 8, c1);
    }
    for (; i + 8 <= n; i += 8) {
        const __m256 a0 = _mm256_loadu_ps(a + i);
        const __m256 b0 = _mm256_loadu_ps(b + i);
        const __m256 c0 = _mm256_loadu_ps(c + i);
        _mm256_storeu_ps(c + i, _mm256_fmadd_ps(a0, b0, c0));
    }
    for (; i < n; ++i) {
        c[i] = std::fma(a[i], b[i], c[i]);
    }
}

float BatchDotFmaPs_Avx2Fma(const float* __restrict a, const float* __restrict b, size_t n) {
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8), acc1);
    }
    acc0 = _mm256_add_ps(acc0, acc1);
    for (; i + 8 <= n; i += 8) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
    }
    const __m128 lo = _mm256_castps256_ps128(acc0);
    const __m128 hi = _mm256_extractf128_ps(acc0, 1);
    __m128 sum4 = _mm_add_ps(lo, hi);
    sum4 = _mm_add_ps(sum4, _mm_movehl_ps(sum4, sum4));
    sum4 = _mm_add_ss(sum4, _mm_shuffle_ps(sum4, sum4, 1));
    float sum = _mm_cvtss_f32(sum4);
    for (; i < n; ++i) {
        sum = std::fma(a[i], b[i], sum);
    }
    return sum;
}

}  // namespace ufr::emu
