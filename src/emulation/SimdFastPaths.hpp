#pragma once
// Baseline SSE2 dual-lane fast-paths + runtime-gated AVX2/FMA3 batch kernels.

#include <cstddef>
#include <cstdint>

#include "emulation/EmuTypes.hpp"

namespace ufr::emu {

bool HostHasAvx2Fma();

// Safe on all x64 CPUs (VEX AVX1/SSE4.2 on Sandy Bridge+, dual 128-bit lane execution).
void SimdAddI8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddI64(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdAddSatS8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddSatS16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddSatU8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAddSatU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdSubI8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubI64(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdSubSatS8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubSatS16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubSatU8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSubSatU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdMulLoI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulHiS16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulHiU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulHrsI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulLoI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulUDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMulDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaddWD(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaddUbsw(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdAvgU8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAvgU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdMinS8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMinS16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMinS32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMinU8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMinU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMinU32(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdMaxS8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaxS16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaxS32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaxU8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaxU16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdMaxU32(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdAbsI8(const Vec256& a, Vec256& out, int vl);
void SimdAbsI16(const Vec256& a, Vec256& out, int vl);
void SimdAbsI32(const Vec256& a, Vec256& out, int vl);

void SimdSignI8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSignI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdSignI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdAnd(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdAndNot(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdOr(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdXor(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdCmpEqI8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpEqI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpEqI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpEqI64(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdCmpGtI8(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpGtI16(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpGtI32(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdCmpGtI64(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdShuffleB(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdBlendVB(const Vec256& a, const Vec256& b, const Vec256& mask, Vec256& out, int vl);

void SimdPackSSWB(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdPackSSDW(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdPackUSWB(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdPackUSDW(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdUnpackLoBW(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackLoWD(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackLoDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackLoQDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackHiBW(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackHiWD(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackHiDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);
void SimdUnpackHiQDQ(const Vec256& a, const Vec256& b, Vec256& out, int vl);

void SimdCvtPh2Ps(const Vec256& src, Vec256& out, int vl);

uint32_t SimdMoveMaskB(const Vec256& a, int vl);

// Runtime-dispatched batch pipelines (AVX2+FMA3 when supported, SSE2 fallback otherwise).
void BatchFma231Ps(const float* a, const float* b, float* c, size_t n);
float BatchDotFmaPs(const float* a, const float* b, size_t n);

// AVX2 + FMA3 dual-accumulator implementations (only invoke when HostHasAvx2Fma() is true).
void BatchFma231Ps_Avx2Fma(const float* __restrict a, const float* __restrict b, float* __restrict c, size_t n);
float BatchDotFmaPs_Avx2Fma(const float* __restrict a, const float* __restrict b, size_t n);

}  // namespace ufr::emu
