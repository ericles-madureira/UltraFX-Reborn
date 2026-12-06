#pragma once
// Conversões IEEE-754 binary16 <-> binary32 bit-exatas (semântica de VCVTPH2PS / VCVTPS2PH).

#include <cstdint>

namespace ufr::emu {

// Modos de arredondamento (codificação do campo RC do MXCSR / imm8[1:0]).
enum RoundMode : int { kRoundNearestEven = 0, kRoundDown = 1, kRoundUp = 2, kRoundTowardZero = 3 };

// half -> float: sempre exata. Denormais half viram float normais; NaN é preservado (quieto).
uint32_t HalfToFloatBits(uint16_t h);

// float -> half com o modo de arredondamento informado. daz = MXCSR.DAZ (entradas denormais viram zero).
// SNaN vira QNaN; payload truncado como no hardware.
uint16_t FloatBitsToHalf(uint32_t f, int roundMode, bool daz);

}  // namespace ufr::emu
