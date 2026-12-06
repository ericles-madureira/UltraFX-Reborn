#pragma once
// CPUID & XCR0 masking for Northlight / modern engine ISA checks.

#include <cstdint>

namespace ufr::emu {

void ComputeSpoofedCpuid(uint32_t leaf, uint32_t subleaf, uint32_t enabledGroups, uint32_t regs[4]);
uint64_t ComputeSpoofedXcr0(uint32_t enabledGroups);

}  // namespace ufr::emu
