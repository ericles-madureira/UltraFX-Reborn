#include "core/CpuDetector.hpp"

#include <cstdint>
#include <cstring>

#if defined(_MSC_VER)
#include <intrin.h>
#include <immintrin.h>
#endif

namespace ufr {
namespace {

void Cpuid(int out[4], int leaf, int subleaf) {
#if defined(_MSC_VER)
    __cpuidex(out, leaf, subleaf);
#else
    __asm__ volatile("cpuid" : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3]) : "a"(leaf), "c"(subleaf));
#endif
}

uint64_t ReadXcr0() {
#if defined(_MSC_VER)
    return _xgetbv(0);
#else
    uint32_t eax = 0, edx = 0;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return (static_cast<uint64_t>(edx) << 32) | eax;
#endif
}

bool Bit(int value, int bit) { return (static_cast<uint32_t>(value) >> bit) & 1u; }

std::string Trim(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    size_t start = 0;
    while (start < s.size() && s[start] == ' ') ++start;
    return s.substr(start);
}

}  // namespace

CpuCapabilities DetectCpu() {
    CpuCapabilities caps;
    int regs[4] = {};

    Cpuid(regs, 0, 0);
    const int max_leaf = regs[0];
    char vendor[13] = {};
    std::memcpy(vendor + 0, &regs[1], 4);
    std::memcpy(vendor + 4, &regs[3], 4);
    std::memcpy(vendor + 8, &regs[2], 4);
    caps.vendor = vendor;

    if (max_leaf >= 1) {
        Cpuid(regs, 1, 0);
        const int ecx = regs[2];
        caps.sse41 = Bit(ecx, 19);
        caps.sse42 = Bit(ecx, 20);
        caps.movbe = Bit(ecx, 22);
        caps.popcnt = Bit(ecx, 23);
        caps.osxsave = Bit(ecx, 27);
        caps.avxHardware = Bit(ecx, 28);
        const bool fma_hw = Bit(ecx, 12);
        const bool f16c_hw = Bit(ecx, 29);

        if (caps.osxsave) {
            const uint64_t xcr0 = ReadXcr0();
            caps.osYmm = (xcr0 & 0x6) == 0x6;  // bit 1 = SSE, bit 2 = AVX (YMM)
        }
        caps.avx = caps.avxHardware && caps.osxsave && caps.osYmm;
        // FMA3 e F16C são codificados em VEX e exigem o estado YMM habilitado pelo SO.
        caps.fma = fma_hw && caps.avx;
        caps.f16c = f16c_hw && caps.avx;
    }

    if (max_leaf >= 7) {
        Cpuid(regs, 7, 0);
        caps.bmi1 = Bit(regs[1], 3);
        caps.avx2 = Bit(regs[1], 5) && caps.avx;
        caps.bmi2 = Bit(regs[1], 8);
        caps.avx512f = Bit(regs[1], 16) && caps.avx;
    }

    Cpuid(regs, static_cast<int>(0x80000000u), 0);
    const uint32_t max_ext = static_cast<uint32_t>(regs[0]);
    if (max_ext >= 0x80000001u) {
        Cpuid(regs, static_cast<int>(0x80000001u), 0);
        caps.lzcnt = Bit(regs[2], 5);
        caps.fma4 = Bit(regs[2], 16);
    }
    if (max_ext >= 0x80000004u) {
        char brand[49] = {};
        for (uint32_t i = 0; i < 3; ++i) {
            Cpuid(regs, static_cast<int>(0x80000002u + i), 0);
            std::memcpy(brand + i * 16, regs, 16);
        }
        caps.brand = Trim(brand);
    }
    if (caps.brand.empty()) caps.brand = caps.vendor.empty() ? "CPU desconhecida" : caps.vendor;
    return caps;
}

}  // namespace ufr
