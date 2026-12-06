#pragma once
// Detecção de recursos da CPU via CPUID + XGETBV.

#include <string>

namespace ufr {

struct CpuCapabilities {
    std::string vendor;  // "GenuineIntel", "AuthenticAMD"...
    std::string brand;   // Brand String (leafs 0x80000002..4)

    bool sse41 = false;
    bool sse42 = false;
    bool osxsave = false;  // CPUID.1:ECX[27] — o SO usa XSAVE/XGETBV
    bool osYmm = false;    // XCR0[2:1] == 11b — o SO salva/restaura XMM e YMM
    bool avxHardware = false;  // CPUID.1:ECX[28]
    bool fma4 = false;         // AMD (Bulldozer/Piledriver) — informativo

    // Suporte efetivo (hardware + SO): é o que decide se a instrução gera #UD.
    bool avx = false;
    bool avx2 = false;     // CPUID.(7,0):EBX[5]
    bool f16c = false;     // CPUID.1:ECX[29]
    bool fma = false;      // CPUID.1:ECX[12] (FMA3)
    bool popcnt = false;   // CPUID.1:ECX[23]
    bool movbe = false;    // CPUID.1:ECX[22]
    bool bmi1 = false;     // CPUID.(7,0):EBX[3]
    bool bmi2 = false;     // CPUID.(7,0):EBX[8]
    bool lzcnt = false;    // CPUID.0x80000001:ECX[5] (ABM)
    bool avx512f = false;  // CPUID.(7,0):EBX[16]
};

CpuCapabilities DetectCpu();

}  // namespace ufr
