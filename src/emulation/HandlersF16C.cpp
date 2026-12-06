// F16C: VCVTPH2PS / VCVTPS2PH (128 e 256 bits).
#include "emulation/EmuContext.hpp"
#include "emulation/Fp16.hpp"
#include "emulation/SimdFastPaths.hpp"

namespace ufr::emu {

bool HandleF16C(EmuContext& c) {
    const int vl = c.VL();
    switch (c.Mnemonic()) {
        case ZYDIS_MNEMONIC_VCVTPH2PS: {
            // VCVTPH2PS xmm1, xmm2/m64  |  ymm1, xmm2/m128
            Vec256 src;
            if (!c.Read(1, src)) return true;
            Vec256 out;
            SimdCvtPh2Ps(src, out, vl);
            c.Write(0, out);
            return true;
        }
        case ZYDIS_MNEMONIC_VCVTPS2PH: {
            // VCVTPS2PH xmm1/m64, xmm2, imm8  |  xmm1/m128, ymm2, imm8
            Vec256 src;
            if (!c.Read(1, src)) return true;
            const uint8_t imm = c.Imm8(2);
            const uint32_t mxcsr = c.State().mxcsr;
            const int rc = (imm & 0x4) ? static_cast<int>((mxcsr >> 13) & 3) : (imm & 3);
            const bool daz = (mxcsr & 0x40) != 0;
            const int n = vl / 4;
            Vec256 out = Vec256::Zero();
            for (int i = 0; i < n; ++i) out.Set<uint16_t>(i, FloatBitsToHalf(src.Get<uint32_t>(i), rc, daz));
            c.Write(0, out);  // registrador: bits acima do resultado zerados; memória: op.size bytes
            return true;
        }
        default: return false;
    }
}

}  // namespace ufr::emu
