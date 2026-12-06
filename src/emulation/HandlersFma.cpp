// FMA3: VFMADD/VFMSUB/VFNMADD/VFNMSUB/VFMADDSUB/VFMSUBADD {132,213,231} {PS,PD,SS,SD}, 128 e 256 bits.
// Todas as variantes são resolvidas pelo nome do mnemônico, com um único arredondamento (std::fma).
#include "emulation/EmuContext.hpp"

#include <cmath>
#include <cstring>
#include <string_view>

namespace ufr::emu {
namespace {

enum class FmaKind { MAdd, MSub, NMAdd, NMSub, MAddSub, MSubAdd };

struct FmaForm {
    FmaKind kind;
    int order;     // 132, 213, 231
    bool isDouble;
    bool scalar;
};

bool ParseFma(std::string_view name, FmaForm& f) {
    struct Prefix { std::string_view text; FmaKind kind; };
    static constexpr Prefix prefixes[] = {
        {"vfmaddsub", FmaKind::MAddSub}, {"vfmsubadd", FmaKind::MSubAdd}, {"vfnmadd", FmaKind::NMAdd},
        {"vfnmsub", FmaKind::NMSub},     {"vfmadd", FmaKind::MAdd},       {"vfmsub", FmaKind::MSub},
    };
    for (const auto& p : prefixes) {
        if (name.substr(0, p.text.size()) != p.text) continue;
        std::string_view rest = name.substr(p.text.size());
        if (rest.size() != 5) return false;
        const std::string_view order = rest.substr(0, 3);
        if (order == "132") f.order = 132;
        else if (order == "213") f.order = 213;
        else if (order == "231") f.order = 231;
        else return false;
        const std::string_view type = rest.substr(3);
        if (type == "ps") { f.isDouble = false; f.scalar = false; }
        else if (type == "pd") { f.isDouble = true; f.scalar = false; }
        else if (type == "ss") { f.isDouble = false; f.scalar = true; }
        else if (type == "sd") { f.isDouble = true; f.scalar = true; }
        else return false;
        f.kind = p.kind;
        return true;
    }
    return false;
}

// v2.2: tabela plana indexada por ZydisMnemonic, montada uma vez na carga da DLL (sem alocação).
// Substitui a análise do nome do mnemônico a cada #UD. 1 byte por entrada, ~1,9 KiB no total:
//   bit 7 = válido, bits 6..4 = FmaKind, bits 3..2 = ordem (0=132, 1=213, 2=231), bit 1 = double,
//   bit 0 = escalar.
struct alignas(64) FmaTable {
    uint8_t e[ZYDIS_MNEMONIC_MAX_VALUE + 1];
    FmaTable() {
        for (int m = 0; m <= ZYDIS_MNEMONIC_MAX_VALUE; ++m) {
            e[m] = 0;
            const char* s = ZydisMnemonicGetString(static_cast<ZydisMnemonic>(m));
            FmaForm f{};
            if (!s || !ParseFma(s, f)) continue;
            const uint8_t ord = f.order == 132 ? 0 : (f.order == 213 ? 1 : 2);
            e[m] = static_cast<uint8_t>(0x80u | (static_cast<unsigned>(f.kind) << 4) | (ord << 2) |
                                        (f.isDouble ? 2u : 0u) | (f.scalar ? 1u : 0u));
        }
    }
};
const FmaTable g_fmaTable;

inline bool LookupFma(ZydisMnemonic m, FmaForm& f) {
    if (static_cast<unsigned>(m) > ZYDIS_MNEMONIC_MAX_VALUE) return false;
    const uint8_t v = g_fmaTable.e[m];
    if (!(v & 0x80u)) return false;
    static constexpr int kOrders[3] = {132, 213, 231};
    f.kind = static_cast<FmaKind>((v >> 4) & 7u);
    f.order = kOrders[(v >> 2) & 3u];
    f.isDouble = (v & 2u) != 0;
    f.scalar = (v & 1u) != 0;
    return true;
}

template <class T> struct Bits;
template <> struct Bits<float> { using U = uint32_t; static constexpr U kQuiet = 0x00400000u; };
template <> struct Bits<double> { using U = uint64_t; static constexpr U kQuiet = 0x0008000000000000ull; };

template <class T>
T Quiet(T v) {
    typename Bits<T>::U u;
    std::memcpy(&u, &v, sizeof(T));
    u |= Bits<T>::kQuiet;
    std::memcpy(&v, &u, sizeof(T));
    return v;
}

// Calcula ±(a*b) ± c com um único arredondamento, propagando NaN como o hardware
// (primeiro operando NaN na ordem a, b, c, convertido em QNaN, sem inversão de sinal).
template <class T>
T FusedOp(T a, T b, T c, bool negateProduct, bool subtractC) {
    if (std::isnan(a)) return Quiet(a);
    if (std::isnan(b)) return Quiet(b);
    if (std::isnan(c)) return Quiet(c);
    return std::fma(negateProduct ? -a : a, b, subtractC ? -c : c);
}

template <class T>
void Compute(const FmaForm& f, const Vec256& o1, const Vec256& o2, const Vec256& o3, int vl, Vec256& out) {
    // 132: dst = op1*op3 + op2 | 213: dst = op2*op1 + op3 | 231: dst = op2*op3 + op1
    const Vec256* a = nullptr;
    const Vec256* b = nullptr;
    const Vec256* c = nullptr;
    switch (f.order) {
        case 132: a = &o1; b = &o3; c = &o2; break;
        case 213: a = &o2; b = &o1; c = &o3; break;
        default: a = &o2; b = &o3; c = &o1; break;
    }
    // v2.2: sinais resolvidos uma vez fora do laço (sem switch por elemento).
    bool negate = false, subEven = false, subOdd = false;
    switch (f.kind) {
        case FmaKind::MAdd: break;
        case FmaKind::MSub: subEven = subOdd = true; break;
        case FmaKind::NMAdd: negate = true; break;
        case FmaKind::NMSub: negate = true; subEven = subOdd = true; break;
        case FmaKind::MAddSub: subEven = true; break;  // par: a*b-c, ímpar: a*b+c
        case FmaKind::MSubAdd: subOdd = true; break;   // par: a*b+c, ímpar: a*b-c
    }
    const int count = f.scalar ? 1 : vl / static_cast<int>(sizeof(T));
    for (int i = 0; i < count; ++i)
        out.Set<T>(i, FusedOp<T>(a->Get<T>(i), b->Get<T>(i), c->Get<T>(i), negate, (i & 1) ? subOdd : subEven));
}

}  // namespace

bool HandleFma(EmuContext& c) {
    FmaForm form{};
    if (!LookupFma(c.Mnemonic(), form)) return false;
    if (c.OpCount() < 3) return false;

    Vec256 o1, o2, o3;
    if (!c.Read(0, o1) || !c.Read(1, o2) || !c.Read(2, o3)) return true;

    // Escalar: bits [127:tam] vêm do destino (op1); vetorial: começa zerado.
    Vec256 out = form.scalar ? o1 : Vec256::Zero();
    if (form.scalar) std::memset(out.b + 16, 0, 16);
    {
        GuestFpEnv env(c.State());
        if (form.isDouble)
            Compute<double>(form, o1, o2, o3, c.VL(), out);
        else
            Compute<float>(form, o1, o2, o3, c.VL(), out);
    }
    c.Write(0, out);
    return true;
}

}  // namespace ufr::emu
