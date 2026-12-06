#include "emulation/SafeMemory.hpp"

#include <windows.h>

#include <atomic>
#include <cstring>

namespace ufr::emu {
namespace {

std::atomic<bool> g_vehActive{false};
thread_local volatile uint64_t t_recoverRip = 0;

#if defined(_MSC_VER)
// MSVC / clang-cl: SEH estruturado. Uma falha aninhada dentro do VEH passa primeiro pelos VEHs
// (o nosso ignora tudo que não é 0xC000001D) e depois cai neste __except.
bool CopyGuarded(void* dst, const void* src, size_t size) {
    __try {
        std::memcpy(dst, src, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
#else
// MinGW/GCC não tem __try: quando o VEH está ativo, usa recuperação zero-syscall via t_recoverRip;
// fora do VEH (ex.: testes unitários diretos), valida páginas com VirtualQuery.
bool RangeAccessible(const void* address, size_t size, bool write) {
    auto p = reinterpret_cast<uintptr_t>(address);
    const uintptr_t end = p + size;
    if (end < p) return false;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<const void*>(p), &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        const DWORD prot = mbi.Protect & 0xFF;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        const bool readable = prot == PAGE_READONLY || prot == PAGE_READWRITE || prot == PAGE_WRITECOPY ||
                              prot == PAGE_EXECUTE_READ || prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
        const bool writable = prot == PAGE_READWRITE || prot == PAGE_WRITECOPY || prot == PAGE_EXECUTE_READWRITE ||
                              prot == PAGE_EXECUTE_WRITECOPY;
        if (write ? !writable : !readable) return false;
        p = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    }
    return true;
}

bool VehGuardedCopy(void* dst, const void* src, size_t size) {
    volatile uint64_t* slot = &t_recoverRip;
    void* d = dst;
    const void* s = src;
    size_t n = size;
    uint8_t ok = 0;
    uint64_t tmp = 0;
    __asm__ volatile(
        "cld\n\t"
        "leaq .Lufr_fault_%=(%%rip), %[tmp]\n\t"
        "movq %[tmp], (%[slot])\n\t"
        "rep movsb\n\t"
        "movb $1, %[ok]\n\t"
        "jmp .Lufr_done_%=\n"
        ".Lufr_fault_%=:\n\t"
        "xorb %[ok], %[ok]\n"
        ".Lufr_done_%=:\n\t"
        "movq $0, (%[slot])\n\t"
        : "+D"(d), "+S"(s), "+c"(n), [ok] "=&q"(ok), [tmp] "=&r"(tmp)
        : [slot] "r"(slot)
        : "cc", "memory");
    return ok != 0;
}
#endif

}  // namespace

volatile uint64_t* SafeMemRecoverSlot() { return &t_recoverRip; }

void SetSafeMemVehActive(bool active) { g_vehActive.store(active, std::memory_order_release); }

bool SafeRead(void* dst, uint64_t address, size_t size) {
    if (size == 0) return true;
    if (address < 0x10000) return false;  // página nula
#if defined(_MSC_VER)
    return CopyGuarded(dst, reinterpret_cast<const void*>(address), size);
#else
    if (g_vehActive.load(std::memory_order_acquire))
        return VehGuardedCopy(dst, reinterpret_cast<const void*>(address), size);
    if (!RangeAccessible(reinterpret_cast<const void*>(address), size, false)) return false;
    std::memcpy(dst, reinterpret_cast<const void*>(address), size);
    return true;
#endif
}

bool SafeWrite(uint64_t address, const void* src, size_t size) {
    if (size == 0) return true;
    if (address < 0x10000) return false;
#if defined(_MSC_VER)
    return CopyGuarded(reinterpret_cast<void*>(address), src, size);
#else
    if (g_vehActive.load(std::memory_order_acquire))
        return VehGuardedCopy(reinterpret_cast<void*>(address), src, size);
    if (!RangeAccessible(reinterpret_cast<const void*>(address), size, true)) return false;
    std::memcpy(reinterpret_cast<void*>(address), src, size);
    return true;
#endif
}

size_t SafeReadCode(void* dst, uint64_t address, size_t max) {
    if (SafeRead(dst, address, max)) return max;
    // A instrução pode estar no fim de uma página seguida de página inválida.
    const uint64_t page_end = (address | 0xFFF) + 1;
    const size_t first = static_cast<size_t>(page_end - address);
    if (first < max && SafeRead(dst, address, first)) return first;
    return 0;
}

size_t ReadFaultingCode(void* dst, uint64_t rip, size_t max) {
    if (rip >= 0x10000 && max <= 0x1000 - (rip & 0xFFF)) {
        std::memcpy(dst, reinterpret_cast<const void*>(rip), max);
        return max;
    }
    return SafeReadCode(dst, rip, max);
}

}  // namespace ufr::emu
