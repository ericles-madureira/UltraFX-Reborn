// Alvo de teste do patcher: contém instruções AVX2 numa seção executável (encontradas pelo scanner)
// e as executa. Numa CPU sem AVX2 só sobrevive se ufr_runtime.dll estiver carregada (binário patcheado).
#include <windows.h>

#include <cstdint>
#include <cstdio>

// vmovdqu ymm0,[rcx] ; vpaddd ymm0,ymm0,ymm0 ; vpermq ymm0,ymm0,0x1B ; vmovdqu [rcx],ymm0 ; vzeroupper ; ret
#if defined(_MSC_VER)
#pragma section(".ufrtxt", execute, read)
__declspec(allocate(".ufrtxt"))
#else
__attribute__((section(".text.ufr"), used))
#endif
extern const unsigned char kAvx2Code[] = {
    0xC5, 0xFE, 0x6F, 0x01,              // vmovdqu ymm0, [rcx]
    0xC5, 0xFD, 0xFE, 0xC0,              // vpaddd ymm0, ymm0, ymm0        (AVX2)
    0xC4, 0xE3, 0xFD, 0x00, 0xC0, 0x1B,  // vpermq ymm0, ymm0, 0x1B        (AVX2)
    0xC5, 0xFE, 0x7F, 0x01,              // vmovdqu [rcx], ymm0
    0xC5, 0xF8, 0x77,                    // vzeroupper
    0xC3                                 // ret
};

int main() {
    const bool runtime = GetModuleHandleW(L"ufr_runtime.dll") != nullptr;
    std::printf("ufr_runtime.dll carregada: %s\n", runtime ? "sim" : "nao");

    alignas(32) uint32_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    using Fn = void (*)(uint32_t*);
    reinterpret_cast<Fn>(reinterpret_cast<uintptr_t>(kAvx2Code))(data);

    // vpaddd dobra; vpermq 0x1B inverte a ordem dos 4 qwords.
    const uint32_t expected[8] = {14, 16, 10, 12, 6, 8, 2, 4};
    for (int i = 0; i < 8; ++i) {
        if (data[i] != expected[i]) {
            std::printf("RESULTADO INCORRETO no elemento %d: %u (esperado %u)\n", i, data[i], expected[i]);
            return 3;
        }
    }
    std::printf("Codigo AVX2 executado corretamente.\n");
    return runtime ? 0 : 2;
}
