#pragma once
// Acesso à memória do processo que não derruba o handler se o endereço for inválido.

#include <cstddef>
#include <cstdint>

namespace ufr::emu {

bool SafeRead(void* dst, uint64_t address, size_t size);
bool SafeWrite(uint64_t address, const void* src, size_t size);

// Lê até 'max' bytes de código em 'address', parando no fim de uma página ilegível.
size_t SafeReadCode(void* dst, uint64_t address, size_t max);

// v2.2: variante para o RIP que acabou de gerar #UD. A CPU já buscou bytes dessa página, então ela
// está mapeada e legível (x86-64 não tem página só-execução). Se os 'max' bytes cabem na mesma
// página, copia direto, sem VirtualQuery. Se cruzam a página, cai em SafeReadCode.
// NÃO use para endereços arbitrários.
size_t ReadFaultingCode(void* dst, uint64_t rip, size_t max);

// v2.3: recuperação sem syscall (VirtualQuery) quando o VEH está ativo no processo.
volatile uint64_t* SafeMemRecoverSlot();
void SetSafeMemVehActive(bool active);

}  // namespace ufr::emu
