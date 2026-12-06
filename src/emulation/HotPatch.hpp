#pragma once
// Hot-patch em tempo de execução (v2.4): depois que uma instrução AVX2/FMA/BMI gera #UD e é emulada,
// os 5 primeiros bytes dela são trocados por "JMP rel32" para um stub próximo (±2 GB). O stub:
//   - executa um equivalente NATIVO (GPR BMI1/BMI2/LZCNT/TZCNT, broadcasts, FMA empacotado via AVX1), ou
//   - salva registradores + XSAVE e chama o emulador diretamente (genérico), sem passar pelo kernel.
// Uma exceção custa ~10-20 µs; o stub genérico custa ~0,2 µs e o nativo poucos ciclos.
// v2.5: instruções com 2..4 bytes usam JMP rel8 para uma caverna 0xCC (preenchimento entre funções) que
// salta para o stub; sem caverna, realocam a vizinha (v2.4) ou continuam no caminho por exceção.

#include <cstddef>
#include <cstdint>

namespace ufr::emu::hotpatch {

struct Options {
    bool nativeFma = true;      // FMA como mul+add (dois arredondamentos) em vez do emulador exato
    bool relocateShort = true;  // instruções < 5 bytes: realoca as seguintes para o stub
};

struct Stats {
    uint64_t nativeSites = 0;
    uint64_t genericSites = 0;
    uint64_t unpatchableSites = 0;  // < 5 bytes ou sem stub possível (continuam por exceção)
    uint64_t revertedSites = 0;     // stub genérico falhou (ex.: falha de memória) e o patch foi desfeito
    uint64_t genericCalls = 0;      // execuções do stub genérico
    uint64_t relocatedSites = 0;    // sites curtos (< 5 bytes) patcheados com instruções realocadas
    uint64_t profTicks[3] = {};     // diagnóstico (QPC): varredura, criação de sites, criação de sites curtos
    uint64_t eagerSites = 0;        // v2.6: sites patcheados antes da 1ª execução (varredura .pdata)
    uint64_t eagerSkipped = 0;      // funções ignoradas (decodificação não fechou: dados embutidos)
    uint64_t caveSites = 0;         // v2.5: sites curtos patcheados com JMP rel8 -> caverna 0xCC -> stub
};

// Habilita o hot-patch. Retorna false (e fica desligado) se a CPU/SO não tiver XSAVE+AVX.
bool Init(const Options& options, const uint32_t* enabledGroups);
bool Enabled();

// Chamadas feitas pelo stub genérico (fora do VEH): 'tick' para log periódico, 'counted' para estatísticas.
void SetCallbacks(void (*tick)(), void (*counted)(uint32_t mnemonic, uint32_t group));

// Exceção (#UD ou breakpoint) num endereço que está sendo/foi patcheado: o chamador deve apenas
// retomar no mesmo RIP (outra thread viu bytes intermediários do patch).
bool ShouldRetry(uint64_t address);

// Chamado pelo VEH depois de emular com sucesso a instrução em 'rip' ('code' = bytes originais).
// Conta o trap e, se possível, instala o stub. Retorna != 0 quando o VEH deve retomar nesse endereço
// (bloco realocado no stub) em vez de rip+len — caso de instruções curtas cuja vizinha foi sobrescrita.
// v2.8: se 'deferPatch' for true (thread de áudio), não bloqueia em lock/VirtualProtect/Sleep(2): enfileira o
// site (fila lock-free) e DrainDeferred() (thread patcher) instala o stub depois. Nada é descartado.
uint64_t OnEmulated(uint64_t rip, const uint8_t* code, size_t codeSize, bool deferPatch = false);
// v2.8: intervalo [base, base+size) de módulo excluído: OnEmulated nunca o patcheia (só emula por exceção).
void ExcludeRange(uint64_t base, uint64_t size);
size_t DrainDeferred();  // instala os stubs dos sites enfileirados; devolve quantos processou

// v2.6: patch antecipado. Rode antes de as threads do jogo executarem o código do módulo (DllMain do
// runtime para o .exe; notificação de carga de DLL para os demais). Devolve o número de sites patcheados.
size_t EagerPatchModule(const void* moduleBase);
size_t EagerPatchRange(uint64_t begin, uint64_t end);  // uma função [begin, end) (testes)

// Tipo do stub num endereço (0 = só exceção, 1 = nativo, 2 = genérico, 3 = revertido, -1 = sem registro). Diagnóstico.
int SiteKindAt(uint64_t rip);

// v2.8 (verificação): base do thunk genérico (código gerado em tempo de execução), para desmontar nos testes.
const uint8_t* ThunkBase();

Stats GetStats();

// true se o endereço está numa arena de stubs (para o amostrador de threads do log).
bool IsStubAddress(uint64_t address);

// Top N endereços por número de execuções emuladas (traps + chamadas do stub genérico).
struct HotSite {
    uint64_t rip;
    uint64_t hits;
    uint32_t mnemonic;
    uint8_t kind;  // 0 = só exceção, 1 = nativo, 2 = genérico, 3 = revertido
};
size_t TopSites(HotSite* out, size_t max);

}  // namespace ufr::emu::hotpatch
