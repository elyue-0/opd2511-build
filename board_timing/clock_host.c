// Isolated test caller for the checked SecureDT implementation and PE source.
// The host supplies a saved or intentionally inconsistent CNTFRQ value.
#include <stdint.h>
#include <string.h>
#include <assert.h>
static uint64_t archived_hz;
static uint64_t host_register(const char *name) {
    assert(!strcmp(name, "CNTFRQ_EL0"));
    return archived_hz;
}
#define __builtin_arm_rsr64(name) host_register(name)
#include "pe_host.inc"

int main(int argc, char **argv) {
    if (argc != 3 || sizeof(unsigned long) != 8) return 2;
    archived_hz = strtoull(argv[2], NULL, 10);
    timebase_argument = strtoul(argv[1], NULL, 10);
    unsigned char tree[65536] __attribute__((aligned(8)));
    size_t n = fread(tree, 1, sizeof(tree), stdin);
    if (!n || !feof(stdin) || ferror(stdin)) return 2;
    SecureDTInit(tree, n);
    pe_identify_machine(NULL);
    if (fwrite(&gPEClockFrequencyInfo, sizeof(gPEClockFrequencyInfo), 1, stdout) != 1 ||
        fwrite(&ml_timebase_scale_num, 4, 1, stdout) != 1 ||
        fwrite(&ml_timebase_scale_den, 4, 1, stdout) != 1) return 2;
    return 0;
}
