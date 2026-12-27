// WSL-only probe. Reuse the SecureDT portability layer, excluding its QEMU test.
#include "secure_dt_host.inc"
#include "clock_info.h"

clock_frequency_info_t gPEClockFrequencyInfo;
uint32_t ml_timebase_scale_num = 1, ml_timebase_scale_den = 1, ml_timebase_scale_den_shift;
uint64_t ml_timebase_scale_num_inverse;
static uint32_t timebase_argument;

static bool PE_parse_boot_argn(const char *key, void *out, size_t length) {
    if (strcmp(key, "timebase-hz") || length != sizeof(timebase_argument))
        panic("unexpected PE argument");
    memcpy(out, &timebase_argument, length);
    return timebase_argument != 0;
}

vm_offset_t pe_arm_get_soc_base_phys(void);
#include "identify.inc"

typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#include "cpu_props.inc"
#define READ(node, key) ((unsigned long long)ml_readprop(node, key, ML_READPROP_MANDATORY))

static void dump_projection(void) {
    DTEntry chosen, cpus, cpu;
    OpaqueDTEntryIterator iterator;
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
        SecureDTLookupEntry(NULL, "/cpus", &cpus) != kSuccess ||
        SecureDTInitEntryIterator(cpus, &iterator) != kSuccess)
        panic("missing chosen or cpus");
    printf("%llu %llu %llu\n", READ(chosen, "dram-base"), READ(chosen, "dram-size"),
           READ(chosen, "darwinboot-memory-size"));
    while (SecureDTIterateEntries(&iterator, &cpu) == kSuccess)
        printf("%llu %llu %llu %llu %llu %d\n", READ(cpu, "reg"), READ(cpu, "die-id"),
               READ(cpu, "die-cluster-id"), READ(cpu, "cluster-core-id"), READ(cpu, "cluster-type"),
               ml_is_boot_cpu(cpu));
}

int main(int argc, char **argv) {
    if (argc != 3 && (argc != 4 || strcmp(argv[3], "--projection"))) return 2;
    timebase_argument = strtoul(argv[1], NULL, 10);
    size_t n = strtoul(argv[2], NULL, 10);
    if (!n || n > 65536) return 2;
    void *tree = malloc(n);
    if (!tree || fread(tree, 1, n, stdin) != n || fgetc(stdin) != EOF) return 2;
    SecureDTInit(tree, n);
    pe_identify_machine(NULL);
    printf("%lu %lu %lu %u %u\n", gPEClockFrequencyInfo.bus_clock_rate_hz,
           gPEClockFrequencyInfo.cpu_clock_rate_hz, gPEClockFrequencyInfo.timebase_frequency_hz,
           ml_timebase_scale_num, ml_timebase_scale_den);
    if (argc == 4) dump_projection();
    free(tree);
    return 0;
}
