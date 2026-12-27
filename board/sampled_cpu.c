// Host-only consumer of a CPU property projection. No PE, MMIO or bootstrap.
#include "secure_dt_host.inc"
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#include "cpu_props.inc"
#include "cpu_lookup.inc"

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const uint32_t mpidr = strtoul(argv[1], NULL, 10);
    const uint32_t hz = strtoul(argv[2], NULL, 10);
    unsigned char tree[16384] __attribute__((aligned(8)));
    size_t n = fread(tree, 1, sizeof(tree), stdin);
    if (!n || n == sizeof(tree) || ferror(stdin)) return 2;
    SecureDTInit(tree, n);
    DTEntry cpus, cpu, unused;
    OpaqueDTEntryIterator it;
    if (SecureDTLookupEntry(NULL, "/chosen", &unused) == kSuccess ||
        SecureDTLookupEntry(NULL, "/arm-io", &unused) == kSuccess ||
        SecureDTLookupEntry(NULL, "/cpus", &cpus) != kSuccess ||
        SecureDTInitEntryIterator(cpus, &it) != kSuccess) return 3;
    ml_topology_cpu_t nodes[16] = {0};
    topology_info.cpus = nodes;
    int running = -1;
    uint64_t observed_hz = 0;
    while (SecureDTIterateEntries(&it, &cpu) == kSuccess) {
        unsigned i = topology_info.num_cpus;
        if (i >= 16 || !hz) return 4;
        const void *v;
        unsigned len;
        if (SecureDTGetProperty(cpu, "bus-frequency", &v, &len) == kSuccess ||
            SecureDTGetProperty(cpu, "clock-frequency", &v, &len) == kSuccess) return 5;
        uint64_t id = ml_readprop(cpu, "reg", ML_READPROP_MANDATORY);
        if (id > 0xffffff || ml_get_cpu_number((uint32_t)id) >= 0) return 6;
        nodes[i].phys_id = (uint32_t)id;
        topology_info.num_cpus++;
        if (ml_is_boot_cpu(cpu)) {
            observed_hz = ml_readprop(cpu, "timebase-frequency", ML_READPROP_MANDATORY);
            if (observed_hz != hz) return 4;
            if (running >= 0) return 7;
            running = (int)i;
        } else if (SecureDTGetProperty(cpu, "timebase-frequency", &v, &len) == kSuccess) {
            return 9;
        }
    }
    if (running < 0 || ml_get_cpu_number(mpidr) != running) return 8;
    printf("%u %d %u %u\n", topology_info.num_cpus, running, nodes[running].phys_id, (uint32_t)observed_hz);
    return 0;
}
