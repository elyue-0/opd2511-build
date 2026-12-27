/* Host-only transport for the real boot-arg parser and the topology builder.
 * Stop before the two privileged TPIDR writes. No IORegistry, PSCI or MMIO. */
#include "secure_dt_host.inc"
#include <limits.h>
#include <sys/param.h>
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#define __unused __attribute__((unused))
static boot_args arguments;
static char *PE_boot_args(void) { return arguments.CommandLine; }
#pragma push_macro("__x86_64__")
#undef __x86_64__
#include "topology.inc"
#pragma pop_macro("__x86_64__")

int main(int argc, char **argv) {
    if (argc != 2 || strlen(argv[1]) >= sizeof(arguments.CommandLine)) return 2;
    memcpy(arguments.CommandLine, argv[1], strlen(argv[1]) + 1);
    _Alignas(8) unsigned char tree[16384];
    size_t n = fread(tree, 1, sizeof(tree), stdin);
    if (n == 0 || n == sizeof(tree) || ferror(stdin)) return 2;
    SecureDTInit(tree, n);
    ml_parse_cpu_topology();
    DTEntry psci;
    unsigned int len;
    const void *method;
    int declared = SecureDTLookupEntry(NULL, "/psci", &psci) == kSuccess;
    if (declared && (SecureDTGetProperty(psci, "method", &method, &len) != kSuccess ||
                     len != 4 || memcmp(method, "smc", 4))) return 4;
    const ml_topology_info_t *t = &topology_info;
    printf("%u %u %u %d %d %d\n", t->num_cpus, t->num_clusters, t->boot_cpu->cpu_id,
           cpu_config_correct, cpu_config_modified, declared);
    for (unsigned i = 0; i < t->num_cpus; i++) {
        const ml_topology_cpu_t *cpu = &t->cpus[i];
        const ml_topology_cluster_t *cl = &t->clusters[cpu->cluster_id];
        if (ml_get_cpu_number(cpu->phys_id) != (int)i ||
            ml_get_cluster_number(cpu->phys_id) != (int)cpu->cluster_id ||
            cpu->cpu_id != i || !(cl->cpu_mask & (1ULL << i)) || cpu->cluster_type != cl->cluster_type)
            return 5;
        printf("%u %u %u %u %u %u %llu\n", cpu->phys_id, cpu->cluster_id,
               cpu->die_cluster_id, cpu->cluster_core_id, cpu->cluster_type,
               cl->die_cluster_id, (unsigned long long)cl->cpu_mask);
    }
    return 0;
}
