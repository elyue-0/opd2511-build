// Host only. Read through the pinned XNU SecureDT code, with no IORegistry or MMIO.
#include "secure_dt_host.inc"
_Static_assert(sizeof(boot_args) == 0x480 && offsetof(boot_args, deviceTreeP) == 0x60 &&
               offsetof(boot_args, deviceTreeLength) == 0x68 && offsetof(boot_args, CommandLine) == 0x6c &&
               BOOT_LINE_LENGTH == 1024, "PEXpert ABI");
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#include "cpu_props.inc"

extern int armcpu(const void *const *, const unsigned *, uint64_t);
static DTEntry node(const char *path) {
    DTEntry d;
    if (SecureDTLookupEntry(NULL, path, &d) != kSuccess) panic("missing %s", path);
    return d;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *end;
    uint64_t mpidr = strtoull(argv[1], &end, 0);
    if (*end || end == argv[1]) return 2;
    _Alignas(8) unsigned char tree[16384];
    size_t n = fread(tree, 1, sizeof(tree), stdin);
    if (!n || ferror(stdin) || fgetc(stdin) != EOF) return 2;
    SecureDTInit(tree, n);
    DTEntry cpu = node("/cpus/cpu0"), bus = node("/arm-io"), gic = node("/arm-io/intc");
    DTEntry nodes[] = {cpu, cpu, bus, gic, gic, gic};
    const char *keys[] = {"device_type", "reg", "ranges", "reg", "compatible", "redistributor-stride"};
    const void *values[6] = {0};
    unsigned sizes[6] = {0};
    for (unsigned i = 0; i < 6; ++i) {
        if (SecureDTGetProperty(nodes[i], keys[i], &values[i], &sizes[i]) != kSuccess) {
            values[i] = NULL;
            sizes[i] = 0;
        }
    }
    if (!ml_is_boot_cpu(cpu)) return 3;
    DTEntry pic, timer;
    int has_pic = SecureDTFindEntry("interrupt-controller", "master", &pic) == kSuccess;
    int has_timer = SecureDTFindEntry("device_type", "timer", &timer) == kSuccess;
    printf("%llu %llu %d %d ", (unsigned long long)ml_readprop(cpu, "reg", ML_READPROP_MANDATORY),
           (unsigned long long)ml_readprop(cpu, "timebase-frequency", ML_READPROP_MANDATORY),
           has_pic, has_timer);
    return armcpu(values, sizes, mpidr);
}
