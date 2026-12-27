// Isolated test caller for the checked SecureDT implementation and PE source.
// Only boot-argument input comes from the existing host adapter.
#include "pe_host.inc"

int main(int argc, char **argv) {
    if (argc != 2 || sizeof(unsigned long) != 8) return 2;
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
