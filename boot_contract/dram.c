#include "dram-reader.h"

#ifndef FREESTANDING
int main(void) {
    _Alignas(8) uint8_t tree[16384];
    size_t size = fread(tree, 1, sizeof(tree), stdin);
    if (!size || size >= sizeof(tree) || ferror(stdin)) return 2;
    SecureDTInit(tree, size);
    read_dram();
    DTEntry chosen;
    void const *base, *length;
    unsigned int n;
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
        SecureDTGetProperty(chosen, "dram-base", &base, &n) != kSuccess || n != 8 ||
        SecureDTGetProperty(chosen, "dram-size", &length, &n) != kSuccess || n != 8) return 4;
    printf("%llu %llu %u %zu %zu\n", (unsigned long long)gDramBase, (unsigned long long)gDramSize,
           pmap_first_pnum, (size_t)((uint8_t const *)base-tree), (size_t)((uint8_t const *)length-tree));
    return 0;
}
#endif
