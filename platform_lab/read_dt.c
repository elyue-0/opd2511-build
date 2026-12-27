// Reuse the existing host ABI and original XNU SecureDT reader, with a separate stdin contract.
#define main existing_boot_args_test
#include "../adt/host-check.c"
#undef main

int read_bank(unsigned char *out) {
  _Alignas(8) unsigned char tree[0x3001];
  size_t size = fread(tree, 1, sizeof tree, stdin);
  if (ferror(stdin) || !size || size == sizeof tree) return 1;
  SecureDTInit(tree, size);
  lookup("/options");
  DTEntry root = lookup("/"), io = lookup("/arm-io");
  if (num(root, "#address-cells", 4) != 2 || num(root, "#size-cells", 4) != 2 ||
      num(io, "#address-cells", 4) != 2 || num(io, "#size-cells", 4) != 2) return 9;
  DTEntry chosen = lookup("/chosen");
  if (num(chosen, "nvram-bank-size", 4) != 8192 ||
      num(chosen, "nvram-bank-count", 4) != 1 ||
      num(chosen, "nvram-current-bank", 4) != 0) return 2;
  memcpy(out, get(chosen, "nvram-proxy-data", 8192), 8192);
  return 0;
}
