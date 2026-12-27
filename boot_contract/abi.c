/* Compile separately for the two target ABIs. A Windows C long is not an
 * Apple arm64e long. Host mode calls only the frozen scalar initializer. */
#include <stddef.h>
#include <stdint.h>
#ifdef XNU_ABI
#include "boot.h"
#define ARGS boot_args
#define FIELD(efi, xnu, off, n) CHECK(xnu, off, n)
_Static_assert(kBootArgsRevision2 == 2 && kBootArgsVersion2 == 2, "revision");
#else
#include "Policy.h"
#include "BoardRanges.h"
#include "BoardDenyB14.h"
#include "Window.h"
#include "Payload.h"
#define ARGS DARWIN_BOOT_ARGS
#define FIELD(efi, xnu, off, n) CHECK(efi, off, n)
#endif

#define CHECK(name, off, n) \
    _Static_assert(offsetof(ARGS, name) == (off) && \
                   sizeof(((ARGS *)0)->name) == (n), #name)
_Static_assert(sizeof(ARGS) == 0x480 && _Alignof(ARGS) == 8, "boot_args");
FIELD(Revision,         Revision,          0x000, 2);
FIELD(Version,          Version,           0x002, 2);
FIELD(VirtualBase,      virtBase,          0x008, 8);
FIELD(PhysicalBase,     physBase,          0x010, 8);
FIELD(MemorySize,       memSize,           0x018, 8);
FIELD(TopOfKernelData,  topOfKernelData,   0x020, 8);
FIELD(Video[0],         Video.v_baseAddr,  0x028, 8);
FIELD(Video[1],         Video.v_display,   0x030, 8);
FIELD(Video[2],         Video.v_rowBytes,  0x038, 8);
FIELD(Video[3],         Video.v_width,     0x040, 8);
FIELD(Video[4],         Video.v_height,    0x048, 8);
FIELD(Video[5],         Video.v_depth,     0x050, 8);
FIELD(MachineType,      machineType,       0x058, 4);
FIELD(DeviceTree,       deviceTreeP,       0x060, 8);
FIELD(DeviceTreeLength, deviceTreeLength,  0x068, 4);
FIELD(CommandLine,      CommandLine,       0x06c, 1024);
FIELD(BootFlags,        bootFlags,         0x470, 8);
FIELD(MemorySizeActual, memSizeActual,     0x478, 8);

#ifdef HOST_PROBE
#include <stdio.h>
#include <string.h>
int main(void) {
    UINT64 base;
    for (;;) {
        size_t n = fread(&base, 1, sizeof(base), stdin);
        if (!n && feof(stdin)) return 0;
        if (n != sizeof(base) || !base || (base & (OPD_ENTRY_BLOCK - 1)) ||
            base > OPD_IDENTITY_LIMIT - OPD_WINDOW_BYTES) return 2;
        const OPD_WINDOW w = {base, base + OPD_ENTRY_PREFIX, base + OPD_WINDOW_BYTES};
        ARGS args;
        memset(&args, 0xa5, sizeof(args));
        OpdPayloadArgs(&w, &args);
        if (fwrite(&args, sizeof(args), 1, stdout) != 1) return 3;
    }
}
#endif
