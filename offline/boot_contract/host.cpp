// Host-only ABI adapter. The pinned upstream functions in the generated
// includes run unedited. No hardware, driver callbacks or guest execution.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <vector>

using UINT8 = uint8_t;
using UINT16 = uint16_t;
using UINT32 = uint32_t;
using UINT64 = uint64_t;
using UINTN = size_t;
using CHAR8 = char;
using BOOLEAN = bool;
using EFI_STATUS = int;
#define STATIC static
#define VOID void
#define CONST const
#define STATIC_ASSERT static_assert
#define OFFSET_OF offsetof
#define SIZE_256MB 0x10000000ULL
#define SIZE_2MB 0x200000ULL
#define SIZE_16KB 0x4000ULL
#define EFI_PAGE_SIZE 4096ULL
#define EFI_PAGE_MASK 4095ULL
#define MAX_UINT64 UINT64_MAX
#define MIN(a,b) ((a)<(b)?(a):(b))
#define MAX(a,b) ((a)>(b)?(a):(b))
#define ALIGN_VALUE(n,a) (((n)+(a)-1)&~((a)-1))
#define TRUE true
#define FALSE false
#define ZeroMem(p,n) memset(p,0,n)
#define CompareMem memcmp
constexpr int EFI_SUCCESS=0, EFI_LOAD_ERROR=1, EFI_UNSUPPORTED=3;
#define EFI_ERROR(s) ((s)!=EFI_SUCCESS)
template<typename T> T unaligned(const T *p) { T x; memcpy(&x,p,sizeof x); return x; }
#define ReadUnaligned32 unaligned
#define ReadUnaligned64 unaligned
#include "darwin.inc"

static_assert(sizeof(boot_args)==sizeof(DARWIN_BOOT_ARGS));
#define FIELD(x,y) static_assert(offsetof(boot_args,x)==offsetof(DARWIN_BOOT_ARGS,y) && \
                                 sizeof(boot_args::x)==sizeof(DARWIN_BOOT_ARGS::y))
FIELD(Revision, Revision);
FIELD(Version, Version);
FIELD(virtBase, VirtualBase);
FIELD(physBase, PhysicalBase);
FIELD(memSize, MemorySize);
FIELD(topOfKernelData, TopOfKernelData);
FIELD(Video, Video);
FIELD(machineType, MachineType);
FIELD(deviceTreeP, DeviceTree);
FIELD(deviceTreeLength, DeviceTreeLength);
FIELD(CommandLine, CommandLine);
FIELD(bootFlags, BootFlags);
FIELD(memSizeActual, MemorySizeActual);

// A read-only IORegistry containing only root, arm-io and their cells/ranges.
// No custom resolvers. Unused paths abort rather than returning successes.
using UInt32 = uint32_t;
using UInt64 = uint64_t;
using SInt64 = int64_t;
using IOPhysicalAddress = UInt64;
using IOPhysicalLength = UInt64;
using OSSymbol = int;
const OSSymbol address=0, length=1, ranges=2, persist=3;
auto gIODTAddressCellKey=&address, gIODTSizeCellKey=&length;
auto gIODTRangeKey=&ranges, gIODTPersistKey=&persist;
constexpr int gIODTPlane=0;
struct OSObject { virtual ~OSObject()=default; void release(){} };
struct OSData: OSObject {
    UInt32 *p, size;
    OSData(UInt32 *ptr, UInt32 bytes):p(ptr),size(bytes){}
    UInt32 getLength() { return size; }
    void *getBytesNoCopy() { return p; }
};
struct OSNumber: OSObject { UInt32 unsigned32BitValue(){ std::abort(); } };
struct IORegistryEntry: OSObject {
    IORegistryEntry *parent;
    OSData a,s,r;
    IORegistryEntry(IORegistryEntry *par,UInt32 *fields,UInt32 *bus):
        parent(par),a(fields,4),s(fields+1,4),r(bus,24){}
    OSObject *getProperty(const OSSymbol *key) {
        if (key==gIODTAddressCellKey && *a.p) return &a;
        if (key==gIODTSizeCellKey && *s.p) return &s;
        if (key==gIODTRangeKey && r.p) return &r;
        return nullptr;
    }
    OSObject *copyProperty(const OSSymbol *key) { return getProperty(key); }
    IORegistryEntry *copyParentEntry(int) { return parent; }
    void retain(){}
};
using IODTCompareAddressCellFunc=SInt64 (*)(UInt32,UInt32*,UInt32*);
struct Resolver { IODTCompareAddressCellFunc compareFunc; };
struct Resolvers { int lock; unsigned count; Resolver *resolvers; } *gIODTResolvers;
#define IOLockLock(x) std::abort()
#define IOLockUnlock(x) std::abort()
#define OSSafeReleaseNULL(x) do { if (x) (x)->release(); (x)=nullptr; } while(0)
#define OSDynamicCast(type,x) dynamic_cast<type*>(x)
#define panic(...) std::abort()
#define __arm64__ 1
#include "iodt.inc"

int main(int argc, char **argv) {
    if (argc!=2) return 1;
    std::ifstream file(argv[1],std::ios::binary|std::ios::ate);
    if (!file || file.tellg()<=0 || file.tellg()>std::streamoff(KERNEL_LIMIT)) return 2;
    std::vector<UINT8> bytes(file.tellg());
    file.seekg(0);
    if (!file.read(reinterpret_cast<char *>(bytes.data()),bytes.size())) return 3;
    KERNEL k;
    if (ParseKernel(bytes.data(),bytes.size(),&k)!=EFI_SUCCESS) return 4;
    std::cout << k.Base << ' ' << k.End << ' ' << k.Entry << ' ' << k.Count << '\n';
    UINT64 pa, n;
    while (std::cin>>pa>>n) {
        LAYOUT l;
        PlaceImage(pa,&k,n,0,0,0,0,&l);
        std::cout << l.Args << ' ' << l.Tree << ' ' << pa+l.Used;
        UInt32 fields[4], bus[6], reg[8];
        for (auto &v:fields) if (!(std::cin>>v) || (v && v!=2)) return 5;
        for (auto &v:bus) if (!(std::cin>>v)) return 6;
        for (auto &v:reg) if (!(std::cin>>v)) return 7;
        IORegistryEntry root(nullptr,fields,nullptr), soc(&root,fields+2,bus);
        UInt32 a,s,ra,rs;
        IODTGetCellCounts(&root,&rs,&ra);
        IODTGetCellCounts(&soc,&s,&a);
        std::cout << ' ' << ra << ' ' << rs << ' ' << a << ' ' << s;
        // Use the original CellsValue and the stride from IODTResolveAddressing.
        // Never send incomplete tuples to the range walker.
        for (unsigned i=0; i<2; ++i) {
            UInt32 *p=reg+i*(a+s);
            std::cout << ' ' << CellsValue(a,p) << ' ' << CellsValue(s,p+a);
        }
        if (a==2 && s==2 && ra==2 && rs==2) {
            for (unsigned i=0; i<2; ++i) {
                IOPhysicalAddress phys;
                IOPhysicalLength size;
                if (!IODTResolveAddressCell(&soc,reg+4*i,&phys,&size)) return 8;
                std::cout << ' ' << phys << ' ' << size;
            }
        }
        std::cout << '\n';
    }
}
