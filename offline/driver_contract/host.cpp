// Read-only QEMU capture -> host adapters -> pinned source excerpts.
// No scheduling, driver registration, register values or map successes.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>
using SInt32 = int32_t;
using UInt32 = uint32_t;
using OSSymbol = char;
using std::string;
template<class T> using OSSharedPtr = std::shared_ptr<T>;
struct OSObject { virtual ~OSObject()=default; void release(){} };
struct OSData : OSObject {
    string bytes;
    unsigned size;
    explicit OSData(string v):bytes(v),size(v.size()){}
    explicit OSData(unsigned n):size(n){} // shape only, no proxy data
    void *getBytesNoCopy() {
        if (bytes.size()!=size) std::abort();
        return bytes.data();
    }
    unsigned getLength() const { return size; }
    static OSSharedPtr<OSData> withBytesNoCopy(void *p, unsigned n) {
        return std::make_shared<OSData>(string(static_cast<char *>(p),n));
    }
};
struct OSString : OSObject {
    string s;
    explicit OSString(string v):s(v){}
    const char *getCStringNoCopy() const { return s.c_str(); }
    unsigned getLength() const { return s.size(); }
    char getChar(unsigned i) const { return s.at(i); }
    static OSString *withCString(const char *) { std::abort(); }
};
struct OSCollection : OSObject {};
struct OSIterator : OSObject { OSObject *getNextObject(){ std::abort(); } };
struct OSCollectionIterator {
    static OSIterator *withCollection(OSCollection *) { std::abort(); }
};
#define OSDynamicCast(T,p) dynamic_cast<T*>(p)
#define LIBKERN_RETURNS_RETAINED
constexpr int gIODTPlane=0;
constexpr auto gIODTNameKey="name", gIODTCompatibleKey="compatible";
constexpr auto gIODTTypeKey="device_type", gIODTModelKey="model", gIONameMatchKey="IONameMatch";
struct IORegistryEntry : OSObject {
    static inline std::map<string,IORegistryEntry*> nodes;
    std::map<string,OSSharedPtr<OSObject>> properties;
    OSObject *getProperty(const char *key) const {
        auto it=properties.find(key);
        return it==properties.end() ? nullptr : it->second.get();
    }
    OSObject *copyProperty(const char *key) const { return getProperty(key); }
    static IORegistryEntry *fromPath(const string &path, int) {
        auto it=nodes.find(path);
        return it==nodes.end() ? nullptr : it->second;
    }
    IORegistryEntry *childFromPath(const char *key,int plane) { return fromPath("/"+string(key),plane); }
    virtual bool compareName(OSString*,OSString**) const { std::abort(); }
    bool compareNames(OSObject*, OSString** =nullptr) const;
};
struct IOService : IORegistryEntry {
    virtual IOService *probe(IOService*,SInt32*);
    void setProperty(const char *key,OSData *value) {
        properties[key]=std::make_shared<OSData>(*value);
    }
};
struct IOPlatformExpertDevice : IOService { bool compareName(OSString*,OSString**) const override; };
struct IODTPlatformExpert : IOService { IOService *probe(IOService*,SInt32*) override; };
struct ArmDTPlatform : IODTPlatformExpert {
    const char *deleteList();
    const char *excludeList();
    bool hasNVRAMProxy(IOService*);
    bool configure(IOService*);
};
enum class Boundary { structure_checked, map_requested };
static string diagnostic;
static void IOLog(const char *text) { diagnostic=text; }
#define super IOService
#include "matches.inc"
#undef super
// End of the provider input predicates, before any platform side effects.
#include "structure.inc"
    throw Boundary::structure_checked;
}

struct TopologyCPU { uint32_t phys_id, cpu_id; };
struct { unsigned num_cpus; TopologyCPU cpus[1]; TopologyCPU *boot_cpu; } topology_info;
#include "cpu_ids.inc"
static bool PE_parse_boot_argn(const char *name, void *, size_t) {
    if (strcmp(name,"smp")) std::abort();
    return false; // input loader rejects captures with an smp argument
}
struct IOCPU : IOService {};
constexpr unsigned kIODirectionInOut=0, kIOMapAnywhere=1, kIOMapInhibitCache=2;
struct DeleteObject { template<class T> void operator()(T *p) const { delete p; } } OSNoRetain;
struct IOMemoryMap { uintptr_t getVirtualAddress() { std::abort(); } };
static std::vector<uint64_t> requests;
struct IOMemoryDescriptor {
    static IOMemoryDescriptor *withPhysicalAddress(uint64_t addr, uint64_t n, unsigned) {
        requests.push_back(addr);
        requests.push_back(n);
        return new IOMemoryDescriptor;
    }
    IOMemoryMap *map(unsigned) { throw Boundary::map_requested; }
};
static uint32_t read32(uintptr_t, unsigned) { std::abort(); }
static uint64_t gRedistStride, gFramesSize;
static uint32_t armcpu_gic_stride;
static uintptr_t gDist,gFrames;
static OSSharedPtr<IOMemoryMap> gDistMap,gRedistMap;
struct ArmCpu : IOCPU {
    OSSharedPtr<IOMemoryMap> distributor,redistributors;
    uintptr_t dist,redistBase;
    uint64_t redistSize;
    IOService *probe(IOService*,SInt32*) override;
    bool mapGic();
};
#include "cpu.inc"
#include "pe.inc"
static_assert(offsetof(clock_frequency_info_t,timebase_frequency_hz)==72);
static clock_frequency_info_t gPEClockFrequencyInfo;
static void publishFrequency(IOService *provider) {
#include "frequency.inc"
}

int main() {
    IOPlatformExpertDevice root;
    IOService chosen,cpus,cpu,soc,gic,defaults,options;
    std::map<string,IOService*> known={{"/",&root},{"/chosen",&chosen},{"/cpus",&cpus},
        {"/cpus/cpu0",&cpu},{"/arm-io",&soc},{"/arm-io/intc",&gic},{"/defaults",&defaults},{"/options",&options}};
    string dt,virt;
    uint32_t mpidr;
    if (!(std::cin>>dt>>virt>>mpidr>>gPEClockFrequencyInfo.timebase_frequency_hz)) return 1;
    topology_info={1,{{mpidr&0xffffff,0}},&topology_info.cpus[0]};
    string path,key;
    unsigned n;
    while (std::cin>>path>>key>>n) {
        auto *entry=known.at(path);
        IORegistryEntry::nodes[path]=entry;
        if (key=="-") continue;
        if (key=="nvram-proxy-data" || key=="nvram-bank-size") {
            entry->properties[key]=std::make_shared<OSData>(n);
            continue;
        }
        string bytes;
        for (unsigned i=0;i<n;i++) {
            unsigned b;
            if (!(std::cin>>b) || b>255) return 2;
            bytes.push_back(static_cast<char>(b));
        }
        entry->properties[key]=std::make_shared<OSData>(bytes);
    }
    ArmDTPlatform platform;
    SInt32 score=0;
    auto match=[&](const string &name) {
        platform.properties[gIONameMatchKey]=std::make_shared<OSString>(name);
        return platform.probe(&root,&score)==&platform;
    };
    // Tests the two name keys independently, not class availability or probe ordering.
    bool virtKey=match(virt), dtKey=match(dt);
    std::cout<<virtKey<<' '<<dtKey<<' ';
    if (!dtKey) { std::cout<<"no_dt_name\n"; return 0; }
    if (strcmp(platform.deleteList(),"()") || strcmp(platform.excludeList(),"()")) return 3;
    try {
        if (platform.configure(&root)) return 4;
        std::cout<<(diagnostic.find("required")!=string::npos ? "structure" : "proxy_shape")<<'\n';
        return 0;
    } catch(Boundary b) { if (b!=Boundary::structure_checked) return 5; }
    ArmCpu driver;
    if (driver.probe(&cpu,&score)!=&driver) { std::cout<<"cpu_probe\n"; return 0; }
    try {
        if (driver.mapGic()) return 6;
        std::cout<<"gic_input\n";
        return 0;
    } catch(Boundary b) { if (b!=Boundary::map_requested || requests.size()!=4) return 7; }
    // Separate projection of IOCPU::start's two timebase publication lines.
    // Does not imply that the earlier mapping request or driver start succeeded.
    publishFrequency(&cpu);
    auto *freq=dynamic_cast<OSData*>(cpu.getProperty("timebase-frequency"));
    uint32_t hz;
    if (!freq || freq->getLength()!=sizeof hz) return 8;
    memcpy(&hz,freq->getBytesNoCopy(),sizeof hz);
    std::cout<<"before_map";
    for (auto v:requests) std::cout<<' '<<v;
    std::cout<<' '<<kVirtualTimerPpi<<' '<<kSgiPpiEnable<<' '<<hz<<'\n';
}
