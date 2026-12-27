// Unit harness for the patched, extracted publication blocks. No I/O Kit drivers.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "clock_info.h"

clock_frequency_info_t gPEClockFrequencyInfo;

struct sysctl_oid;
struct sysctl_req { uint64_t value; unsigned width; };
static int report(sysctl_req *req, const void *bytes, unsigned width) {
    assert(width == 4 || width == 8);
    memcpy(&req->value, bytes, width);
    req->width = width;
    return 0;
}
#define __unused __attribute__((unused))
#define SYSCTL_RETURN(req, x) report(req, &(x), sizeof(x))
#define SYSCTL_OUT(req, bytes, n) report(req, bytes, n)
#include "frequency.inc"

struct OSData {
    const void *bytes;
    unsigned size;
    static OSData *withBytesNoCopy(void *p, unsigned n) { return new OSData{p, n}; }
    void release() { delete this; }
};
template <class T> struct OSSharedPtr {
    T *value;
    OSSharedPtr(T *p) : value(p) {}
    ~OSSharedPtr() { value->release(); }
    T *get() { return value; }
};
struct Observed {
    uint64_t bus = 0, cpu = 0, counter = 0;
    void setProperty(const char *key, OSData *data) {
        uint64_t *field = nullptr;
        if (!strcmp(key, "bus-frequency")) field = &bus;
        if (!strcmp(key, "clock-frequency")) field = &cpu;
        if (!strcmp(key, "timebase-frequency")) field = &counter;
        assert(field && !*field && (data->size == 4 || data->size == 8));
        memcpy(field, data->bytes, data->size);
        assert(*field && (data->size == 4 || *field > UINT32_MAX));
    }
};
static void publish_cpu(Observed *provider) {
#include "iocpu.inc"
}
static void publish_platform(Observed *provider) {
    OSData *busFrequency;
#include "platform.inc"
}
int main() {
    auto &info = gPEClockFrequencyInfo;
    if (fread(&info, sizeof(info), 1, stdin) != 1 || fgetc(stdin) != EOF) return 2;
    Observed cpu, platform;
    publish_cpu(&cpu);
    publish_platform(&platform);
    assert(cpu.cpu == info.cpu_frequency_hz && cpu.bus == info.bus_frequency_hz);
    assert(cpu.counter == info.timebase_frequency_hz);
    assert(platform.cpu == info.bus_clock_rate_hz && !platform.bus && !platform.counter);
    for (int kind = 1; kind <= 4; kind++) {
        sysctl_req a{}, b{};
        int ra = sysctl_bus_frequency(nullptr, nullptr, kind, &a);
        int rb = sysctl_cpu_frequency(nullptr, nullptr, kind, &b);
        unsigned width = kind == 4 ? 4 : 8;
        const uint64_t bus = kind == 4 ? info.bus_clock_rate_hz : info.bus_frequency_hz;
        const uint64_t core = kind == 4 ? info.cpu_clock_rate_hz : info.cpu_frequency_hz;
        assert(ra == ((DEVELOPMENT && bus) ? 0 : ENOENT));
        assert(rb == ((DEVELOPMENT && core) ? 0 : ENOENT));
        assert(a.width == (ra ? 0 : width) && a.value == (ra ? 0 : bus));
        assert(b.width == (rb ? 0 : width) && b.value == (rb ? 0 : core));
    }
    printf("%llu %llu %llu %llu\n", (unsigned long long)cpu.bus, (unsigned long long)cpu.cpu,
           (unsigned long long)cpu.counter, (unsigned long long)platform.cpu);
}
