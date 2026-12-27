// Compile after selecting the board's context header. Include in each A840
// producer / consumer TU. A symbol-name or class-size comparison is insufficient.
#pragma once
#include "NativeAdrenoGpuContext.h"

static_assert(GpuBufferCount == 12, "A840 requires twelve buffers including AQE");
static_assert(GpuSqeBytes == 0x20000, "A840 SQE capacity");
static_assert(GpuAqeBytes == 0x8000, "A840 AQE capacity");
static_assert(GpuPageBytes == 4096 && GpuRingBytes == 32768);
static_assert(uint64_t(GpuSqeIova) + GpuSqeBytes <= GpuAqeIova);
static_assert(uint64_t(GpuAqeIova) + GpuAqeBytes <= GpuRingIova);
static_assert(sizeof(NativeAdrenoGpuBuffer) == 24);
static_assert(__builtin_offsetof(NativeAdrenoGpuBuffer, physical) == 0);
static_assert(__builtin_offsetof(NativeAdrenoGpuBuffer, bytes) == 8);
static_assert(__builtin_offsetof(NativeAdrenoGpuBuffer, iova) == 16);
static_assert(__is_same(decltype(&NativeAdrenoGpuContextBuffers),
                        IOReturn (*)(NativeAdrenoGpuBuffer *)));
