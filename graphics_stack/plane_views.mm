// Syntax-only arm64e compilation of the exact UMD branch in an ObjC++ method.
// Opaque callbacks carry no implementation or device access.
#include "pm4_a740/ubwc_a740.h"
using BOOL = bool;
struct Range { unsigned long location, length; };
struct Resource { uint64_t gpu_va, size_bytes; };
extern uint32_t nm_v2_tex_hw_sample_count(id);
extern id recordSpan(uint64_t, uint64_t, uint32_t);
#define nil ((id)0)
__attribute__((objc_root_class))
@interface PlaneRangeCheck {
    Resource _res;
    uint32_t _layerSizeBytes;
}
- (id)check;
@end
@implementation PlaneRangeCheck
- (id)check {
    extern Range levelRange, sliceRange;
    extern unsigned long parentMips, parentSlices, viewW, viewH;
    extern uint16_t parentFmt, viewFmt;
    extern BOOL isD32PlaneView, isX32Stencil8View;
    extern uint32_t initialStride;
    const Resource parentRes = _res;
    uint32_t hwStride = initialStride;
    uint64_t viewOffset = 0, viewBytes = parentRes.size_bytes;
#include "bounds.inc"
#include VIEW_BRANCH
    return recordSpan(viewOffset, viewBytes, hwStride);
}
@end
