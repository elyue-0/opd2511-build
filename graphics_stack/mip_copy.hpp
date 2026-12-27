// CPU observation only. Both branches are extracted from the pinned ObjC++
// method, ending before resource access tracking, retention and the FFI call.
#ifndef GRAPHICS_STACK_MIP_COPY_HPP
#define GRAPHICS_STACK_MIP_COPY_HPP
#include "pm4_a740/descriptors_a740.h"

using NSUInteger = unsigned long;
using BOOL = bool;
// Test-only symbolic texture types for the generated non-3D guard.
enum TestTextureType { TestArray, MTLTextureType3D };
#ifdef __OBJC__
// ARC syntax check on an Apple target, without pulling in an Apple SDK.
__attribute__((objc_root_class)) @interface Descriptor
@property(readonly) NSUInteger width, height;
@property(readonly) TestTextureType textureType;
@end
__attribute__((objc_root_class)) @interface NMV2Texture {
    @public
    Descriptor *_desc;
#else
struct NMV2Texture {
    struct { NSUInteger width, height; TestTextureType textureType = TestArray; } _desc;
#endif
    struct { uint64_t size_bytes; } _res;
    uint32_t _layerSizeBytes;
    NSUInteger _bytesPerRow;
    NmA740LinearMipLayout _mipLayout;
#ifdef __OBJC__
    NSUInteger _baseMipLevel;
    uint16_t _layout;
    BOOL _gpuReadOnly, _hasMipLayout;
}
@end
#else
    NSUInteger _baseMipLevel = 0;
    uint16_t _layout = NM_LAYOUT_LINEAR;
    bool _gpuReadOnly = false, _hasMipLayout = true;
};
#endif
struct Origin { NSUInteger x, y, z; };
struct Size { NSUInteger width, height, depth; };
struct Span { uint64_t src, dst, length; };

extern "C" uint32_t nm_v2_is_bc_format(uint16_t);
extern "C" uint32_t nm_v2_block_height(uint16_t);

static Span observe(bool patched, NMV2Texture *s, NMV2Texture *d,
                    uint16_t sFmtFast, uint16_t dFmtFast, NSUInteger sourceSlice,
                    NSUInteger destinationSlice, NSUInteger sourceLevel = 0,
                    Origin sourceOrigin = {}, NSUInteger samples = 1) {
    const NSUInteger sSamples = samples, dSamples = samples, destinationLevel = 0;
    const Origin destinationOrigin{};
    const Size sourceSize{s->_desc.width, s->_desc.height, 1};
    if (patched) {
#include "after.inc"
    } else {
#include "before.inc"
    }
    return {};
}
#endif
