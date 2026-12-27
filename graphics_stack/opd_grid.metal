// Original companion to ir3_grid.ll for an offline macOS compiler comparison.
#include <metal_stdlib>
using namespace metal;

kernel void opd_grid(device uint *pixels [[buffer(0)]],
                     uint2 pos [[thread_position_in_grid]]) {
    if (pos.x < 3392u && pos.y < 2400u)
        pixels[3392u * pos.y + pos.x] = 0xff345678u;
}
