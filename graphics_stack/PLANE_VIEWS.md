# A840 depth and stencil array views

[plane_views.patch](plane_views.patch) corrects the TILE6_3 array range in NativeMetal's [Objective-C++ texture-view method](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L14649-L14689). The patch is staged only in the test output. No kernel interface, compiler cache, emitter, boot image or upstream test is modified.

## Reproduced behavior

The depth and stencil planes of a `Depth32Float_Stencil8` array alternate in each slice. A view starting at layer `i` has byte offset `i × layerStride + planeOffset`. Its span through `n` layers is `(n − 1) × layerStride + planeBytes`. This includes the intervening gaps and ends at the final selected plane.

The original method passes one depth layer's byte count to [resource creation](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L14719-L14790) even when the [texture descriptor](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L14969-L14999) retains all layers. It also assumes the minimum depth pitch. For example, a synthetic 3392×2400 single-sample surface has 32,563,200 depth bytes and 8,294,400 stencil bytes per slice. Taking depth layers 1 through 3 of a four-layer array starts at byte 40,857,600. The correct span is 114,278,400 bytes. The original span is 32,563,200 bytes.

The patch uses the existing [stencil-plane helper](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/ubwc_a740.cpp#L672-L702) with the actual depth row pitch. For a further same-format subview of a shortened D32 or S8 array it checks the exact final plane size before slicing. Ordinary full-stride arrays retain their original path.

| Host check | Original | Patched |
| --- | --- | --- |
| Byte range and pitch matched the planner | 63 / 180 | 180 / 180 |
| Last single-layer subview accepted within multi-layer ranges | 0 / 108 | 108 / 108 |
| Standalone D32 and S8 control views correct | 180 / 180 | 180 / 180 |

These checks overlap. The 117 original mismatches comprise 27 depth arrays with minimum pitch and 90 extra-pitch fixtures. For the 90 minimum-pitch cases every descriptor word is unchanged, even where the byte span was wrong. For the remaining 90 the depth pitch or stencil base changes. The matrix uses 64×64, 257×129 and 3392×2400, sample counts 1, 2 and 4, two pitches, both planes and five first-layer/count pairs. Empty or out-of-range slices, inconsistent strides, one-byte-short ranges and unsupported D32FS8 UBWC4 remain rejected by the patched tests.

The unmodified [Rust planner](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/metal-plan/src/layout.rs#L484-L522) validates a single layer. The harness checks full array extent independently. The [registry](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/metal-plan/src/resource.rs#L788-L944) accepted 160 root → plane → child chains, preserved aliasing and charged each root once. Twenty fixtures used one of two oversized four-layer 3392×2400 4×MSAA roots, 651,264,000 or 661,094,400 bytes. Both exceed the default 536,870,912-byte planner cap. All 20 were rejected before view registration. This cap is a library default. No board memory budget was measured.

## Device and shader scope

The [prior report](README.md#results-and-limits) records Adreno840v2, family `0x44050a01` and UBWC mode 6. The slice mask remains unknown. The runner recompiles the [Mesa device table](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common/freedreno_devices.py#L1396-1414) and requires a lookup miss for that bare family. The synthetic `0x44050a31` record has three slices, six CCUs, 96×32 tile alignment and 32 KiB compute shared memory. It exercises the Gen8 branch only. The older [TurnipMetal and AdrenoMetal targets](README.md#choosing-source-dependencies) have their own compiler and device interfaces.

The test passes texture names to the [AIR reflection parser](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/air_to_nir_cabi.cpp#L565-L609), maps the resulting Metal type with the UMD helper, calls the real C++ descriptor packer and decodes both 16-word arrays with the pinned Mesa A8xx XML. Depth uses float and stencil uses uint. The test starts after Metal format selection. It supplies a synthetic address and sample count, and represents a nil result with an empty optional. A separate freestanding arm64e Objective-C++ syntax check includes the unedited branch text from each version. This does not build the Apple SDK plugin, call its view FFI, compile a shader with IR3, exercise UBWC6 or run a GPU job. Hardware and full emitter qualification remain open.

## Reproduce in WSL

Use the [existing toolchain](README.md#reproduce-in-wsl), GNU patch and a fresh output directory. The runner verifies the existing 78 files plus the Objective-C++ source at NativeMetal `5620c1960cfd2d2fb6588a87cbf409ea61e52134`. The optional historical argument verifies the earlier report digest without reading device or backup data.

```sh
d=$(realpath ../round4/a11)
export PYTHONPATH="$d/gen-env/compiler/usr/lib/python3/dist-packages"
export LD_LIBRARY_PATH="$d/rust-env/compiler/usr/lib/x86_64-linux-gnu"
python3 -B graphics_stack/plane_views.py \
  --rustc "$d/rust-env/compiler/usr/lib/rust-1.89/bin/rustc" \
  --native-metal "$d/a840" --mesa "$d/mesa" \
  --host-report "$d/host-2/result.json" --output "$d/plane-recheck"
```

Local evidence is in `../round4/a11/plane-3`. The Clang 22 host probe with assertions, ASan and UBSan produced identical bytes twice. Recompiling the C++ inputs with GCC 13.3 `-O2 -UNDEBUG` against the same Mesa lookup object also reproduced those bytes. `build.log` and `gcc.log` contain the commands. Each `observed.txt` row has 17 decimal fields followed by the original and patched descriptors in hex. The fields in order are width, height, sample count, view format, slice stride, first slice, count, new pitch, old offset, old span, old pitch, old final-child acceptance, new offset, new span, parent pitch, new child offset and new child span.

| File | SHA-256 |
| --- | --- |
| `result.json` | `a74d24a367df62c9d16afe276f5c18089a804090ee26a8ebef69cf1dc549060d` |
| `observed.txt` and `gcc.txt` | `1b4010cece4c98eecfff89a55465386cdd5a08ae1183d7e25d0d32435ef6959c` |
| `view.mm` | `5b0ce3b73d9e9505bcfa8bd6eec7e096772aca1440ceab6aa26f1bb2c6ff21a9` |
