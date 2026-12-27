# OPD2511 Adreno 840 v2 evidence

The archived Android display log identifies Qualcomm Adreno (TM) 840, OpenGL ES 3.2 and driver `V@0842.41`. The archived FDT and [OPPO's v2 GPU description](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-devicetree/gpu/canoe-v2-gpu.dtsi#L6-L14) agree on `Adreno840v2`, `0x44050a01` and `qcom,adreno-gpu-gen8-2-1`. The [KGSL compatible match](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno.c#L578-L606) selects the [Gen8.2.1 hardware scheduler table](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno-gpulist.h#L3531-L3575). The platform inventory contains KGSL and the LPAC and user IOMMU nodes. The exact installed kernel module build ID is unknown.

The [CanoeP v2 base](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/kernel_platform/qcom/opensource/devicetree/qcom/canoep-v2.dtsi#L6-L12) shares ID 661, revision 0x20000 with the [v2 GPU overlay](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-devicetree/gpu/canoe-v2-gpu.dts#L17-L26) and archived tree. Four pairs overlap. The audit leaves the exact overlay unassigned. The base [v1 GPU settings](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-devicetree/gpu/canoe-gpu.dtsi#L32-L55) and [SG variant](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-devicetree/gpu/canoep-sg-v2-gpu.dts#L22-L32) are distinct.

## Slices, memory and compiler selection

KGSL declares [three physical slices](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno_gen8.h#L16-L22). Its [active count](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno_gen8.c#L988-L1017) uses the inclusive bit field 3 through 0 and enters chip ID bits 7 through 4. [GMEM](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno_gen8.c#L3338-L3349) scales by 6 MiB per active slice. The archived data lacks an active mask and runtime chip ID. The 64 MiB UCHE alignment specifies alignment only.

| Hypothetical active count | KGSL chip ID | GMEM | Exact [pinned Mesa profile](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common/freedreno_devices.py#L1396-L1414) |
| --- | --- | --- | --- |
| 1 | `0x44050a11` | 6 MiB | None |
| 2 | `0x44050a21` | 12 MiB | None |
| 3 | `0x44050a31` | 18 MiB | `0xffff44050a31` |

The [reference KMD](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/adreno840/IcelandGpuPower.cpp#L1382-L1392) counts the low byte and has a three-slice fallback. The synthetic value `0x31` counts as three in that byte but one in KGSL's four-bit field. [android_profile.hpp](android_profile.hpp) accepts only an already extracted, independently observed field, matching chip ID and matching GMEM. Its output is a compiler lookup key only. No runtime driver calls it. The prior [AIR selector comparison](README.md#results-and-limits) rejects unqualified A840 inputs instead of compiling against the upstream A750 fallback.

## Frequency evidence

All 72 [power-level entries](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-devicetree/gpu/canoe-v2-gpu-pwrlevels.dtsi) matched the archived FDT by bin, index and frequency. [KGSL chooses the first matching bin](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno.c#L901-L970) with a [runtime speed-bin value](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno.c#L1489-L1504). The archive records the cell name. Its value and the selected bin are unknown.

| Selector | Levels | Table range, MHz | Initial index | Initial entry, MHz |
| --- | ---: | ---: | ---: | ---: |
| `0xdd` | 16 | 160–1050 | 13 | 222 |
| `0xfc` | 18 | 160–1200 | 15 | 222 |
| `0x111` | 19 | 160–1300 | 16 | 222 |
| Final SKU wildcard | 19 | 160–1300 | 16 | 222 |

The initial entry is configuration data. Actual clock, effective peak, thermal limits and macOS power management remain unmeasured.

## User-space publication

Record the family ID, revision, driver string, 14 selected Android GL extensions and table values as diagnostic metadata. **Keep NativeAdreno device publication on hold.** The checker compares all 12 field names in the C and Rust device-info records. It emits no device-info structure.

| Evidence | Publication boundary |
| --- | --- |
| FDT UBWC mode 6 maps to [KGSL UBWC 6.0](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/include/uapi/linux/msm_kgsl.h#L246-L251). The minimum access length is 32 bytes. The [memory property](https://github.com/oppo-source/android_kernel_oppo_sm8850/blob/6e9dd7c9bc953b000eca61447debd4ac1350fae1/include/soc/qcom/of_common.h#L17-L33) has value 8, which leaves the [KGSL default highest bank bit](https://github.com/oppo-source/android_kernel_modules_and_devicetree_oppo_sm8850/blob/9c00d76025550b3e60b25ea1e210cf3160540f6c/vendor/qcom/opensource/graphics-kernel/adreno_gen8.c#L889-L900) at 16. | Keep native encoder version, bank bit, swizzle and macrotile fields unadvertised pending a validated native layout. The reference swizzle 6 and macrotile mode 1 have no independent confirmation here. |
| KGSL declares IO coherence, LPAC, AQE, hardware fences and preemption. | The [NativeAdreno flag values](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/backend-xnu-adreno/src/abi.rs#L95-L98) are `CLIENT_IOVA=1` and `CACHED_COHERENT=2`. Neither native mapping contract is proven. GMEM and UCHE bases and the client VA window remain unknown. |
| Android advertises ASTC, S3TC, RGTC, BPTC, texture views, stencil, image atomics and other extensions. | [NativeMetal's advertised families](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L33396-L33430), BC and ASTC support require native compiler, resource and execution evidence. No Metal family or acceleration capability qualifies from these observations. |

## Offline reproduction

```sh
python3 -B graphics_stack/android_gpu.py
python3 -B -m unittest discover -s graphics_stack -v
```

[Source pins](android_gpu_sources.json) cover three reused base DTS files and twelve public graphics and memory inputs. The checker verifies the phase-0 manifest and only reads `live.dtb` and `extended.txt` from it. It uses the project's pinned UniXNU parser and previous compiler report. Use `--help` for moved source roots. There is no network, live device, firmware, register access or command submission in the verifier. The ten tests included an arm64e Clang syntax check with ten new static assertions and the original six host controls.

Two runs produced identical JSON in `../round4/a11/oppo/android-gpu.json` with SHA-256 `99ef244c64546fabfed92b4f8a1f17a0919b62b2d865c24064990e38ef84fabd`. The independent test log is `../round4/a11/oppo/controls.log`.
