# Copying a compressed mip level on OPD2511

[NativeMetal allocates a linear slice](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L34209-L34248) with all the image levels followed by alignment padding. Its [whole-image fast path](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm#L26206-L26238) used that entire slice as the transfer length even when asked for just level zero. A caller copying one compressed image could replace the next mip level in the same slice. The planner's allocation bounds and batch CRC both passed on this longer transfer.

[mip_copy.patch](mip_copy.patch) retains the array stride for both slice offsets and bounds checks. For matching, single-sample linear compressed images with a mip chain it computes the copy length as `pitch × ceil(height / blockHeight)`. It verifies both mip capacities and both row pitches at the absolute base level. This includes row padding. Single-level images, 3D, tiled layouts, depth/stencil and MSAA keep their previous paths. A shortened final slice of a rebased view still fails the full-stride fast-path guard.

## OnePlus v1.0.0 and the A840 target

The [OnePlus release](https://github.com/yzddmr6/onepluspad-2pro-macos/releases/tag/v1.0.0) at `4c19514` moved the driver to a [separate source lock](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/pins/turnipmetal.lock.toml#L5-L7). [The build helper](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/4c19514fc7847b5dd0d81e6828c0347e28923fb3/tools/build-support/turnipmetal.py#L13-L34) uses this lock by default. At the 2026-12-27 UTC check, [TurnipMetal main](https://github.com/yzddmr6/TurnipMetal/compare/ccfdb6065efaf92800ea349ca9f4d16937202f92...49d06f611eed34d90c8dc7c4fb2e54381579f38f) was two documentation and test commits ahead. The comparison below uses the release lock.

| Source | Compiler chip ID | GPU open type |
| --- | --- | --- |
| [Prior embedded driver](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/userland/metal/shader_abi.h#L15) | `0x44050001` A830 | [`0x4133`](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/drivers/soc/gpu/Sm8750Gpu/gpu_abi.h) |
| [TurnipMetal ccfdb60](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/shader_abi.h#L15-L21) | `0x44050001` A830 | [`0x41330002`, ABI 2](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/gpu_abi.h#L10) |
| [AetherMetal 78ef592](https://github.com/AristraHane/AetherMetal/blob/78ef592d4cb89d458550615e5c1562f5c1a1d195/userland/metal/shader_abi.h#L15-L21) | `0x44050a31` A840, three slices | [`0x4133`](https://github.com/AristraHane/AetherMetal/blob/78ef592d4cb89d458550615e5c1562f5c1a1d195/drivers/soc/gpu/Sm8750Gpu/gpu_abi.h) |

All three source snapshots pin [Mesa `4104022`](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/pins/mesa.lock.toml) and [LLVM 21.1.8](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/pins/metal-compiler.lock.toml), and specify bitcode version 32023. [AetherMetal](https://github.com/AristraHane/AetherMetal/tree/78ef592d4cb89d458550615e5c1562f5c1a1d195) targets an iOS phone. The [Pad Mini recipe](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/14d30f5cd092e701890e345f2f5f80d77197d2e5/scripts/nativemetal.py#L3-L46) targets A829 and still pins `5b5e2af` for optional NativeMetal alongside its default AdrenoMetal on Turnip.

Our [NativeMetal pin](sources.json) matched `iceland/a840-main` at `5620c19`. Its [main line](https://github.com/zhangxucheng018/NativeMetal/compare/5620c1960cfd2d2fb6588a87cbf409ea61e52134...6e484f522ef620d1fa93a58a32f3f27ea054b43e) had diverged. We kept Mesa `85fda3b` and the [existing publisher](README.md#choosing-source-dependencies) at `0x4147`. OPD2511 reports [A840v2 family `0x44050a01`](ANDROID_GPU.md). Its active slice count remains unknown. None of these observations qualifies a different ABI, Mesa profile, Metal feature or accelerated display on OPD2511.

## Reproduction and coverage

The runner reads [19 small source files](turnip_sources.json) under `--turnip`, keyed by `owner/repository/commit/path`. It compares [TurnipMetal's format table](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/driver/Formats.mm#L90-L119) with [AetherMetal's](https://github.com/AristraHane/AetherMetal/blob/78ef592d4cb89d458550615e5c1562f5c1a1d195/userland/metal/driver/Formats.mm) and checks the [single-level transfer](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/driver/Transfers.mm#L122-L133) and [block-row formulas](https://github.com/yzddmr6/TurnipMetal/blob/ccfdb6065efaf92800ea349ca9f4d16937202f92/driver/Texture%2BBytes.mm#L18-L19). The 14 BC, 10 EAC/ETC2 and 42 ASTC entries map by name into the real NativeMetal schema. Each shape uses the pinned C++ layout function and Rust planner independently.

```sh
d=$(realpath ../round4/a11)
export LD_LIBRARY_PATH="$d/rust-env/compiler/usr/lib/x86_64-linux-gnu"
python3 -B graphics_stack/mip_copy.py \
  --rustc "$d/rust-env/compiler/usr/lib/rust-1.89/bin/rustc" \
  --native-metal "$d/a840" --mesa "$d/mesa" --turnip "$d/turnip" \
  --prior "$d" --output "$d/mip-recheck"
python3 -B -m unittest discover -s graphics_stack -v
```

Use a new output directory. The optional `--prior` checks the archived reports for the two earlier geometry fixes and reapplies their patches only to isolated copies. The [plane-view patch](plane_views.patch) and mip patch gave byte-identical output in either order. Its 180 prior view checks and the [BC patch](BC_COPY.md) with 172 accepted and 36 rejected inputs remain separate evidence.

Clang 22 ASan/UBSan and GCC 13 `-O2` produced identical rows on 4,232 before/after pairs. All 3,176 multi-level examples originally included mip 1 and now stop at its first byte. All 1,056 single-level controls retained the same span. For 794 shapes, distinct CPU byte markers verified the overwrite with the old length and preservation with the new one. Additional checks covered rebased child views, read-only destinations, one-byte-short backing, invalid level capacity or pitch, nonzero origins, and format mismatches. The ten existing controls passed.

| Format, extent, levels | Pitch | Original length | Patched length and mip 1 offset |
| --- | ---: | ---: | ---: |
| BC1 5×7, 3 | 64 | 4,096 | 128 |
| BC7 4080×240, 10 | 16,320 | 1,310,720 | 979,200 |
| ASTC 10×5 LDR 3392×2400, 10 | 5,440 | 3,502,080 | 2,611,200 |

The host probe extracts the exact fast-path condition and length argument, stops before resource tracking, and passes each observed span to the real Rust planner via a test adapter. It validates the serialized source and destination addresses, length, counts and CRC. The arm64e ARC check covers the extracted Objective-C++ branch with minimal declarations. The full Apple plugin, production FFI bridge and GPU execution remain untested. This run emitted no PM4 and accessed no device.

The earlier BC assertion at line 11689 passes with its emitter patch. The UMD still rejects some format or pitch changes before reaching that emitter. [Six default and four slow-sync failures](BC_COPY.md#original-failure-analysis) remain. Host traces identify stale packet offsets and changed state counts, but cache visibility, wait ordering, depth coverage, clipping and GMEM policy require independent execution evidence.

The archived `../round4/a11/mip-4/result.json` SHA-256 is `65e1ab85059cafc6819a3f0e7bc496a283ea6ceb9c637d867be2963fae561b07`. Its `rows.txt` SHA-256 is `8b2ba33694e64395397d7eb4126561b9c946cbe041fe623197d58f94085dff43`.
