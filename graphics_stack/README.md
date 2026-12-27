# Adreno 840 offline graphics tests

The host test takes a synthetic texture through the Rust planner, the command batch wire format and the C++ A840 PM4 emitter. It also builds a compiler front-end fixture and compares the user-mode ABI to an arm64e C++ compile. It never opens a device, submits a GPU job or uses a physical framebuffer address. No generated object enters M1 or the board entry candidate.

See the [offline NativeMetal and IR3 tests](IR3.md) for linked shader variants, two-dimensional compute coverage and the separate three-slice compiler profile.

## Reproduce in WSL

Use Python 3.12 with Mako, fdtget, Clang and LLVM 22 including compiler-rt, and Rust 1.89 with its host standard library. The verifier runs rustc directly with Edition 2024. It needs no registry access. The existing isolated compiler and source directories can be reused.

```sh
python3 -B -m unittest discover -s graphics_stack
d=$(realpath ../round4/a11)
export PYTHONPATH="$d/gen-env/compiler/usr/lib/python3/dist-packages"
export LD_LIBRARY_PATH="$d/rust-env/compiler/usr/lib/x86_64-linux-gnu"
python3 -B graphics_stack/verify.py \
  --rustc "$d/rust-env/compiler/usr/lib/rust-1.89/bin/rustc" \
  --native-metal "$d/a840" --mesa "$d/mesa" \
  --kmd-sources ../m1-work/peripheral-compat-fE83Qqik/public \
  --output "$d/recheck"
```

The output directory must be new. Keep `result.json` with `build.log`. The intentional `wrong.cpp` compile failure checks detection of a swap of two equal-width fields. All stages must complete before the host result is written. Supply `--upstream-tests` in the same command to run the unmodified upstream PM4 test executable under both synchronization policies. Any failure in that suite or the isolated cases makes the command exit nonzero after writing the report. Without this option `upstream_pm4_pass` is null.

The two source arguments can point to other local checkouts. [sources.json](sources.json) pins each consumed file, including the [NativeMetal manifest](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/manifests/mesa_pin.json) for 31 XML, generator and header inputs. The four [Mesa Freedreno sources](https://gitlab.freedesktop.org/mesa/mesa/-/tree/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common) were checked against the corresponding [public Git mirror](https://github.com/chaotic-cx/mesa-mirror/tree/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common). The kernel header comes from the existing [Adreno740 pin](../peripherals/pins.json). The 78-file input set is checked before use. The verifier regenerates all 11 register headers from the locked XML and compares bytes.

The optional `--kmd-sources` argument reuses the [peripheral checks](../peripheral_contracts/README.md) and their B31 compiler, B33 headers, B42 CI records and evidence JSON. Omitting it skips the two kernel objects and five publisher constants. Set `--dtb`, `--boot`, `--evidence` or `--adreno-headers` for moved inputs. The archived DTB and GOP record are digest-checked. Leave all generated code, objects and fixtures in the output directory.

## Results and limits

* The historical device tree identifies Adreno840v2, `qcom,chipid = 0x44050a01` and UBWC mode 6. The slice mask is unknown. [Mesa's device list](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common/freedreno_devices.py) contains a three-slice A840 profile with six CCUs. The example mask `7` and ID `0x44050a31` are test inputs only.
* The [AIR selector](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/air_to_nir_cabi.cpp#L221-L258) falls back to A750 after two A840 lookup misses. Compiling that selector through profile selection and Mesa's actual table lookup reproduces Gen7 for the bare DT family. The staged overlay rejects misses and generation or slice conflicts, retains the three-slice Gen8 example and changes all four compiler cache revisions. A zero generation in the comparison means rejection. The profile test stops before IR3 creation.
* The original [LLVM IR fixture](fill.ll) exercises the pinned MTLB, bitcode and AIR metadata readers under ASan and UBSan. It checks a compute entry, two arguments, three basic blocks and a 64×1×1 workgroup. Damaged and truncated inputs are rejected. The fixture is generated locally for parsing only. No Apple shader toolchain, NIR lowering or Adreno code generation was exercised.
* The original schema, planner and XNU backend passed 4, 47 and 22 host tests respectively. The Linux backend unit tests use upstream's test transport. The [Rust wire bindings](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/backend-xnu-adreno/src/abi.rs) measured on x86-64 agreed with 332 arm64e Clang assertions for 30 records, 103 field widths and offsets, and 66 constants including 21 methods and five transport constants. This covers wire layout only. IOKit calls, the macOS Rust target and the accelerator class ABI remain untested.
* The original [scanout validator](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/metal-plan/src/layout.rs#L1468-L1497) rejects the recorded 3392×2400 geometry. The staged `opd2511` build accepts the corresponding 13,568-byte linear pitch and rejects 19 invalid fixtures. It deliberately limits this test to an owned, coherent synthetic buffer with scanout capability. The BGRX byte order is represented by BGRA8 with an unused X byte. Actual ownership, coherency and the client VA aperture remain unmeasured.
* The planner generates a 448-byte clear, barrier and present batch. The emitter produced one 330-dword segment with 149 packets. The test checks two resource relocations, clear values, stride, A8XX coordinates and cache-clean / memory-wait / idle order. It separately decodes the packed texture using A8XX XML, including the pitch in bits. Address-space generation drift and CRC damage are rejected. [PresentScanout](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/emitter.cpp#L7680-L7689) emits a barrier. DPU programming and actual scanout remain untested.
* The isolated kernel overlays reject an unsuccessful slice read, unknown topology, register readback discrepancies and unsupported SMMU aperture reports. The context checks widths before buffer allocation. The power unit rechecks before publication. Both cross-compile for arm64e and keep their previous external symbol sets. The power unit retains the existing unused `gDcvsChanges` warning. The reference KMD's MMIO, streams and power sequence have no OPD2511 authorization or hardware qualification. Its earlier stages would already touch hardware. Keep these objects out of any boot image.

## Known upstream failures

Both full [upstream PM4 runs](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/tests/pm4_a740_test.cpp) abort. Default synchronization first fails line 7994 in the A740/A750 epilogue ordering test. Disabling fast synchronization first fails line 8998 in the draw-state disable count. The helper also calls all 50 named functions individually in separate processes with their original no-argument settings. These counts exclude additional inline tests in main.

| Configuration | Isolated passes | Assertion line numbers |
| --- | --- | --- |
| Default | 43 / 50 | 7994, 8998, 10215, 10978, 11689, 12196, 13474 |
| `NATIVE_METAL_DISABLE_FAST_SYNC=1` | 45 / 50 | 8998, 10215, 10978, 11689, 13474 |

The [BC texture copy comparison](BC_COPY.md) diagnoses all seven failures and tests a separate patch for line 11689. The baseline runner continues to use the unmodified emitter. Six failures remain in the default configuration with that patch. Keep general emitter qualification on hold.

## Choosing source dependencies

| Upstream | What can be reused | Boundary |
| --- | --- | --- |
| [OnePlus Pad 2 Pro build recipe](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/tools/build-support/metal_backend.py) | Separate driver and compiler archives use [one Mesa revision](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/pins/mesa.lock.toml) and a [pinned LLVM 21.1.8](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/pins/metal-compiler.lock.toml). Keep its TurnipMetal patches with that recipe. | The [shader contract](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/userland/metal/shader_abi.h) names A830. Its [open type](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/8ba1bacd308cd8c9f370867ffa0f331450a854c4/drivers/soc/gpu/Sm8750Gpu/gpu_abi.h) is 0x4133. The pinned NativeAdreno publisher uses 0x4147. |
| [OPPO Pad Mini build script](https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release/blob/a174c8193a38f5a7b406ce035a2725fff44bfc2a/scripts/nativemetal.py) | Keeps AdrenoMetal on Turnip as its default and builds a separately selectable [NativeMetal revision](https://github.com/GuangYiDing/NativeMetal/tree/5b5e2af214cdce7d382ed4331344dbbbca9658a6). | Its target is A829. Activation and deployment still need their own compatibility checks. |
| [OPD2511 board definition](https://github.com/zhang1240/UniXNU-opd2511/blob/6219152635cf1aec95296ed3dad02e1856b3f69c/board.toml) | Board identity and memory constraints help separate models. | It provides no live GPU slice mask. |
| [Canoe power source](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/adreno840/IcelandGpuPower.cpp) and [Iceland power source](https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/package/adreno840/IcelandGpuPower.cpp) | The Canoe blob agrees with the locked kernel input. Both snapshots carry OPD2513 logging and a default three-slice device ID. | Firmware compatibility and physical memory ownership remain open. The newer Iceland source is a different blob. |
| [NativeMetal draft PR 141](https://github.com/UniXNU/NativeMetal/pull/141) | Provides the [A840 PM4 implementation](https://github.com/zhangxucheng018/NativeMetal/tree/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740) and a self-contained compiler reader used here. | The author's hardware report names OPD2513. There is no board-execution evidence for OPD2511 in this test. |

The 33 existing GPU objects still have 15 unmatched strong imports against the M1 symbol set. The accelerator constructor has only a local match. Other gaps include IOAccelerator, firmware and its size symbols, GOP handoff and the OPD2513 logger. The archived firmware comparison rejects the reference GMU and ZAP images. Keep the original platform's legal trust and firmware checks intact. Matching SQE and AQE hashes alone cannot qualify this package.

## Local evidence

Independent fresh builds in `../round4/a11/host-2` and `../round4/a11/full-3` produced identical host results after excluding the two optional suite fields. The first exited zero. The second exited one with the documented PM4 assertions. The slow synchronization fixture uses 152 packets and 335 dwords. The Rust library builds retain the upstream unused `PM4_RING_INITIAL_BYTES_CLIENT` warning.

| Data | SHA-256 |
| --- | --- |
| `host-2/result.json` | `c89f53992e01853c5a755bb890eed52c589f437f76e9ea8e5bbe58948e70cd1f` |
| `full-3/result.json` | `59e06d8bdb62f9e5f0015d4e19f5976ec7055406375ce133cb3c4ab2fbd55956` |
| Rust command batch | `5743015e9dee787b38820a40b815561c89209139eaa93334bd520d9e81379501` |
| Default PM4 words | `5248c94991c35d60b2c73e86c169791009a454cd18119bcafa746365fd1c48d1` |
| Slow PM4 words | `781795208ff124caa0bef3c139bc2928ab9d87c2eca20add0ee4f0ebba5afbe0` |
