# NativeMetal to Mesa IR3 on a host CPU

## Inputs and scope

The target is the **Mesa compiler profile** for an A840 with three active slices. The hardware is still unqualified. The [OPD2511 device tree](ANDROID_GPU.md) provides the family ID `0x44050a01`. There is no observation of the active mask. [Mesa's profile](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/common/freedreno_devices.py#L1396-L1414) is `0xffff44050a31` with six CCUs. The tests use synthetic `0x44050a31` and compare the selected record to the named `Adreno (TM) 840` entry.

[NativeMetal's A840 compiler](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/air_to_nir_cabi.cpp#L221-L299) takes a null device and an explicit compiler profile. The local [selector correction](air_profile.py) rejects the fallback to A750 and revises all four compiler cache identifiers. It is applied to a separate copy before compilation. The tests require rejection of the unqualified family, one and two slices, and A830. The upstream compiler still uses its own preamble and alias choices. No value is published to a live driver.

[ramp.ll](ramp.ll) generates a clip-space triangle from the vertex ID and passes two coordinates to a fragment gradient. A second input changes just the fragment's blue-channel constant. [fill.ll](fill.ll) is a compute fixture with a single output and a 64×1×1 workgroup. The same bitcode is also tested inside a [locally generated parser container](frontend.py). These are original LLVM IR files with AIR-style metadata, assembled by `llvm-as-22`. They provide no Apple compiler, authentic system shader, Metal runtime, hardware execution or display evidence.

The [host client](ir3_probe.cpp) checks the production NativeMetal C API and compiler reflection. The [backend](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/ir3_pipeline.cpp#L1619-L1642) calls Mesa for IR3 shader variants. The test invokes [Mesa's standalone decoder](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/isa/ir3-disasm.c) by both name and exact chip ID. It compares decoded instruction words to the binary produced. The decoder and compiler share their ISA definitions, so this cannot establish hardware correctness.

## Scope of the additional compiler pass

[The NativeMetal pipeline](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/ir3_pipeline.cpp#L498) calls a pass absent from the register-header pin. [ir3_pass.py](ir3_pass.py) extracts the MIT-licensed C file from patches 0013 and 0015 of [Joonhoe Kim’s mesa-a8xx tree](https://github.com/joonhoekim/mesa-a8xx/tree/12821ca8b24ce73929d1df7d1c84206568437843/patches). It checks both patches, the declaration and the resulting file. This is a separately sourced compatibility experiment. We have no evidence of which implementation the original NativeMetal author used. Only the private compiler receives its declaration and additional object. Its cache revision includes `sc15`.

[ir3_tables.c](ir3_tables.c) checks the linked transformation on direct tables and on tables copied to a local variable. It counts conditional selects, specializes every index of length 2, 9 and 16, then uses Mesa constant folding to check 54 values. Lengths 1 and 17, partial copies and subsequent writes remain untransformed in six controls. The tests run the NIR validator with assertions enabled.

## Measured host result

The eight compilations yielded 1,792 bytes of IR3, including padding. The decoder checks all 224 words, including repeated offsets printed for branch labels. A fresh process reproduced the shader, disassembly, NIR, linkage and cache observations. All eight cold misses and warm hits matched their original shader and immediate payload. The 368 upstream disassembler cases and 12 delay cases are separate regression tests. None of the 368 upstream cases names A840.

| Fixture | IR3 bytes each | Observation |
| --- | ---: | --- |
| Vertex and unchanged vertex | 256 | Identical bytes, two varying components linked |
| Fragment and changed fragment | 256 | Only word 4 changed from 0.125 to 0.375 |
| Linear fill and parser container | 128 | Matching IR3 for the same bitcode |
| [Two-dimensional fill](ir3_grid.ll) and cropped viewport | 256 | Two comparisons and a branch around the storage write in both variants |

The [Mesa compiler](https://gitlab.freedesktop.org/mesa/mesa/-/blob/85fda3b36405bcaea8bffc64aa4f2651dc90770d/src/freedreno/ir3/ir3_compiler.c#L416-425) reports 65,535 workgroups per axis and 1,024 invocations per group for this synthetic profile. A full frame in the linear parser example would need 127,200 groups on one axis. That case is excluded from full-frame use. The 16×16 fixture covers 3392×2400 pixels with 212×150 groups. Its last byte ends at offset 32,563,200 exclusive. The 3391×2399 control keeps the same 3,392-pixel pitch and excludes 5,791 lanes by construction. These counts describe the geometry and observed compiler output. There is no claim about pixels rendered on hardware.

## Apple compiler input

[CI run 52151065547](https://github.com/elyue-0/opd2511-build/actions/runs/52151065547) used Xcode 26.6 and the installed Metal compiler to build our [MSL kernel](opd_grid.metal) with Metal 3.0. The [SDK receipt](../build_host/vz_compile/52151065547.json) pins the 4,860-byte ZIP. Supply that local artifact with the optional --sdk-artifact flag below. [The reader](ir3_apple.py) checks the archive, compiler revision, source, library, embedded HASH field and 3,328-byte AIR wrapper. It uses the unmodified 4,004-byte library and the wrapped module separately. Neither input comes from a system shader.

At a requested 16×16×1 workgroup, the two Apple inputs and the independent LLVM grid produce byte-identical optimized NIR and 256-byte IR3. IR3 SHA-256 is 3972f7fb73c9b03aa9b9ae8f6837f13d0bc71cc15400a45c8b15bc2e59e8c083. The Apple buffer is reflected as read-write, unlike the LLVM fixture's write-only declaration. The shader code comparison does not imply equal binding permissions. Mesa numbers each compilation separately. Only those five program ordinals are normalized when comparing the two Apple assembly listings. Original hashes and the full fresh-process comparison are retained.

An 8×8×1 control produces 424×300 groups, the same constants and a single changed byte in the shift instruction, from 4 to 3. The complete suite checks 11 shader outputs, 320 instruction slots including padding, 11 distinct cache keys and 7 rejections including a changed Apple module. All eight earlier cases match the run without the optional input. This covers host compilation only. The target ID and runtime bindings remain unverified on OPD2511.

## Offline reproduction

The private WSL directory contains one Mesa archive and a separate source tree. [ir3_source.py](ir3_source.py) checks the commit in the archive metadata, reconstructs the full Git tree with file modes and symlinks, and verifies the four profile inputs against [sources.json](sources.json). A cold extraction uses the public [mirror snapshot](https://github.com/chaotic-cx/mesa-mirror/tree/85fda3b36405bcaea8bffc64aa4f2651dc90770d). The NativeMetal arguments may both point to one local checkout at `5620c1960cfd2d2fb6588a87cbf409ea61e52134`. The archived run reused the existing `a840` mirror and added only [air_to_nir.cpp](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/air_to_nir.cpp) and [air_cache.cpp](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/air-to-nir/src/air_cache.cpp). All compiler sources are digest checked.

```sh
d=$(realpath ../round4/a11)
pin=85fda3b36405bcaea8bffc64aa4f2651dc90770d
x="$d/ir3-$pin"
passes=$(realpath ../round4/main/solo-8659820/nir)
localpy="$x/env/usr/lib/python3/dist-packages"
export PYTHONPATH="$localpy:$d/gen-env/compiler/usr/lib/python3/dist-packages"
if ! test -d "$x/mesa"; then
    python3 -B graphics_stack/ir3_source.py "$x/mesa" --archive "$x/mesa-$pin.tar.gz"
fi
python3 -B graphics_stack/ir3_compile.py \
  --meson "$localpy/bin/meson" --mesa "$x/mesa" --native-metal "$d/a840" \
  --supplement "$x/supplemental" --nir-patches "$passes" --cache "$x/build" --output "$x/recheck"
python3 -B -m unittest discover -s graphics_stack -v
```

Point `passes` at the two unmodified patches listed in [ir3_pass.py](ir3_pass.py). Use a new output directory for each run. For the Apple comparison append --sdk-artifact followed by the saved ZIP path, and set OPD_SDK_ARTIFACT to that path for the additional fixture tests. The scripts use Python 3.12, Clang and LLVM 22, Bison, Flex, Ninja, Mako, MarkupSafe, PyYAML, Meson and packaging. The two private pure-Python wheels were verified against [Meson 1.9.1](https://pypi.org/project/meson/1.9.1/#files) and [packaging 25.0](https://pypi.org/project/packaging/25.0/#files). Nothing is installed globally.

[ir3_build.py](ir3_build.py) limits the private build to three parallel jobs. Only compiler tests and the disassembler are requested. Meson dependency downloads are disabled. Reuse requires the same source tree, source path, compiler, tools, generator versions, configuration and targets. The C++ key also includes the verified Mesa products, NativeMetal revision, staged source bytes and flags. Product digests guard the cached objects. Use a fresh cache root when changing system headers, libraries or their ABI. The shader tests use a new private cache inside each output directory. Capture flags are removed for the cold and warm cache comparison. Module hash verification stays on.
