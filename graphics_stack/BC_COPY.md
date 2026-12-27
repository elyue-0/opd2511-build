# Whole linear BC texture copies

[NativeMetal 5620c19](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/emitter.cpp#L7005-L7079) handles the compressed block geometry for buffer transfers but sends texture copies directly to a pixel-format mapper. This returns `NM_EMIT_ERR_UNSUPPORTED_FEATURE` for the original valid BC7 copy. [bc_copy.patch](bc_copy.patch) reuses the emitter's integer block aliases in a separate, staged translation unit. The public headers, Rust planner, command records and upstream tests remain unchanged.

A 4080×240 BC7 UNORM surface occupies 1020×60 blocks. The sRGB view shares the block encoding. The raw transfer therefore uses 16 bytes per block and 16,320 bytes per row, with no color conversion. A 979,200-byte extent fits exactly. Either resource one byte short fails. BC1 and BC4 use 8-byte integer blocks. Whole images with odd dimensions round each dimension up to the next block.

The patch accepts two independent linear 2D base surfaces with matching dimensions up to 16,384 texels per side. It checks direct references or the [planner's two relocations](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/rust/metal-plan/src/batch_builder.rs#L6491-L6528), read/write permissions, descriptor identity, pitch encoding, allocation lengths and address overflow. Mixed codecs or signedness, overlapping allocations, tiled layouts, UBWC, subregions and mipmap generation remain unsupported. The host tests use synthetic VAs and chip IDs. They cannot verify actual allocation ownership, GPU execution, cache coherence, pixel contents or board readiness.

## Reproduce

Use the [WSL compiler environment](README.md#reproduce-in-wsl), GNU patch and llvm-nm-22. Use a new output directory per invocation. The optional `--bgra-batch` accepts the digest-checked 448-byte synthetic output from `verify.py`.

```sh
d=$(realpath ../round4/a11)
export LD_LIBRARY_PATH="$d/rust-env/compiler/usr/lib/x86_64-linux-gnu"
python3 -B graphics_stack/bc_copy.py \
  --rustc "$d/rust-env/compiler/usr/lib/rust-1.89/bin/rustc" \
  --native-metal "$d/a840" --mesa "$d/mesa" \
  --bgra-batch "$d/host-2/command.batch" --output "$d/bc-recheck"
```

The focused run requires the upstream BC assertion failure, reproduces status −12 with the 400-byte Rust batch and requires both tests to succeed with the patch. Add `--upstream-tests` to run the original executable and all 50 named cases in separate processes, with fast synchronization enabled and disabled. It also observes the scissor test with GMEM preference. The full run writes `result.json` and exits 1 while the suite fails. A run without this option leaves `full_suite_pass` null. Repeat in a new directory with `--gcc` for the GCC optimized build. Both builds explicitly retain assertions.

## Results

The Clang 22.1.8 build uses ASan and UBSan. GCC 13.3 uses `-O2`. Both use Rust 1.89 and the same pinned sources. Neither compiler resolved the original failures. Each comparison links the same compiled test objects against both emitter builds. Only the BC assertion changes outcome.

| Synchronization | Original named cases | Patched named cases | First failing line in both full runs |
| --- | --- | --- | --- |
| Default | 43 / 50 | 44 / 50 | 7994 |
| Fast synchronization disabled | 45 / 50 | 46 / 50 | 8998 |

The 172 accepted inputs include 14 formats with four geometry pairs on A740, A750 and a synthetic A840, three exact-size allocations and the Rust batch. The harness checks 36 rejection cases plus generation and CRC errors. It inspects register state at `CP_BLIT`, source and destination VAs, integer formats, pitches, rectangles and buffer references. The patched emitter preserves the exported function names and the unrelated BGRA fixture output. No command stream is submitted.

| Rust BC7 fixture | Size | SHA-256 |
| --- | --- | --- |
| Planner batch | 400 bytes | `f576befa6e4b709894c971f6a3cfbdf4e449b9005d8aa5be058d68397c747943` |
| Default PM4 | 329 dwords | `58b4418fda77a1a5267f432e5be3089a5b19a1d4073968ced3f6c0c88916b5c4` |
| Slow PM4 | 333 dwords | `45a0920d71ebe19c3c65b3d8b43268919b2594f75ddc7ae4d88f05244ac2c4b0` |

## Original failure analysis

The line numbers refer to the pinned [test source](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/tests/pm4_a740_test.cpp). Separate local traces logged values before the original assertions. The scored runs use the original test file byte for byte.

| Line | Observation | Interpretation |
| --- | --- | --- |
| 7994 | Default invalidations occur at indices 4–6 before the sole idle wait at 8. Slow mode waits at 5 and 9. | [Fast barrier ordering](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/ib_writer.cpp#L1740) differs from the two-wait expectation. Hardware ordering remains open. |
| 8998 | One enable and three disables appear. The test requires at least four disables. | [Draw-state tracking](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/ib_writer.cpp#L486) coalesces inactive states. The count expectation appears stale. |
| 10215 | The first two A740 runs emit 4/4 tiles. A750 emits zero of eight. `NATIVE_METAL_PREFER_GMEM_1X=1` restores eight but then fails line 10320. | [A750 multi-tile fallback](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/emitter.cpp#L2877) selects system memory. The test mixes policy and clipping expectations. |
| 10978 | The final A740 compute barrier spans four words by default. Slow A750 closes with ten words. The old fixed offsets use ten and thirteen. | The decoder starts inside a packet. [Segment close](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/ib_writer.cpp#L220) requests cleaning without trailing invalidations. The fixed-tail assumption is stale. |
| 11689 | Both the independent Rust batch and original BC7 case fail before the patch. Both pass after. | Missing whole-surface block copy in the emitter. The scope is defined above. |
| 12196 | First clean at 412 follows the head write at 306. Slow mode emits clean at 304 before head at 314. | [Dirty-domain filtering](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/ib_writer.cpp#L1561) elides the first clean. Correctness depends on incoming cache state and remains open. |
| 13474 | Without active queries the depth mode changes from 0 to 1. The streams with and without query configuration agree. | [Alpha-to-coverage](https://github.com/zhangxucheng018/NativeMetal/blob/5620c1960cfd2d2fb6588a87cbf409ea61e52134/cpp/pm4-a740/src/sysmem_3d.cpp#L2220) already requests late Z. The test's blanket early-Z assumption appears stale. |

Neither an alternate synchronization setting nor a different rendering policy qualifies the default path. Do not put these host artifacts in a boot image.
