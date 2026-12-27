# Disposable enforced XNU links

The [isolated workflow](../../.github/workflows/opd2511-enforced.yml) is enabled on the development branch. No existing M1 workflow, cache key, artifact or boot image is changed. The result qualifies only a pair of native links. Signature authorization, trust loading, PID 1 and hardware handoff stay unverified.

## Local checks

Use the integrated revision containing [the native policy callbacks](../../policy_restore/native.py) from 05e0a7f. The portable tests require Python 3.11 or newer and Bash. Missing callbacks fail the tests.

~~~sh
python3 -B -m unittest -v build_replay.enforced.test_runner
~~~

The WSL replay requires the existing B33 caches, local M1 source and reference kernels, the board snapshot and the 52076903323 link and prelink archives. Run from the repository root. The default evidence path is /mnt/e/OPD2511/evidence. The default workspace is the parent of the repository.

~~~sh
mkdir -p ../round4/a12/enforced
python3 -B -m build_replay.enforced.offline \
  --scratch ../round4/a12/enforced > ../round4/a12/enforced/offline.json
~~~

The replay reads the 2,706 UniXNU files against their pinned Git tree, 153 board files, five Apple references and the 185 ordered patches. It checks B35's three header manifests against the B33 rows using their respective JSON encodings. The 6,129-file input includes the five public TrustCache headers. The prepared tree has SHA-256 fe0cdfa03a30830a33c18b3b25f8201c5e4827914cef453721de35228387158e. The verifier must refuse an empty object tree and both old kernels. The old three CMS containers are inspected without decryption. The expected result records SOURCE_PREPARED, apple_compilation=false and physical_handoff=HOLD. The workspace identity changes on each run.

## Apple job

The push filter matches only changes to .github/workflows/opd2511-enforced.yml on codex/opd2511-m1. A change to the compiler or policy code alone does not schedule an expensive build. Manual dispatch also requires availability on the default branch. Both events check the repository and branch.

The job validates one public revision and the frozen M1 and policy blobs. It uses the Intel macOS 26 runner, Xcode 26.6 build 17F113, SDK build 23F81a and unmodified Apple Clang 21 with B34/B40 positive and negative pointer-authentication probes. It uses a new RUNNER_TEMP/opd2511-enforced directory without cache restore or save. A preexisting directory is rejected. No private key is used.

* The original B35 checkout and header routines feed M1 derivation and policy restoration before the first XNU compilation. The ordered patch list remains present. A fresh build must produce the exact 1,086 target actions and eight configuration groups. Host setup actions are excluded from the kernel action set.
* The first pass intentionally requests the upstream archive-free bootstrap. It must stop at link with exactly the five ArmCpu references and one corecrypto reference listed in HOOKS. This predicted diskless set still needs Apple confirmation. Any other outcome blocks the job.
* The job builds the four pinned B36 source providers against the new kernel records. It validates both real ArmCpu variants and the WFI import change. The two optional absent SDK includes are filtered only for the driver compilation and the original record is restored. The crypto snapshot is third-party source. Neither successful compilation nor archive inspection establishes provider self-tests at runtime.
* Only the new job's own verified objects may be reused between collection and standalone. No diagnostic startup edits are requested. Each final executable must pass M1 static checks with zero undefined symbols. Both and the collection pre-CTF input must retain the required providers and policy symbols, exclude retired policy markers and hold 1,1,1 in the initialized enforcement globals. Collection requires chained fixups and standalone requires threaded starts. Both object manifests must match the final callback. Policy or compiler changes require a fresh root and explicit review of the pinned inputs.

## Receipts

Artifact names begin with opd2511-enforced-status-, opd2511-enforced-link- or opd2511-enforced-prelink- and include the run ID and attempt. Retention is seven days. The link and prelink artifacts are success-only. Each includes the same result.json and its exact M1-compatible encrypted files. The existing public recipient and CMS profile are checked. Neither the container format check nor the receipt provides a signature verification or a trust decision.

On a compiler failure, summary.json includes the phase, verifier source coordinate, classified errors, up to 16 public source locations, known missing symbols and the log digest. Raw diagnostics, arbitrary exception strings, unrecognized symbols, SDK files, archives and plaintext kernels are excluded from all upload paths. A failure before the Python process starts or a hard job cancellation may leave only the Actions step status. A failed root is disposable and never a cache input.

## Delayed stack switch

The opt-in --cold-stacks profile builds the [reviewed cold path](../../bootstrap_trace/COLD_STACKS.md) in a disposable strict tree. The default Python entry continues to select the original strict profile. Both start from the same policy preparation and the same five public TrustCache headers. The second marker binds the extra change to that particular workspace before object creation. The new source digest is 60fc7d787db351ffc609e3e94d7636cf3101a113c074915fe45ff8bff32d6ef3. Replacing just the start.s digest with the original must recover the exact old inventory. The object time barrier follows this second write. Both links must use the same 1,086 freshly built objects.

The additional audit reads the two links and the pre-CTF input independently. It checks the entry branch, the helper call and ten page references against each product's own symbol definitions. Nine page references have a following ADD. After validating each target, the checker removes the relocation immediates in a temporary buffer. Its 1,052 bytes must match the separately compiled text. The old products fail this new check. The source replay requires the WSL caches and does not submit a build.

~~~sh
python3 -B -m build_replay.enforced.offline --scratch "$SCRATCH" --cold-stacks
python3 -B -Werror -m unittest -v build_replay.enforced.test_stacks bootstrap_trace.test_cold_guest
~~~

No source fragment or link receipt alone establishes execution. Existing hardware authorization remains exhausted.

## Platform inputs

The development workflow selects both `--cold-stacks` and `--platform-inputs` for a push touching that workflow. Manual dispatch still builds the original strict profile. Pass both options to `build_replay.intake` and `policy_restore.final_image` only for the combined profile. The receipt must match the selection at each step.

The third marker follows a checked five-file update of the delayed-stack tree. The [clock change](../../board_timing/README.md) requires a single running CPU and a valid timebase matching CNTFRQ_EL0 before optional scaling. Unknown CPU and bus rates remain absent at publication. The [DRAM change](../../boot_contract/dram-alignment.patch) checks both widths before copying from potentially four-byte aligned properties. Replacing just those five hashes must recover the preceding 6,129-file inventory. The resulting SHA-256 is `8e89f09434b5700180a107fe930e25c812aba1243fe2d669ecbc94f80aee7a08`.

Each target object must be present in the full 1,086-object set built after the final marker. The three linked images must each contain a CNTFRQ_EL0 read in pe_identify_machine and the new error diagnostics. These checks cover static evidence only. Runtime checks must still demonstrate the optional rates, ADT mapping and CPU state on a specific target. No physical handoff is approved.

~~~sh
python3 -B -m build_replay.enforced.offline --scratch "$SCRATCH" --cold-stacks --platform-inputs
python3 -B -Werror -m unittest -v build_replay.enforced.test_platform_inputs build_replay.enforced.test_runner
~~~
