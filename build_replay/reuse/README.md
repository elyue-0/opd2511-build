# What a failed native build can reuse

The enforced recipe at `b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7` requires a cold build. **Only independently pinned public source inputs and historical diagnostic fixtures qualify for offline reuse.** A failed job exports a bounded summary if the compiler entry point reached its reporting block. It exports no object tree. An upload failure can also leave an incomplete artifact set. Neither case provides the three packages of a successful attempt.

These tools are read-only with respect to existing evidence, source trees and jobs. They use temporary local Git stores and scratch files. They neither contact GitHub nor sign, decrypt or upload anything. They do not run an Apple compiler or a guest.

## WSL replay

Run in the integrated checkout using Python 3.11+, Git and the existing intake dependencies. Use a private scratch directory outside the repository. The archived timing inputs use seven logs and eight link ZIPs pinned in `pins.json`. Both prelink digests come from `catalog` and `recheck`. The smaller replay works without the Apple and UniXNU source replicas.

```bash
mkdir -p ../round4/a12/reuse
python3 -B -m unittest -v build_replay.reuse.test_reuse
python3 -B -m build_replay.reuse --history-only --scratch ../round4/a12/reuse
python3 -B -m build_replay.reuse --scratch ../round4/a12/reuse
```

Use `--workspace` for the laboratory root containing `b33-xnu-work`, `m1-work`, `upstream-references`, `b33-xnu-bootstrap-v1` and `round4`. The default is the parent of the checkout. `--evidence` defaults to `/mnt/e/OPD2511/evidence`. If missing there, the diagnostic prelink alone may come from `--supplemental`, default `round4/a12/runner` under the laboratory root. `--a06-fixture` can locate the digest-locked A06 directory containing `obj/` and `cs.o` after relocation. The default is `round4/a06/policy_restore/defense-5p4_gy2z`. The full study pins specific build files and fails on recipe drift. Review the changed contracts before updating those pins.

For a separately verified failed attempt, use only its extracted public summary and independently known revision.

```bash
python3 -B -m build_replay.reuse.triage --summary "$summary" --revision "$revision"
```

The classifier accepts only a failure with the exact HOLD fields and a possible link progression. It emits a diagnostic suggestion and always returns zero eligible objects and products. It does not attest provenance. Send complete successful sets through `build_replay.intake` and the independent post-import checks instead.

## Measured costs and limits

All times below are observations of **older** jobs or local WSL measurements. They do not predict a new enforced run. The B35 interval starts at `B35_NATIVE_XNU_BOOTSTRAP_BEGIN` and ends at `B35_BUILD_EXIT`. The provider column sums explicit B36 begin/exit spans for the unmodified ArmCpu, ArmDTPlatform, plain and namespaced corecrypto and libpthread. It excludes the second WFI CPU pass in the enforced build.

| Historical job | B35 seconds | Five provider spans, seconds |
| --- | ---: | ---: |
| 160889990466 | 542.838 | 63.018 |
| 160903695685 | 865.852 | 93.106 |
| 160913268932 | 970.366 | 140.148 |

All three recorded 1,086 objects with one file-list digest. That digest describes the list, with no proof of matching object contents. The historical v1 to v2 migration reduced cache transport from 353,435,625 to 261,756,902 bytes and the sealed inventory from 42,781 to 38,565 entries. The three v2 restore-through-verify spans were 38.599, 77.684 and 50.596 seconds. The subsequent intervals to the detached crypto rebuild marker were 81.454, 78.339 and 80.937 seconds. These windows include intervening work. No retained remote cache is assumed.

* The same v2 cache key also produced a 38,564-entry seal with a different manifest in job 160913268932. The reserve failed. The three observed hits used the other seal. The key alone cannot identify the bytes.
* Seven successful standalone logs had one SHA-256 and zero compilation actions, yet reported five different output digests. Runs 52042191864 and 52045663383 shared a derivation digest and 118 collection compilation actions. Their standalone kernels differed.
* Runs 52076903323 and 52109868284 each preserved 75,931,010 bytes of CMS data across three products. All three pairs had equal reported plaintext hashes and different encrypted hashes. On WSL the original staging check, including ZIP copy to temporary storage and a second length rejection test, took 0.4970 and 0.4022 seconds per set after validating the outer ZIPs. All six real envelopes passed the format check. All six were refused with the corresponding recorded plaintext size increased by 16 bytes. This checks the profile and digest only.

## Reuse boundaries

**Sources.** The local UniXNU filtered cache lacked 2,564 Git objects. Combining original tree and commit bytes with 2,706 verified tracked files produced a shallow snapshot for `0531d414fd04dcf60a3019e6e247547c8b33a326`. Its 73,852,384 source bytes packed to 13,796,650 bytes. On one WSL run, verification, construction plus fsck, packing and independent import plus fsck took 0.288, 2.258, 2.480 and 0.866 seconds. The proof validates the pinned commit and tree after reimport. Pack serialization and wall time can vary. No pack is kept. The 23 gitlinks require separate source provenance.

Seven public references matched tracked content and file modes. Only five public TrustCache headers totaling 34,852 bytes feed recovery from a 70,350,512-byte checkout. Preserve full provenance checks even when optimizing transport. The board archive has seven mode differences. Its pinned tree can be reconstructed in a scratch index. The surveyed corecrypto metadata lacked 1,821 objects and the survey had no complete libpthread checkout. A source cache would still need these dependencies. Use tracked Git objects only, excluding checkout metadata, local configuration, SDK content, provider outputs and signing material.

**Objects.** The native marker binds the exact source path, device and inode. Replacing the 6,129-file source with a byte-identical copy at the same path changed only the workspace field. The original verifier rejected it. The A06 WSL fixture had 155 generated files totaling 541,402 bytes. Eight groups specified 1,086 objects, with zero present. The verifier separately refused an earlier real `cs.o`. Do not carry a marker across jobs, refresh mtimes or use historical M1 v2 objects. Provider failure happens before the final native object audit.

**Provider failure.** Inspect `IOPlatformExpert.cpo.json` and both the original and selected driver arguments. The CPU pass mutates `ArmCpu.cpp` from blob `3f78b2d` to `66847fd`. The offline replay applied this real derivation once and confirmed that a second application on the modified source fails. A clean replay needs both CPU builds and the WFI import delta. Corecrypto namespace generation reads definitions from the plain archive and kernel exports. The helper uses the object directory as its working directory to resolve `link.filelist` and includes `all-alias.exp`. The pthread collision pass also needs non-global names and the matching XNU bootstrap source.

A future same-attempt retry would need a verified checkpoint before providers. It would have to keep the original live tree and marker, validate the complete eight-group, 1,086-object manifest, cold log, ordered file list, aliases, firehose, SDK and compiler, generated headers, arguments, environment, pins and patches before retry and again across both links. It would also need a clean provider source and output area. No retry is implemented here. An altered recipe, missing module, object drift, diagnostic source or changed toolchain requires a new cold job.

**Packaging failure.** `m1.link.attempt` creates envelopes before some audits. A link-phase failure or a pair of reported hashes cannot establish release eligibility. At `archive` distinguish aggregate receipt checks from an actual envelope-format rejection. Replay the historical controls locally first. A successful set still needs three matching packages from the same run, attempt and revision, including the pre-CTF input. A new job cannot recover an earlier runner's ephemeral kernel. Static packaging and build success establish no runtime, PID 1 or hardware result.
