# Enforced artifact intake before local import

This read-only WSL check uses Python 3.11 or later with cryptography, pyasn1 and pyasn1-modules. It opens only the three local ZIPs, the independently captured Actions metadata, the public M1 certificate and checked-in source contracts. The optional output is the exact public build receipt. It never asks for a private key, decrypts a payload, accesses a device, contacts GitHub or launches a workflow.

## Inputs and example

Use the original downloaded artifact filenames and a trusted, independently saved REST response for the run. The response may be the complete object containing artifacts or the array itself. Keep id, name, size_in_bytes, digest and workflow_run including the numeric repository IDs, branch, run ID and head SHA. A list that also contains earlier attempts of the same run is accepted. No artifact from a different attempt can fill a missing slot. The build JSON omits the run ID and attempt, so the independent metadata is essential. Treat its provenance as a separate trust decision. A self-made manifest cannot establish who issued the artifacts.

Run from the integrated repository containing policy_restore/final_image.py. Set RUN, ATTEMPT, REV and INPUT independently from the trusted run record and local capture directory. INPUT must already exist. Keep it private and stable throughout validation and authorized import.

~~~sh
prefix="$INPUT/opd2511-enforced"
python3 -B -m build_replay.intake \
  --run-id "$RUN" --attempt "$ATTEMPT" --revision "$REV" \
  --artifacts "$INPUT/artifacts.json" \
  --status "$prefix-status-$RUN-$ATTEMPT.zip" \
  --link "$prefix-link-$RUN-$ATTEMPT.zip" \
  --prelink "$prefix-prelink-$RUN-$ATTEMPT.zip" \
  --report-out "$INPUT/result.json"
~~~

An optional --metadata-sha256 pins the raw response against a separately archived digest. Omit --report-out for a completely read-only check. When requested, result.json is created only after the complete checks, using an atomic hard link on the same filesystem. Existing destinations are never replaced.

The accepted ZIP members follow the workflow at b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7.

| Role | Exact members |
| --- | --- |
| status | summary.json |
| link | result.json, collection.der, standalone.der |
| prelink | m1-evidence/result.json, prelink-input/collection.noctf.der |

Both result.json files must be byte-identical. Duplicate JSON keys, extra paths, redirects, nonregular members, overlapping or unlisted records, wrong archive sizes, bad checksums, missing build components, inconsistent summaries and invalid policy evidence cause rejection. The only supported CMS format is the M1 DER envelope addressed to the pinned public certificate by issuer and serial number, with exactly one RSA key-transport recipient and AES-256-CBC encrypted data. The check compares the recipient identifier, canonical DER, declared lengths and ciphertext hashes. An encrypted envelope does not prove plaintext authenticity or decryptability.

## Local handoff

Exit 0 reports ENCRYPTED_PACKAGES_MATCH. Exit 2 means HOLD. A failed job with only a status archive cannot be imported. The caller must retain a stable copy of the verified files and check the reported outer digests again if the files may have changed.

1. In the separately authorized local importer, use the verified link ZIP with m1/import_kernel.py for each of collection and standalone. Supply the independently pinned --revision and the corresponding products.<mode>.sha256 as --expected. Use a new destination per mode.
2. Use the verified prelink ZIP with the existing offline/prelink.py recover function in the authorized local environment. The expected digest is products.noctf.sha256. Keep the pre-CTF Mach-O separate from the collection. The intake command does not run either importer.
3. Retain the two recovered kernels, the pre-CTF input and the byte-identical result.json. Independently verify the three plaintext products and bind the receipt to report_sha256 from the intake JSON.

~~~sh
python3 -B -m policy_restore.final_image \
  --collection "$COLLECTION" --standalone "$STANDALONE" --noctf "$NOCTF" \
  --report "$INPUT/result.json" --report-sha256 "$REPORT_SHA256" --revision "$REV"
~~~

This stage does not qualify a signature, trust cache, PID 1 launch, chain extension or physical boot.

## Regression

~~~sh
python3 -B -m unittest -v build_replay.intake.test_intake
python3 -B -m build_replay.intake.historical --evidence /mnt/e/OPD2511/evidence
~~~

The second command verifies the three public envelope profiles in the frozen 52076903323 ZIPs. It requires the legacy archive layout, the old policy receipt and modified in-memory recipient identifiers to be rejected at their corresponding boundaries. It creates no replacement artifacts and never approves the historical run for import.

## First successful encrypted set

Run 52137415235, attempt 1, revision b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7 is a fixed positive fixture. The replay calls the existing verify entry point with the independently pinned digest of the saved artifacts.json. It writes no receipt. The optional receipts directory enables comparison against the two original public JSON files. The replay accounts for the single expected difference in report_written.

~~~sh
export OPD_ENFORCED_52137415235=/mnt/e/OPD2511/evidence/enforced-52137415235
export OPD_ENFORCED_52137415235_RECEIPTS=../round4/main/enforced/52137415235
python3 -B -m build_replay.intake.frozen \
  --evidence "$OPD_ENFORCED_52137415235" \
  --receipts "$OPD_ENFORCED_52137415235_RECEIPTS"
python3 -B -m unittest -v build_replay.intake.test_frozen
~~~

Explicitly selecting the fixture makes its absence an error. Without the archive environment variable, discovery skips the fixture suite only if the default archive directory is absent. The CLI always requires the four archive inputs. Negative controls use temporary ZIP and JSON copies. Each altered ZIP must fail against the original metadata. Each altered manifest must fail against the original pin. The tests then isolate inner rejection with a separately hashed, test-only manifest. These cover exchanged status hashes, a trailing newline in only one receipt, and substitution of the collection envelope for the equal-length pre-CTF envelope.

Keep the three original ZIPs, artifacts.json, intake.json and result.json byte-for-byte outside Git. The CLI emits a compact preservation note with artifact IDs, sizes, hashes, timestamps, path counts and scope. The original result contains eleven absolute Xcode tool and SDK paths. The note contains no paths or download URLs. The path inventory is specific to these pinned bytes and provides no general log-sanitization guarantee.

All three metadata rows contain the fields required by intake. The saved listing has no total_count. Its workflow_run records omit the attempt and conclusion. Attempt 1 is recorded in all three artifact names. Keep separately captured run and job metadata when available, including revision, attempt, conclusion and execution times. Preserve the original listing unchanged. At capture, the earliest recorded artifact expiration was 2027-01-03 16:49:44 UTC. Expiration concerns remote availability. This replay uses only local files and establishes no runtime result.

## Offline job and source correlation

The provenance command additionally requires the saved job.json, both public receipt files, PyYAML and a local Git object store containing the original b81cb0c commit. Run in the integrated tree. The command ignores the checked-out workflow version and reads the pinned historical Git objects with network and replacement objects disabled.

~~~sh
python3 -B -m build_replay.intake.provenance
python3 -B -m unittest -v build_replay.intake.test_provenance
~~~

The CLI accepts --evidence, --receipts and --repository. For the test suite, the two fixture environment variables above and OPD_ENFORCED_52137415235_REPOSITORY select the same inputs. With no overrides a missing local fixture is reported as a skip by discovery. The CLI always requires the complete saved set.

The check binds the commit and workflow bytes, job identity, all seven step outcomes, workflow upload names and member layouts, recorded compiler summary, both upload lines per artifact, the original intake and all outer and inner package checks. It compares UTC upload times to the second with the saved artifact records. For this capture, subtracting the declared seven days from each expiration lands between the previous stage and the corresponding artifact creation at whole-second resolution. Six DOS member dates match the summary's two-second wall-clock bucket in both local headers and central directories. ZIP timestamps have no timezone and serve only as a consistency check.

A successful result means the saved observations agree. The saved job is a reduced record with a verified_commit field and selected log lines. Its first and last timestamps bound only the excerpt. Its run_number is distinct from the run_attempt expression used by the three artifact names. Independent run attempt, full execution times and server-side workflow path are absent. The Git commit time is a recorded timestamp, with no external time attestation. No live service, standalone binary, signing material, extra job log or device is accessed.

## Restore without a Git checkout

Run the portable verifier on WSL with Python 3.11+, Git, PyYAML, cryptography, pyasn1 and pyasn1_modules. It requires the original three encrypted ZIPs, artifacts.json and job.json in one directory, plus the checkpoint-20261228-0022 copy of opd2511-final.bundle. The three tracked receipt copies under policy_restore/receipts/52137415235 are included in the runtime set. The original bundle predates the verifier and receipts. Keep that runtime set alongside the archival inputs.

The standalone invocation from a directory containing the 36 files in runtime.sha256 needs no .git, project checkout, runner workspace, private key, Apple SDK or plaintext kernel. Its three inputs default to the recovered local paths. The receipts directory defaults to the tracked copies.

~~~sh
python3 -B -m build_replay.intake.portable --bundle "$bundle" --evidence "$evidence"
~~~

To prepare the 36 files from a trusted integrated source snapshot, use an empty destination and the separately verified runtime.sha256 manifest. In Bash the following example checks source and destination digests. The manifest has SHA-256 cf7eaab90da2aae8babdf763c5c4fb8a6ab8ba48b6a7b05e6605bfae54dfa562 for this specific verifier revision.

~~~bash
set -euo pipefail
manifest=$PWD/build_replay/intake/runtime.sha256
printf '%s  %s\n' cf7eaab90da2aae8babdf763c5c4fb8a6ab8ba48b6a7b05e6605bfae54dfa562 "$manifest" | sha256sum -c -
sha256sum --quiet --strict -c "$manifest"
stage=$(mktemp -d)
cut -c67- "$manifest" | tar -cf - --verbatim-files-from -T - | tar -xf - -C "$stage"
(cd "$stage" && sha256sum --quiet --strict -c "$manifest")
(cd "$stage" && python3 -B -m build_replay.intake.portable --bundle "$bundle" --evidence "$evidence")
~~~

Use absolute paths for bundle and evidence. In this WSL configuration the runtime files total 336,318 bytes. They include 30 Python files, five JSON files and the pinned public recipient certificate. All 36 single-file omissions failed in separate isolated interpreter runs. This is an observed minimum for the unchanged verifier and its imports in this environment.

The tool checks the exact length, pinned SHA-256 and v2 header before Git sees any pack data. It indexes the original pack in an empty temporary bare repository, runs strict full fsck, and selects only the original commit, root tree, .github tree, workflows tree and workflow blob. The complete temporary store is removed before the five-object view is opened. Each selected object must match the original path resolution, ID, type and uncompressed SHA-256. The view has no refs, alternates, network or checkout and cannot serve as general repository recovery. Both stores are temporary.

The original provenance gates remain in force. Portable replay additionally compares the freshly generated admission record with the byte-pinned public replay.json. A matching result establishes consistency of the saved observations only. Run the following restoration controls in the integrated source snapshot. OPD_ENFORCED_52137415235_BUNDLE and OPD_ENFORCED_52137415235 can override the two archive locations.

~~~sh
python3 -B -m unittest -v build_replay.intake.test_portable
~~~

## Strict delayed-stack products

Use --cold-stacks with both build_replay.intake and policy_restore.final_image when checking that explicit source profile in a complete checkout. The default commands continue to reject it. The new mode requires the specific changed source inventory, the three cold-range records and all existing policy and link checks. Only the separate local plaintext verifier can compare the actual instructions and symbol references with those records. The 36-file portable replay remains specific to the original frozen job. It does not import the new profile or accept its artifacts.
