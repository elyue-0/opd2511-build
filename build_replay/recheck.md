
# Per-mode replay after an Apple job

From the repository root, run the frozen controls offline. They consume only locally
saved GitHub ZIPs and pinned metadata. No extraction, decryption, upload or retry occurs.

~~~sh
python3 -B -m unittest -v build_replay.test_recheck
python3 -B -m build_replay.recheck --historical 52040536012
python3 -B -m build_replay.recheck --historical 52076903323
python3 -B -m build_replay.recheck --historical 52109868284
~~~

The [first run](https://github.com/elyue-0/opd2511-build/actions/runs/52040536012)
is an **expected failure**. GitHub artifact 17948399369 at 881d09b contains two
failed modes with return code 2 and the same unresolved reference. It exits 2.
The ordinary and diagnostic runs must independently account for two and three
successful modes respectively. Their artifact identities and replay locations
are in [Apple recovery](runner.md).

## Proposed placement without changing the active workflow

Run in the orchestration checkout after the existing link step and before upload.
Skip when a peripheral-only push omits the link. Keep all existing upload steps
under their original preservation conditions, including on a failure. Infer the
request from the **intended** build selection independent of the produced JSON.

~~~sh
python3 -B -m build_replay.recheck --runner-temp "$RUNNER_TEMP" \
  --revision "$GITHUB_SHA" --entrylog "$REQUESTED_ENTRYLOG"
~~~

The calling step must explicitly set REQUESTED_ENTRYLOG to true or false.
The [isolated range proposal](proposals/push-range.patch) supplies this output
for review. Without it, use the independently reviewed intended mode. An older
ordinary receipt can omit the entrylog flag. A logger receipt must explicitly
request it. The check requires ld-classic because both covered profiles require
a standalone output. It should not gate a deliberately collection-only job.

A held mode, wrong revision, missing package, log drift, mismatched prelink input,
device-table mismatch or absent logger fails the check even when the aggregate says
PASS. Other modes still report their own result. Missing input files or malformed
reports also terminate nonzero. ALL_REQUESTED_ROWS_RECORDED concerns only the
requested rows and local package digests. Downloaded ZIP identities, source and
decrypted binary audits remain separate checks. This step has only been tested
locally. The [incremental plan](pac.md#proposed-integration-and-failure-handling)
retains full provider, source, ABI and boot verification boundaries.
