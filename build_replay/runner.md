# Apple build inputs and recovery

## Recover the historical reports

Run from the checkout root with Python 3.11 or newer.

```sh
python3 -B -m build_replay.receipts \
  --evidence /mnt/e/OPD2511/evidence --supplement ../round4/a12/runner
python3 -B -m build_replay.catalog
```

The first command requires six intact ZIPs named `{link,prelink,peripherals}-<run>.zip`.
A second directory can supply absent ZIPs. An invalid or redirected primary file fails.
All paths are local. The two commands read no private keys and contact no services.
The second command additionally needs the already available local kernels, pre-CTF
input and source snapshots described in the [catalog](README.md).

[artifacts.json](artifacts.json) records selected fields from GitHub's run-artifact
API for repository 1513029916, branch `codex/opd2511-m1`, both attempts numbered 1.
The digest is over the complete ZIP bytes before opening any member. Preserve those
bytes when copying an artifact. Repacking an extracted tree changes this digest.

| Run and job | Link artifact | Prelink artifact | Peripheral artifact | Earliest reported expiry, UTC |
| --- | ---: | ---: | ---: | --- |
| [52076903323](https://github.com/elyue-0/opd2511-build/actions/runs/52076903323/job/161024293261) | 17963556832 | 17962954158 | 17963353327 | 2027-01-03 07:59:27 |
| [52109868284](https://github.com/elyue-0/opd2511-build/actions/runs/52109868284/job/161130136028) | 17976693560 | 17976313709 | 17976518010 | 2027-01-03 12:51:14 |

The frozen workflow sets seven days per upload. The server snapshot records individual
expiry times. Expiry is a risk to retrieving a missing ZIP. It does not invalidate a
verified local copy. The [GitHub artifact API](https://docs.github.com/en/rest/actions/artifacts)
provides the artifact ID, run, digest and expiry. A download redirect lasts one minute.
Request a fresh redirect after timeout. HTTP 410 means that archive is gone. Reuse the
verified local file when present. Preserve no temporary download URL or credential.
[Repository read access and sign-in](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
are required. Recheck every artifact ID against the exact attempt, branch, repository,
revision, byte count and digest before accepting any replacement.

The ordinary run supplies two kernel receipts and the diagnostic run supplies three.
Each prelink ZIP must contain the identical same-run link report and its own encrypted
collection input. The ordinary collection and standalone metadata, including pre-CTF
hashes, agree across runs. The four independent board reports agree on source, size,
exports and imports. Their command and object digests differ in all four cases.
The GPU and Wi-Fi logs contain different temporary directories. Comparing reports
cannot establish binary identity. Only logs and receipts were uploaded for those
objects. The six archives contain neither board object bytes nor a restorable compiler
workspace. No artifact implies a signed boot image, a valid trust chain or a device boot.
