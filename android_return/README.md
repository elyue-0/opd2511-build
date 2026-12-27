# Android recovery evidence

This offline verifier reads five pinned metadata files from trial 3 and rehashes the 29 existing rescue images. Its output omits the serial digest and build fingerprint. The rescue set captures the modified Android installation of December 24, 2026. It is neither an OEM package nor a complete disk backup. The script does not use a device, authorize a transition, or perform recovery.

```sh
python3 -B -m android_return.review
python3 -B -m unittest -v android_return.test_review
```

A separately authorized session may supply saved observations via `--before FILE` and optionally `--after FILE`. Each must have an `android` object with the same schema as trial 3. The comparator requires the same hashed device identity, the same eight properties including slot and completed startup, privileged reader evidence and the exact 29 partition digests. A changed build, partial list or missing value is a reason to stop and review. This tool checks values only. Establish the timestamps, distinct observations, consent, custody of the originals, continuous video, bootloader telemetry, GPT and slot attributes separately. Matching selected bytes cannot establish the absence of intermediate writes.
