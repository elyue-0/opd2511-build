# Customer OS metadata and the recovery process graph

Only one of the 57 required recovery graph paths has a complete match
against the customer OS file index. The original `/sbin/launchd` bytes
satisfy 83 of 83 segment measurements. Four other paths, including dyld,
have different measurements. The remaining 52 have no exact standalone
file entry in this index. The index cannot answer whether another volume
or the runtime shared cache supplies them.

## Reproduce in the original WSL workspace

Reuse the original [customer materials](../trust_inputs/README.md),
[recovery volume](README.md), [OS companions](DESKTOP.md) and the saved
`Ap,SystemVolumeCanonicalMetadata` member. The private folder also holds
the full pinned recovery graph from the first command. Keep this graph
and the original files outside Git.

```sh
export OPD_TRUST_MATERIALS=../round4/a06
export OPD_DESKTOP_MEDIA=../round4/a07
cache=../m1-work/restore-inputs-jMztvhRm/141-22079-021.dmg.trustcache
python3 -B -m root_path --restore-cache "$cache" --compare-caches "$OPD_TRUST_MATERIALS" \
  --captures ../build-ci/chain --details | sha256sum
python3 -B -m root_path.canonical --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA"
python3 -B -m unittest -v root_path.test_canonical
```

The first CLI checks the saved graph's provenance when its output digest is
`a088dabd2a335e3587fdeda2b8e0ed2d06b434c13c35f3446601a7864b37fefb`.
The second reads `review-full.json` in the media folder with that same pin.
The canonical JSON digest is
`c4973fccd94b4be4f92b7c4379e07fd467ad296df6b683d314e4222f40acb4dc`.
Use `--stock`, `--image` or `--codec` to locate identical material.
A private temporary copy of the locked
[LZFSE decoder](https://raw.githubusercontent.com/lzfse/lzfse/e634ca58b4821d9f3d560cdc6df5dec02ffc93fd/src/lzfse.h)
decodes only the pinned member. There is no device, network, privileged
mount, decryption, ticket request, trust-cache modification or guest run.

## Evidence chain

The original `Firmware/141-22233-021.dmg.aea.mtree` is a clear, separate
IM4P member of 79,018,205 bytes with SHA-256
`1b6698c1482d4f02b58623a422b71075db8ed99ff7894bb6b50d78ed5a7d9196`.
It matches ZIP size and CRC and the SHA-384 digest for `msys` in the
26C5035r BuildManifest and both checked customer tickets. The checks
preserve the Image4 review's limits on time, identity and trust policy.
The 11,408,506,880-byte OS image remains unexamined.

The [PBZE stream](https://docs.rs/apple-aar/latest/apple_aar/enum.Codec.html)
contains 55 frames. The 226,958,534 expanded bytes contain two AA01 files,
both hash locked. The [mtree traversal](https://man.freebsd.org/cgi/man.cgi?query=mtree&sektion=5)
counts 317,325 files, 189,167 directories excluding the root and 17,288
links. It follows no links. The [Berkeley tree layout](https://raw.githubusercontent.com/apple-oss-distributions/Libc/main/db/btree/FreeBSD/btree.h)
resolves 17 branch pages and 8,254 leaves. The traversal validates
separator keys, page coverage, sibling links and record order. It counts
2,038,430 digest records in 254,306 streams.

The mapping below is empirical and limited to this member. For an indexed
file the selected stream uses its nonzero `authapfs` identifier, falling
back to its inode. Primary records cover up to four 4 KiB blocks per
16 KiB interval. Two extra records marked +2 and +4 occur on a partial
last interval. Testing the same bytes rounded up to 8 KiB and 16 KiB,
respectively, reproduces the extra measurements for positive controls.
Every candidate is zero-padded. Exact file size and trailing zero bytes
remain ambiguous even on a complete match. The checker separately requires
the recovery length to fall in the final 4 KiB block. An offset past
recovery EOF is counted as unobserved.

## Exact paths and controls

| Recovery path | Recovery bytes | Padded OS span | Matched / compared / total |
| --- | ---: | ---: | ---: |
| /sbin/launchd | 1,319,360 | 1,323,008 | 83 / 83 / 83 |
| /usr/lib/dyld | 2,983,104 | 4,149,248 | 0 / 183 / 256 |
| /usr/lib/system/libsystem_kernel.dylib | 955,648 | 1,859,584 | 0 / 59 / 116 |
| /usr/lib/system/libsystem_platform.dylib | 399,360 | 696,320 | 3 / 25 / 45 |
| /usr/lib/system/libsystem_pthread.dylib | 394,976 | 692,224 | 0 / 25 / 45 |
| /usr/libexec/xpcproxy | 331,520 | 331,776 | 23 / 23 / 23 |

All five strong paths above have both recovery primary directories
represented in the static customer cache. Membership alone does not
establish identical file contents. In the broader 215-file graph, 11
have exact OS file entries. Four satisfy every measurement, namely
launchd, xpcproxy, kernelmanagerd and vsdbutil.

Seven of nine recovery LaunchDaemon plist candidates reproduce every
indexed segment. The other two, `com.apple.PurpleReverseProxy.ramdisk`
and `com.apple.restored_external`, are absent at those OS paths. The OS
index also lacks `/usr/local/bin/restored_external`. The recovery
SystemVersion plist does not reproduce the OS measurements.

There are 426 immediate LaunchDaemons entries and 492 LaunchAgents
entries. WindowServer, loginwindow, Finder, Dock, SystemUIServer and
System Settings have file and segment records. The four job plists for
the first four also have records. The OS index has no filename beginning
`dyld_shared_cache_`. The SystemOS image was never inspected. This
analysis supplies no OS executable, launch configuration contents,
permission bits, mounted cryptex, verified OS seal or runtime loading
evidence. All original signature and trust requirements remain in force.
