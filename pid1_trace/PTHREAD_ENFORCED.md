# Strict standalone regression for syscall 366

Run 52137415235 reproduces all 16 linked fields of the [original three-product
comparison](PTHREAD_ABI.md). The program consumes the SHA-256-pinned original
JSON and exactly one additional link product. It does not revisit the client
volume, other kernels, build records or runners. The old three-product
command and report digest remain unchanged.

```sh
python3 -B -Werror -m pid1_trace.pthread_enforced --previous ../round4/a08/pthread-abi.json
OPD_PTHREAD_PREVIOUS=../round4/a08/pthread-abi.json python3 -B -Werror -m unittest -v pid1_trace.test_pthread_enforced
```

| Input or report | SHA-256 |
| --- | --- |
| Original JSON, 2,616 bytes | `ea9359cff91fb7390ae081c0d1de65b6cf6261e616141099742cac97a7cde31a` |
| `m1-work/enforced/52137415235/mach.opd2511.standalone`, 26,222,360 bytes | `cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121` |
| Sorted strict JSON including final LF | `5f649c6df4775ea571c956456af2d1c29585545d4e4ca96b3c262cf186e05d0e` |

The new reader reuses the same startup, fixup, sysent, callback and
transfer checks. It separately checks the following identities.

* The strict MH_EXECUTE arm64e subtype is `0xc0000002`. The measured recovery
  userspace slice had `0x80000002`. Both have [arm64e base subtype 2](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/mach/machine.h#L382-L399).
  Each role retains its exact subtype. The build command records
  [platform 2, iOS](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/EXTERNAL_HEADERS/mach-o/loader.h#L1275-L1279),
  minimum 27.0 and SDK 27.0. The recovery client is macOS 27.3.
* Numeric version symbols, `_osrelease` and the `_version` prefix all
  identify Darwin 25.5.0 in the new binary. A platform deployment version
  and Darwin release are different version spaces.
* The startup routine references a [module record](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/mach/kmod.h#L85-L100)
  labeled `source-libpthread` version `519.120.4`. The [upstream bootstrap patch](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/patches/xnu-12377/source-pthread-bootstrap.patch#L17-L29)
  embeds that literal. The [OS profile](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L209-L214)
  names libpthread-539.100.4. This is the public comparison source.
  The exact linked source revision remains unknown from the module label.

The strict handler still transfers at most 56 bytes against the recorded
60-byte request. Its baseline success mask covers the client's required
positive-result bits. The extra four bytes remain unclassified. No runtime
registration, syscall return, process initialization or physical startup
is established by this regression.
