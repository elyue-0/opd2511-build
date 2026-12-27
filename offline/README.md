# Local kernel collection experiment

This experiment keeps the Apple inputs, private key, binaries and RAM captures out of Git and CI logs. Use a private Linux directory and Python 3.11 or newer. The base checkout is [UniXNU at the B35 pin](https://github.com/UniXNU/UniXNU/tree/0531d414fd04dcf60a3019e6e247547c8b33a326). Use [XnuPrelink](https://github.com/UniXNU/XnuPrelink/tree/dde468a0dc0b9b876c60a4697f8a761c9fd59ddf) for KIT and [LZFSE](https://github.com/lzfse/lzfse/tree/e634ca58b4821d9f3d560cdc6df5dec02ffc93fd) for the decoder. These tools and the pinned Apple inputs are already cached in the original WSL workspace.

For [build 52054760086](https://github.com/elyue-0/opd2511-build/actions/runs/52054760086), set ARCHIVE to the verified prelink ZIP from the same job. Run commands from the root of this checkout. The first stock.py invocation on a new workspace needs --fetch to read the two required IPSW members. Later runs only check local files.

```sh
umask 077
S=$(realpath ../m1-work/stock)
UNI=$(realpath ../b33-xnu-work/b33-49gdmrso/UniXNU)
KIT="$S/XnuPrelink-dde468a0dc0b9b876c60a4697f8a761c9fd59ddf"
ORIG="$S/ipsw/26C5035r"
PROF="$UNI/profiles/os/macos-27.3-26C5035r/profile.toml"
export UNIXNU_TOOLCHAIN="$S/tools" LD_LIBRARY_PATH="$S/tools/lib"
python3 -B offline/stock.py "$UNI" "$S"
python3 -B offline/prelink.py --kit "$KIT" --profile "$PROF" \
  --stock "$ORIG/kernelcache.decompressed" --archive "$ARCHIVE" \
  --key ../m1-work/private/recipient.key --work "$S" \
  --expected 3986b1308c3f79f3be26ca8582b0632a0b4b11ed0c03de784e02432c4d1efcdf \
  --revision 7520d451c94a0e16ddf5382e87fa5a146e0f8069
```

Set D to the newly printed pair directory. The native input is the unstripped pre-CTF collection link. The final standalone binary has different fixups. Do not substitute it here.

```sh
N="$D/mach.development.bcm2837.unstripped.noctf"
KERNEL="$D/kernel.macho"
SHA256=0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f
python3 -B offline/check_security_kc.py "$ORIG/kernelcache.decompressed" "$N" \
  --manifest "$ORIG/BuildManifest.plist" --im4p "$ORIG/kernel.im4p"
python3 -B offline/check_candidate.py "$KERNEL" "$ORIG/kernelcache.decompressed" \
  "$N" "$D/kernel.map.json" --sha256 "$SHA256"
```

The manifest comparison establishes consistency of the original KernelCache digest. It supplies neither a personalized boot manifest nor signature validation. MAPPED_ONLY covers AppleImage4 and AMFI with their selected dependencies. The full matcher still reports 139 unpaired targets outside this closure.

The independent audit compares the registered members, input and output pointers, XNU split relocations and leftover segment bytes. The observed file has eight registered images including XNU. It retains the text of 354 other unregistered extensions in an outer executable segment. The AMFI stack-size reference uses the upstream stack-shift mapping and still needs runtime qualification. Keep this file private and restricted to the [isolated QEMU lab](../adt/README.md). It is unsuitable for device handoff.

Run the host placement test against the pre-alignment M1 source directory. It copies five VM files to a fresh temporary directory, applies the patch and checks the compiled allocation arithmetic with Clang and UBSan.

```sh
python3 -B offline/test_allocator.py ../m1-work/check4/xnu
```

The [UEFI scanout replay](../adt/README.md#uefi-text-console-and-high-memory) adds a runtime check. The original build 52047863141 should fail the alignment requirement. The patched build 52054760086 passes that requirement and still stops prior to AMFI registration.
