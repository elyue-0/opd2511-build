# Volatile QEMU platform input

This opt-in input uses the locked UniXNU generator directly. No host NVRAM,
guest disk, controller, credentials, device identity, platform policy or
variable overrides are supplied. The 8 KiB CHRP v1 bank is initialized
with three partitions and zero saved variables. Its common area has 2,048
bytes available. The verifier accepts only the exact upstream bank, including
all header checksums, generation, padding, Adler32, partition offsets and hash.
The single CPU virt tree must also declare LE32 2 for both address and size
cells at the root and at /arm-io.

Run the local host check from the build-ci root. It uses clang-22, clang++-22
and the fixed UniXNU checkout with its .cache/xnu-work source tree.

    python3 -B platform_lab/test_host.py ../b33-xnu-work/b33-49gdmrso/UniXNU chain/test-huz3nsly/qemu.adt

The second argument may instead be a recorded QEMU tree produced with
--volatile-platform. The test verifies that tree as supplied. For an earlier
tree without any of these properties, it adds the complete profile in memory.
A partially populated profile fails. Outputs are written under
../m1-work/platform-lab/host-*/. No guest or firmware is executed.

The test runs UniXNU scripts/qemu-entry/make-dt.py with --nvram-proxy only.
Only its /options and four bank properties are compared. CPU, clocks and
hardware descriptions are always from the selected local QEMU tree.
Screenshots, private artifacts and DT bytes are excluded from the result JSON.

On the host, the original XNU SecureDT code locates the input and extracts
the bank. Hash-pinned IONVRAMV3Handler::isValidImage, CHRP version detection,
checksums and the partition walk from IONVRAMCHRPHandler::unserializeImage are
compiled with UBSan. The wrapper checks the expected common partition and
its initial contents. This does not start IOKit. A null host_code in a
negative means the Python profile check alone was exercised for that case.

For the DEVELOPMENT guest, ConfigureIOKit calls configureDefaults and
createNVRAM, which locates /options and starts IODTNVRAM. Its initImageFormat
reads /chosen before StartIOKitMatching. ArmDTPlatform::configure later
checks for /options and the proxy before publishing CPU providers.
IONVRAM.cpp lines 1613–1617 remove the proxy in a RELEASE build, so that
second check needs its own compatibility review there. Host results establish
input validity only. Guest service publication and ArmCpu registration require
independent observations.


## Diskless continuation

The only additional property accepted from the matching DeviceTree is
the hash algorithm name. Verify it against the same BuildManifest as the
kernelcache with provenance.py. The startup paths use the existing
DEVELOPMENT options to map pages individually and request an APFS load.
No persistent storage or live device is used.

    python3 -B chain/run.py --fileset --scanout --high --timebase native19 \
      --kernel "$K" --sha256 "$H" --poc-entry --volatile-platform \
      --method-source "$TREE" --page-trace --no-contiguous-hint \
      --cpu-trace --root-trace --irq-trace --apfs-probe
    python3 -B offline/vm_aperture.py "$CAPTURE" --kernel "$K" --sha256 "$H"

The first line of the run identifies CAPTURE. Exit 2 records HOLD even on
an observed timer event. The second command must exit 0 to accept a replay.
Use the four-root result from offline/root_contract/prelink.py --devices
for APFS. Omit --apfs-probe for the corresponding two-root control.
The original 14-initializer runs end at the SDT assertion and support
--root-trace without --irq-trace. All captures are ArmVirt only.

An early module load result, a vfs_fsadd request, an inserted node, and a
mountable root are separate observations. The trace captures the VFS handle
after the registration routine returns on the original stack. It compares
the slot against the live list at notification and the first timer interrupt.
The opaque callback is never invoked by the observer. Timer checks use
driver RAM and CPU snapshots. No interrupt acknowledge register is read.

The optional entry comes from UniXNU/DarwinBoot at
[e27fa7b](https://github.com/UniXNU/DarwinBoot/commit/e27fa7b0708023282b7bc9850e2b913efe96b51c).
The source and license are under handoff/darwin. Old captures keep their
original entry and command line.
