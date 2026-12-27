# Diskless strict fileset at BSD entry

The 8ptae97v receipt records a successful UEFI exit, XNU entry and an EL1
stop at the start of bsd_init. Its last text screen differs from each
ordinary comparison in the first two rows. The swap startup messages
and the memory-range message changed order before the console scrolled.
The final 34 text rows agree. No root mount or PID 1 execution can be
inferred from this capture.

~~~sh
export OPD_SOURCE_CHAIN=../build-ci/chain
python3 -B -m source_checks.fileset_log
python3 -B -m unittest -v source_checks.test_fileset_log source_checks.test_standalone_log source_checks.test_bootlog
~~~

The script uses saved files and the local EDK2 and clock source references.
The output contains one-based source line numbers and zero-based half-open
msgbuf byte intervals for each of the 36 nonempty rows of each text frame.
Four tests run without local archives and three additionally check the
original WSL evidence. All observations end at BSD entry for this comparison.

## Controls and scope

| Capture | Snapshots to BSD | Same stop order as strict | Later observations excluded |
| --- | ---: | --- | --- |
| 8ptae97v | 51 | reference | none |
| 30wxha_6 | 42 | no | none |
| vkuentl6 | 51 | no | yes |
| 7xf_yqz0 | 51 | yes | yes |
| y3uvt0dm | 51 | yes | yes |

All five use identical boot_args and firmware digests, a 19.2 MHz timebase,
4 GiB of QEMU RAM and 256 MiB in the boot memory field. Kernel and ADT
digests differ between strict and ordinary runs. The comparison cannot
isolate one build flag. Each trace has 156 msgbuf lines and 9520 bytes
after removing timestamps. The 12016–12018 byte raw length range is due
to [variable-width clock fields](STANDALONE_LOG.md). The five histories
agree when grouping numbers and build dates and omitting the display
geometry line. The grouping deliberately excludes differences in order
and values. For instance, the strict file reports 30074 free pages and
35462 wired pages, while ordinary controls report 30071–30073 free pages.

## The missing option ROM

All five archived serial logs begin with the warning about the missing
vgabios-ramfb.bin. All subsequently record QemuRamfbDxe.efi loading,
a 3072 KiB framebuffer at 0x46ca0000, SetMode 1 and an 800×600 graphics
console. The local EDK2 reference OvmfPkg/QemuRamfbDxe/QemuRamfb.c
uses the etc/ramfb fw_cfg item and installs the EFI graphics protocol.
The serial sequence, boot video fields, EBS markers and frame comparisons
support this UEFI display path. There is no evidence for option ROM
execution, a physical panel or GPU acceleration.

The serial trace records GOP success and BLT write/read acknowledgements.
The input arguments have an empty video field. Only that field changes
in the prepared boot_args. For all 35 archived frame pairs the BGRX
bytes match the RGB screendump, using the capture methods in
[chain/scanout.py](../chain/scanout.py). The pre-EBS image remains
unchanged at entry, arm_vm_init and gc_enable. At the two text stops
with VC backing, the first and last 32-byte samples also resolve to the
expected physical endpoints of the 1920000-byte visible frame.

## What the text frames cover

| Strict frame | Message bytes at capture | First and last matched lines | Distinct lines | Character backing |
| --- | ---: | --- | ---: | --- |
| Image4 registration | 8223 | 75–101 | 26 | pixels and later font only |
| Trust-cache initialization | 9910 | 91–125 | 34 | retained |
| BSD entry | 12016 | 97–138 | 35 | retained |

The replay decodes 100×37 cells including the inverse cursor. It matches
each row only against the message prefix available at the same stop.
Forward and reverse matches must give identical byte positions. This
also resolves repeated short fragments after wrapping at column 100.

The three text frames show 56 distinct complete message bodies and
3507 distinct original message bytes. Exactly 100 lines have no text
match in these frames. These are lines 1–74, the ulock initialization
line 94 and the 25 PMRD messages at 129–133, 135–136 and 139–156.
The last 18 messages are retained in the ring even though the last
visible line corresponds to 138. The ArmVirtPlatform allocation message
is present in all five final frames. It predates this strict build.
The gaps describe coverage of the sampled frames. They do not establish
that a message was never displayed between stops.
