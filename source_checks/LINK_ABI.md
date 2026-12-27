# Recovery dyld and map_with_linking_np

The recovery loader and both compiled kernel handlers agree on syscall
550, four arguments, 32-byte regions and the version 7 header layout.
They differ on the page-size condition. Apple 26C5035r compares against
16384. The project fileset reads the shift at runtime. Four archived
EL1 observations of that fileset give 12 and hence 4096 bytes.

## Reproduce

Use the [existing VM page inputs](VM_PAGES.md) and the decompressed Apple
kernel at ../m1-work/stock/ipsw/26C5035r/kernelcache.decompressed.
The Apple fileset is a comparison input. The project fileset supplied
the kernel in the recorded PID 1 runs.

~~~sh
export OPD_SOURCE_CHAIN=../build-ci/chain
python3 -B -m source_checks.link_abi
python3 -B -m unittest -v source_checks.test_link_abi source_checks.test_dyld_pages
~~~

An isolated worktree without root_path can use PYTHONPATH=../build-ci.
The five portable cases run without OPD_SOURCE_CHAIN. The three additional
cases replay only pinned files. No guest, kernel, dyld or library is
executed. The checker builds no mapping request and changes no files on
the volume.

## Evidence

* The [Apple signature](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/syscalls.master#L866),
  [pager definitions](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/mach/dyld_pager.h#L44-L70)
  and [page comparison](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vm/vm_unix.c#L2470-L2495)
  are checked in local source. The two source trees contain the same
  function body. This does not establish which source revision produced
  the shipping kernel.
* The Apple member lacks the local handler symbol. For that specific
  digest, the comparison requires references to the function name and
  version diagnostic. Both filesets independently show 558 consecutive
  name and handler relocation positions with the matching records at
  index 550. Only that row is decoded. The project has additional symbol
  checks on the handler, dispatch table and table length.
* The metadata tuple 1, 4, 16 specifies an integer return, four arguments
  and the [32-bit argument byte count](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/sysent.h#L42-L53).
  Both ARM64 handlers read pointers at offsets 0 and 16, and counts at
  offsets 8 and 24. They check for one through five regions and a blob
  size strictly between 40 bytes and 64 MiB. The header page width is
  the halfword at offset 4, followed by pointer format at offset 6.
* The two original ARM64e slices of dyld-27200.1 and libsystem_kernel
  retain the selected entry and agree on its selector. The loader's
  named segment callback reads width and format from startsForSegment.
  The comparison follows the captured fields through three static calls
  to setUpPageInLinkingRegions and checks the header stores and the
  direct call to the selected entry. A nonzero return can reach dyld's
  own processing function. Success of that path remains unobserved.
* The same conditional segment predicate as the [file census](DYLD_PAGES.md)
  occurs in both loader slices. Per subtype, 12 regions in nine files
  cover 33 pages of width 16384. Actual mode selection and the number
  of calls remain unknown.

## Conditional outcome

| Width in header | Apple stock, 16 KiB | Project at captured width, 4 KiB |
| --- | --- | --- |
| 16 KiB observed in file metadata | Equal | EINVAL if reached |
| 4 KiB scalar control | EINVAL if reached | Equal |

Equality satisfies just one comparison. Other checks still apply. The
current PID 1 evidence stops in EL1 during signature validation, before
any observed execution of this path. No inference about live user
mappings, valid signatures or successful launch follows from the table.
