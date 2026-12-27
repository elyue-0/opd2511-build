# Chained fixups on the 26C5035r recovery volume

Every measured chain page is 16 KiB. Two pointer formats occur. The
57-image strong dependency graph of launchd uses format 12 wherever a
segment has chain starts. The wider set of executable-mode files also has
format 1. Both formats have eight-byte spacing units.

## Reproduce

Use the [VM page inputs](VM_PAGES.md) and existing
[dyld-1378 reference](../root_path/CACHE_SUPPLY.md) in the WSL checkout.
OPD_DESKTOP_MEDIA defaults to the existing round4/a07 directory.

~~~sh
python3 -B -m source_checks.dyld_pages
python3 -B -m source_checks.chain_census
OPD_SOURCE_CHAIN=../build-ci/chain python3 -B -m unittest -v source_checks.test_dyld_pages
~~~

The first command shares the 114-slice CodeDirectory and segment check,
replays four EL1 observations and verifies the dyld version in both original
loader slices. The second checks 574 executable-mode regular files under
the original APFS root, including three special-mode files identified by
inode, size and mode. It never follows symlinks. Of those files, 546 have
FAT headers, 27 are scripts and one has another header. The census checks
container identity and file boundaries only. It makes no additional
signature or trust claims. Six portable tests operate on scalar distances.
Three integration cases use the observed data.

## File intervals

All counts below are **per CPU subtype**. Each image contains subtypes
0x80000002 and 0x8000000c. Every pair has identical page-relative sequences
of fixup locations for corresponding segment names and page numbers. File
positions can differ. The counts do not imply simultaneous loading.

| Measurement | Strong dependencies | Executable-mode FAT files |
| --- | ---: | ---: |
| Images | 57 | 546 |
| Images with format 12 | 56 | 454 |
| Images with format 1 | 0 | 71 |
| Images without starts | 1 | 21 |
| Segments with a starts table | 161 | 1,310 |
| Declared pages | 182 | 2,174 |
| Empty pages | 0 | 1 |
| Eight-byte locations | 51,425 | 1,222,674 |
| Pages containing a 4 KiB crossing | 46 | 1,154 |
| Steps crossing a 4 KiB boundary | 105 | 3,070 |
| Separate 4 KiB intervals containing locations | 287 | 5,243 |
| Consecutive pages touching at the last and first slots | 6 | 263 |

The reader uses only the 11-bit forward distance. It stops at zero and
rejects a successor outside its page. It never decodes a target,
authenticates a pointer, modifies a slot or resolves an import. See Apple's
[on-disk layout](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h)
and [ARM64e step calculation](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L1912-L1972).

* The first __DATA_CONST page of launchd has 967 locations. Its boundary
  steps are 4080 → 4096, 8176 → 8192 and 12272 → 12296. The second page
  contributes two crossings and __DATA contributes one.
* For the first dyld subtype the two __AUTH_CONST page ranges in the slice
  are [0xc8000, 0xcc000) and [0xcc000, 0xd0000). The first chain ends at
  offset 16376 and its eight bytes abut the second chain, which starts at
  offset zero on the next page. There is no step between these two slots.
* The dyld __DATA_DIRTY page has eight locations. One step goes from 192
  to 7224. In the full census eight starts occur above the first 4 KiB,
  including offset 6752 in fsck_hfs. No observed step skips an entire
  intermediate 4 KiB interval. Foundation has the one explicit empty page.
  The Swift Builtin_float library has no starts table entries.

These intervals rule out treating each 4 KiB piece as an independent
chain with a start copied from the enclosing page. All successors stay
inside the declared 16 KiB page.

## Public implementation comparison

[Apple dyld-1378 accepts 4 KiB or 16 KiB chain pages](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/ChainedFixups.cpp#L241-L284).
Its [loader takes the declared size from the segment](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2142-L2167)
and [places it in the linking request](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2064-L2073).
If a 16 KiB request reached the size comparison in this 4 KiB kernel,
the result would be EINVAL. The pinned local source is bsd/vm/vm_unix.c
at lines 2584–2589 and 2770–2779.

Under the public loader's [conditional region selection](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2126-L2198),
eligible shapes have more than one page or carry the
[read-only-after-fixups flag](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/UnsafeHeader.h#L276-L285).
The comparison uses the local five-region limit per image. Among the
strong dependencies, 12 regions in nine images meet that shape, covering
33 pages and 77 crossings. This count is conditional on the loader using
this facility. The public macOS [no-cache case](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp#L189-L193)
uses mode zero and the loader can also handle linking in process.

The recovery volume contains dyld-27200.1. Neither its runtime choice nor
a map_with_linking syscall has been observed. PID 1 still stops at EL1.
This read-only comparison supplies no reason to change signatures, trust
inputs or enforcement.
