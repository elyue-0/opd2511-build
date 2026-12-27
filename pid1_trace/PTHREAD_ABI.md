# Recovery pthread registration on the three frozen XNU links

The recovery caller sends a **60-byte** registration record. The measured
M1 handler copies at most **56 bytes**, and checks the incoming version
against the supplied length of 60. This allows the observed length pair
through that particular check. The final four bytes remain outside the
exchange. Their effect is unresolved. No guest has demonstrated this call.

## Replay

Use the original lab's recovery APFS image, [dependency receipt](DYLD_BINDING.md),
M1 ordinary link from run 52076903323, diagnostic link from run 52109868284
and the 8b7da3bc ArmVirt collection. The report records the exact hashes.

```sh
python3 -B -Werror -m pid1_trace.pthread_abi --media ../round4/a07
OPD_DESKTOP_MEDIA=../round4/a07 python3 -B -Werror -m unittest -v pid1_trace.test_pthread_abi
```

The sorted report with final LF has SHA-256
`ea9359cff91fb7390ae081c0d1de65b6cf6261e616141099742cac97a7cde31a`.
The original-input tests also check 14 detached changes to the client and
provider records. Without the environment variable only two parser and
layout controls run. No input file, instruction, syscall table or process
is changed.

## What is present in these files

1. The recovery `libSystem.B.dylib` initializer offset identifies
   `_libSystem_initializer`. Its call sites at +132 and +240 target the
   original indirect stubs for `___pthread_init` and `_libdispatch_init`.
   The pthread routine calls `__pthread_bsdthread_init`, whose import stub
   identifies `___bsdthread_register`. The original kernel library's
   wrapper selects syscall 366. In a separate static path, dispatch's
   root-queue initialization calls the `_pthread_workqueue_setup` stub.
   The code cross-checks these targets against the symbol tables, on-disk
   calls, chained import rows and direct provider exports. This establishes
   call sites only. The public [pthread initializer](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/src/pthread.c#L2155-L2171)
   provides context for the registration step.
2. Each link's early startup entry has subsystem 18 and rank 1. Original
   fixup records connect it to the source pthread bootstrap. That routine
   calls `_pthread_start`, which supplies the internal function table to
   `_pthread_kext_register`. The callback table has version 0 and its
   registration slot at byte 88 points to `__bsdthread_register`. The
   table itself is compiled in. A separate pthread member is unnecessary
   for this particular linkage. Its initial file status of 5 and the empty
   runtime pointer describe the pre-startup bytes. The actual registration
   result is unknown. See Apple's [table and registration](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/kern/kern_init.c#L18-L53).
3. All three 558-entry tables resolve row 366 to `_bsdthread_register`.
   The 24-byte row declares seven arguments. The separate 28-byte
   [compatibility field](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/sysent.h#L43-L54)
   describes 32-bit arguments. The compiled shim tests the callback table
   version and forwards the first six user fields in the version-0 branch.
   This explains the apparent discrepancy between the [syscall declaration](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/syscalls.master#L547)
   and [old callback signature](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/pthread/pthread_shims.c#L344-L362).

## The four-byte difference

The [public packed structure](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/kern/kern_internal.h#L75-L99)
is 56 bytes. Its fields label the matching prefix of the original recovery
initializer's constant stores. The exact recovery sources are unavailable.

| Byte offset | Public interpretation | Value in the recovery initializer |
| ---: | --- | ---: |
| 0 | Size written as the version | 60 |
| 8 | Dispatch queue offset | 160 |
| 24 | Thread-specific data offset | 224 |
| 28 | Return-to-kernel offset | 40 |
| 32 | Mach thread-self offset | 24 |
| 48 | Joinable offset in bits | 392 |
| 52 | Workqueue quantum expiry offset | 960 |
| 56 | Unknown word beyond the public layout | 1,920 |

The caller also passes 60 and 160 as length and queue arguments. The
measured handlers require at least eight bytes when a descriptor is
supplied. They use the shorter length for copy-in, compare the first
eight bytes with the original length and set the reply version to 56.
The copy-out uses the same short length. See Apple's [input checks](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/kern/kern_support.c#L549-L580)
and [reply handling](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/kern/kern_support.c#L625-L668).

The [positive-result feature check](https://github.com/apple-oss-distributions/libpthread/blob/1f4f5265b319111142f1bf3a27d4484ef5a98314/src/pthread.c#L2420-L2445)
in the recovery caller uses `0x4000001e`. All three handlers' baseline
success paths store `0x400001df`, which contains the required bits.
Other error conditions and runtime support remain untested.

This check stops at on-disk data. The original [EL1 denials](TRACE_PAIR.md)
precede all these calls. The next distinguishing evidence would be a lawful
exec followed by the observed result of syscall 366. A successful return
would still leave the tail word and actual dispatch behavior to verify.
