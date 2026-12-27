# Strict XNU observations · 2026-12-28 UTC+8

[Apple toolchain job 52137415235](https://github.com/elyue-0/opd2511-build/actions/runs/52137415235) built the revision `b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7`. Both final links have zero undefined symbols. The recovery system remains at **M3 HOLD**. The [physical entry observation](../trial4/README.md) used its own diagnostic kernel. These new results all come from ArmVirt.

| ArmVirt record | Input | Last verified observation |
| --- | --- | --- |
| test-6bpxziwq | Strict standalone | Three startup initializers equal 1 at both arm_init_target and arm_vm_init |
| test-5rt9skmo | Strict standalone | arm_vm_init returned. Image4 interface unavailable at kern_trustcache.c line 592 |
| test-8ptae97v | Five roots, no volume | AppleImage4 and AMFI registered, reached _bsd_init |
| test-vh31_rc_ | Five roots, recovery | Observer incorrectly requested the old process_signature stack. No final translation record. Keep this failed capture separate |
| test-nmw420yp | Five roots, recovery | APFS md0s1 and devfs mounted. PID 1 died in EL1 following the launchd signature failure |

The [kernel review](receipts/52137415235/review.json) binds the two measured layouts and fresh symbol map. Both layouts retain four holds covering incomplete KPI declarations, omitted personalities, one stack import difference, and executable stock bytes outside the selected modules. The [five-root report](observations/52137415235-recovery.json) uses a separate directory to keep the [nine host receipts](receipts/52137415235) reproducible. The guest reads an unmodified recovery volume copied into transient RAM. The ESP is read-only and no host disk backs md0.

The completed run records 60 continuation and 71 root stops. Three signing-policy words read 1 at 28 stops, including both sides of cs_init and the final panic. Forcing library validation for every process is a research configuration with possible compatibility consequences. The chosen memory map exists. Its TrustCache property lookup returned −1 and the three observed population counters stayed zero. The launchd CDHash was queried with types 1, 2 and 3. Each returned 56, then the MAC callback returned EPERM. The signature loader, parser and program loader each returned LOAD_FAILURE (4). The reason created at _exec_mach_imgact + 0xdbc was delivered with SIGKILL and found again in the panic arguments and reason object. OS_REASON_EXEC 9 / EXEC_EXIT_REASON_BAD_MACHO 1 does not establish a malformed image. No final exec errno or EL0 entry was observed. The historical diagnostic's two MAC rejections and six queries remain [separate](../platform_lab/STARTUP.md).

The [separate delayed-stack recovery](DELAYED_RECOVERY.md) preserves these observations and independently checks both images.

## Local replay

Use an existing authorized checkout with the saved evidence. The first two commands need no kernel, device or recipient key. The observation checker returns 2 for the expected hold and 1 for invalid evidence.

```sh
python3 -I -B -S build_replay/host_reports.py --receipts policy_restore/receipts/52137415235
python3 -B -m policy_restore.recovery
OPD_MEASURED_CHAIN=chain OPD_ENFORCED_MAPPING="$M" python3 -B -m unittest policy_restore.test_recovery policy_restore.test_measured
python3 -B chain/verify_saved.py chain/test-nmw420yp --kernel "$M/apfs/kernel.macho" --sha256 413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af
```

M is the absolute private two-layout directory. The last two commands use the authorized original inputs. Keep the actual images, mapping records, recovery volume, keys and local observations outside Git. The [encrypted intake](../build_replay/intake/README.md) and [standalone recovery](../archive_budget/STRICT_RESTORE.md) have their own checks.

The immediate dependency is a legitimate, supported restore trust path for the exact image and platform. A matching digest in a supplied cache cannot establish that the running kernel loaded it. No change to the trust chain or additional physical boot was authorized.
