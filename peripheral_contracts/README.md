# OPD2511 peripheral object checks

This host-only comparison uses B42 compiler records, the earlier CI 52076903323 uninstrumented kernel and pinned local sources. Run from the WSL build-ci directory.

```sh
python3 -B peripheral_contracts/check.py --sources ../m1-work/peripheral-compat-fE83Qqik/public
```

The two original entry objects must match the saved import and export sets. An object compilation pass does not establish provider closure, device compatibility, Metal support or hardware execution.

The one-line scanout_writer.patch changes the declaration for the writer build only. It is applied to a disposable local copy for comparison. Its source is [UniXNU/Adreno740 at 0bd6c5e4](https://github.com/UniXNU/Adreno740/blob/0bd6c5e4528833401bd635224862c3f111587866/NativeAdrenoScanoutSync.h), Git blob d1b67da4247f9b064a18f0887c21bbcc3c0979eb. The accompanying [MIT license](Adreno740.LICENSE) is the original Git blob 8803ca3258ca670bd45c3ee0d411aa8297932a73.

The instrumented entry kernel contains neither this patch nor any of these candidate device objects. Keep unresolved strong and weak imports distinct.
