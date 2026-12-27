# Diskless XNU cold-entry checkpoint

Run the following from the WSL build-ci checkout with its original sibling m1-work and edk2-clangpdb directories. All inputs stay local.

```sh
python3 -B -m entry_board.checkpoint
python3 -B -m unittest -v entry_board.test_labels
```

The first command checks the 57 original capture files, both PE images, the diagnostic kernel from CI 52109868284, 27 staged sources, the independent rebuild and the archived execution path. It opens no device and starts no VM. A new output directory changes the quoted absolute incbin filename in PayloadData.S and consequently its source manifest. Both GenFw PE files must remain byte-identical.

To repeat only the private offline build using the reviewed source labels, run the following with LLVM 22 and the pinned EDK2 BaseTools.

```sh
bash entry_board/build.sh --reproduce ../m1-work/entry-integration/run-v8lmcOmz \
  463b7242eb109ec594b939c4d10136723fc31d138063127ab07f6fdfe4123175 \
  89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c \
  5304753d3ae418707450585dfa8e53267f2358b1eb82560d1d7ffd6646042c9d \
  --kernel ../m1-work/kernel/52109868284/mach.opd2511.entrylog \
  --sha256 08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51
```

Omitting the --reproduce group creates a separate build with new labels. Use the resulting input.json and final PE digests for that build. The run module accepts --replay with its original vm- directory. Without --replay it launches a diskless ArmVirt pair. The Board profile must reject the virtual CPU. Only QemuEntryLogger.efi is expected to reach the kernel in that test.

The terminal diagnostic links a distinct Mach-O. It preserves the OS debug lock and records the cold path after the XNU bootstrap page tables are populated, before translation or arm_init. The normal standalone and collection artifacts are separate. No ADT, storage, device launcher, flash command or reboot path is supplied here.

| Input | EFI orange | XNU yellow | Scope |
|---|---|---|---|
| BoardEntryLogger.efi | 0xd9f319bc | 0xb9f319bc | Static verification only |
| QemuEntryLogger.efi | 0x47c855df | 0x57c855df | Diskless ArmVirt |

The board PE is a 26,262,016-byte loader input. No final transport envelope has been archived for it. The prior 18,432-byte experiment measured only EBS and panel continuity. Its authorization is exhausted. Retain HOLD for board operations. A colored frame alone cannot establish entry, mapping ownership or the final wait PC.
