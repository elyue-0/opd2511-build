# Recovery support and the current PID 1 denial

This review covers the original 26C5035r restore ramdisk, the pinned ArmVirt
development collection and the upstream revisions linked below. It found no
documented way to start this single restore ramdisk with its original trust
requirements satisfied by the present guest. The conclusion is limited to
those inputs and tools.

## What the supported option needs

Apple exposes [startUpFromMacOSRecovery](https://developer.apple.com/documentation/virtualization/vzmacosvirtualmachinestartoptions)
for a [macOS VM on an Apple silicon Mac](https://developer.apple.com/documentation/virtualization/virtualize-macos-on-a-mac).
That model uses the Mac boot loader, a compatible Mac hardware model and
machine identifier, auxiliary storage, a restore image and guest storage.
This could supply an independent control on an eligible Mac. The API cannot
start the WSL ArmVirt profile or establish anything about OPD2511 hardware.

Apple describes the boot chain and recovery pairing in
[Boot modes](https://support.apple.com/guide/security/boot-modes-sec10869885b/web).
[Trust caches](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)
explains the platform code requirement and distinguishes personalized from
globally signed loadable caches. The archive's own manifest marks this
RestoreTrustCache trusted and personalized. The original bytes and matching
CodeDirectory rows are useful host evidence. The guest still needs an
authenticated handoff for the applicable role.

## What the reviewed sources establish

* The [UniXNU profile](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L30-L84)
  and [Iceland board](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/board.toml#L162)
  describe the installed system and its Static, System and App trust roles.
  They do not document a separately authenticated launch for these restore
  binaries. The [QEMU device tree fixture](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/scripts/qemu-entry/make-dt.py#L36)
  describes an environment. Its existence supplies no evidence of AMFI acceptance.
* [Apple XNU startup](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/kern/startup.c#L864-L872)
  initializes the runtime and loads static trust before lockdown. The
  [static loader](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_trustcache.c#L1167-L1210)
  reports an empty segment and returns. Corresponding local locations are
  osfmk/kern/startup.c lines 871–874 and bsd/kern/kern_trustcache.c lines
  1203–1244. This matches the guest message and zero cache counts already
  captured at fallback and panic.
* [XNU policy initialization](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_csr.c#L106-L215)
  interprets environment information when choosing security policy. Changing
  that policy is outside this experiment. No environment flags, guest
  verification settings, trust caches or code signatures were changed.

The next useful guest run needs a compatible, authenticated boot input or a
specific new observation. Preserve the verified launchd and dyld identities
from offline/root_contract/restore_code.py. Treat the MAC checks, final exec
signature result and actual EL0 instruction as separate observations. A host
file digest or cache membership alone establishes none of those outcomes.
