"""Inspect only the reviewed EL1 exec frame layout after reason.observe()."""
from .reason import PANIC, context, kernel_range, require

# _psignal_internal.cold.4, _psignal_internal (tail-called by
# _psignal_with_reason), _process_signature, ___mac_execve,
# _load_init_program_at_path. Saved X29 is at frame size - 16.
FRAMES = (0x60, 0xa0, 0xd0, 0x80, 0xa0)


def observe_exec(mem, regs, lookup_sp):
    """Bind the OS_REASON_EXEC panic to process_signature's original inputs.

    Use only on the 8b7da3bc... collection, with a successful reason.observe
    and the SP at entry to the observed /sbin/launchd fallback. No LR reads,
    PAC handling, stack dumps, user pointers, or traversal of ip_cs_error.
    """
    context(regs, {"_panic": PANIC})
    sp = regs["sp"]
    require(kernel_range(lookup_sp, 1, 16) and lookup_sp == sp + sum(FRAMES)
            and lookup_sp // 16384 == sp // 16384, "exec stack extent")
    require(all(type(regs.get(k)) is int for k in ("x24", "x25", "x26")), "exec registers")

    def read(va, n, label):
        raw = mem.read(va, n, "pid1." + label)
        require(len(raw) == n, "short " + label)
        return int.from_bytes(raw, "little")

    # Fixed offsets, no chain following. Skip the signed return addresses.
    offset = FRAMES[0] - 16
    for i, size in enumerate(FRAMES[1:]):
        require(read(sp + offset, 8, "fp" + str(i)) == sp + offset + size, "exec frame")
        offset += size

    # At _psignal_internal entry X20/X19 = imgp/p. One frame higher
    # ___mac_execve had placed p/imgp in X20/X19 before moving them to X0/X1.
    image = read(sp + 0xe0, 8, "imgp")
    require(kernel_range(image, 816, 8) and image == read(sp + 0x1b8, 8, "imgp_again"),
            "image_params pointer")
    require(kernel_range(regs["x24"], 1) and regs["x24"] == read(sp + 0xe8, 8, "proc")
            == read(sp + 0x1b0, 8, "proc_again"), "process identity")
    require(read(sp + 0xd8, 8, "kill_reason") == regs["x20"], "signal reason identity")

    # The only fields read are ip_flags, ip_mac_return and ip_cs_error.
    # The last one is opaque. For nonzero ip_mac_return the code tests that
    # error first, before considering a saved code-signature failure object.
    flags = read(image + 72, 4, "ip_flags")
    mac = read(image + 732, 4, "ip_mac_return")
    require(flags == regs["x25"] and flags & 0x10 == 0, "unexpected spawn or image flags")
    require(mac == regs["x26"], "MAC result drift")
    if mac:
        require(read(sp + 0xd0, 8, "signal_errno") == mac, "signalling errno drift")
    return dict(frame_bytes=sum(FRAMES), ip_flags=hex(flags), ip_mac_return=mac,
                ip_cs_error_present=bool(read(image + 808, 8, "ip_cs_error")),
                mac_denied=bool(mac), evidence="EL1_exec_frames_and_image_params")
