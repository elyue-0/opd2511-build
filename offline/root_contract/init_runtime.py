"""Read-only observation of XNU's initial root vnode and PID 1 lookup.

The caller arms sites only after the verified vfs_mountroot return of zero,
retires a hit before observe(), and checks each PC against the fileset. These
are kernel-only stops, including successful exec returns. None proves EL0.
"""
# Direct-call return offsets in the paired DEVELOPMENT kernel. Verify both the
# fileset and the stopped guest, since VFS_ROOT in particular has other callers.
CALLS = {
    "init_secure": ("_IOSecureBSDRoot", "_bsd_init", 0x7c4),
    "init_root": ("_VFS_ROOT", "_bsd_init", 0x7f4),
    "init_devfs": ("_devfs_kernel_mount", "_bsd_init", 0xa28),
    "init_bootstrap": ("_bsd_utaskbootstrap", "_bsd_init", 0xa34),
    "init_task": ("_bsdinit_task", "_bsd_ast", 0x320),
    "init_load": ("_load_init_program", "_bsdinit_task", 0x6c),
    "init_path": ("_load_init_program_at_path", "_load_init_program", 0x160),
    "init_fallback": ("_load_init_program_at_path", "_load_init_program", 0x1a4),
}
GLOBALS = ("_rootvnode", "_rootvp", "_rootdev", "_rootdevice", "_mountlist", "_initproc")
PATHS = {"init_path": "/usr/appleinternal/sbin/launchd.development",
         "init_fallback": "/sbin/launchd"}
RETURNS = ("init_root", "init_devfs", *PATHS)


def require(ok, message):
    if not ok:
        raise ValueError("init: " + message)


class InitTrace:
    def __init__(self, data, meta):
        import advance
        self.data = data
        self.base = int(meta["image_base"], 16)
        names = {"_lck_rw_unlock_exclusive", *GLOBALS}
        for fn, caller, _ in CALLS.values():
            names.update((fn, caller))
        syms = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=names)
        if "_IOSecureBSDRoot" not in syms:
            names.remove("_IOSecureBSDRoot")
        require(all(n in syms and self.base <= syms[n] < self.base + len(data) for n in names)
                and len({syms[n] for n in names}) == len(names), "missing or ambiguous symbols")
        self.symbols = syms
        self.sites = {}
        self.calls = {}
        for label, (fn, caller, offset) in CALLS.items():
            if fn not in names:
                continue
            pc, ret = syms[fn], syms[caller] + offset
            self.calls[label] = (pc, ret, self._call(pc, ret))
            if label != "init_fallback":
                self.sites[label] = pc
        # bsd_init.c:1058-1061. set_rootvnode was inlined in bsd_init.
        self.installed = syms["_bsd_init"] + 0x930
        self.unlock = self._call(syms["_lck_rw_unlock_exclusive"], self.installed)
        self.expected = next(iter(self.sites))
        self.pending = None
        self.bsd_sp = self.path_sp = self.root = self.process = None

    def _call(self, pc, ret):
        import advance
        offset = ret - self.base
        require(4 <= offset <= len(self.data)-4 and ret % 4 == 0, "caller outside image")
        raw = self.data[offset-4:offset]
        require(advance.decode_bl(ret, raw) == pc, "unreviewed call site")
        return raw

    @staticmethod
    def _arm(watch, pc, label):
        require(pc not in watch and label not in watch.values(), "watch collision " + label)
        watch[pc] = label

    def _path(self, stage, mem, regs):
        # kern_exec.c:10745-10753. Limit reads to the exact NUL-terminated
        # literals in the kernel. Do not follow pointers to user argv or envp.
        path = PATHS[stage]
        raw = path.encode("ascii") + b"\0"
        # Identical text occurs elsewhere in this fileset. Both call sites
        # materialize the path via ADRP x20, ADD x20,x20,#imm and MOV x2,x20.
        ret = self.calls[stage][1]
        start = ret - 0x28 - self.base
        page = int.from_bytes(self.data[start:start+4], "little")
        add = int.from_bytes(self.data[start+4:start+8], "little")
        move = int.from_bytes(self.data[start+32:start+36], "little")
        require(page & 0x9f00001f == 0x90000014 and add & 0xffc003ff == 0x91000294 and
                move == 0xaa1403e2, "unreviewed path address sequence")
        imm = ((page >> 5 & 0x7ffff) << 2) | (page >> 29 & 3)
        va = ((ret - 0x28) & ~4095) + (((imm ^ 0x100000) - 0x100000) << 12) + (add >> 10 & 4095)
        require(regs["x2"] == va, "wrong launchd literal")
        offset = va - self.base
        require(0 <= offset <= len(self.data)-len(raw) and
                self.data[offset:offset+len(raw)] == raw and
                mem.read(va, len(raw), "init.path") == raw, "unexpected launchd path")
        return path

    def _entry(self, stage, mem, regs, watch, row):
        pc, ret, call = self.calls[stage]
        sp = regs["sp"]
        require((regs["pc"], regs["x30"]) == (pc, ret), "entry PC or caller " + stage)
        require(mem.read(ret-4, 4, "init.caller") == call, "live call site " + stage)
        row.update(return_pc=hex(ret), entry_sp=hex(sp))
        if CALLS[stage][1] == "_bsd_init":
            if self.bsd_sp is None:
                self.bsd_sp = sp
            require(sp == self.bsd_sp, "changed bsd_init stack")
        if stage == "init_secure":
            require(regs["x0"] == self.symbols["_rootdevice"], "rootdevice argument")
            self.expected = "init_root"
        elif stage == "init_root":
            # x1 = fp-0x60, fp = sp+0xd0. Only read the slot on success.
            require(regs["x1"] == sp+0x70, "root vnode output slot")
            head = int.from_bytes(mem.read(self.symbols["_mountlist"], 8, "init._mountlist"), "little")
            require(head != 0 and head == regs["x0"], "VFS_ROOT mount argument")
            row.update(mount=hex(head), output_slot=hex(regs["x1"]))
        elif stage == "init_devfs":
            require(regs["x0"] == sp+16 and mem.read(sp+16, 5, "init.devfs") == b"/dev\0",
                    "unexpected devfs mount point")
            row["path"] = "/dev"
        elif stage == "init_bootstrap":
            self.expected = "init_task"
        elif stage == "init_task":
            # A different kernel thread executes bsdinit_task via the BSD AST.
            # initproc is opaque. Record only whether its storage is nonzero.
            row["initproc_present"] = any(mem.read(self.symbols["_initproc"], 8, "init._initproc"))
            self.expected = "init_load"
        elif stage == "init_load":
            self.process = regs["x0"]
            require(self.process != 0, "missing init process argument")
            self.expected = "init_path"
        elif stage in PATHS:
            require(regs["x0"] == self.process, "changed init process argument")
            if stage == "init_path":
                self.path_sp = sp
            require(sp == self.path_sp, "changed load_init_program stack")
            row["path"] = self._path(stage, mem, regs)
        if stage in RETURNS:
            self.expected = stage + "_ret"
            self._arm(watch, ret, self.expected)
            self.pending = (ret, sp)

    def _return(self, stage, mem, regs, watch, row):
        require(self.pending == (regs["pc"], regs["sp"]), "return PC or stack " + stage)
        self.pending = None
        self.expected = None
        w0 = regs["x0"] & 0xffffffff
        row.update(w0=w0, same_sp=True)
        if stage == "init_root_ret":
            if w0 == 0:
                raw = mem.read(regs["sp"]+0x70, 8, "init.root_out")
                self.root = int.from_bytes(raw, "little")
                row["vnode"] = hex(self.root)
                self.expected = "init_root_set"
                self._arm(watch, self.installed, self.expected)
        elif stage == "init_devfs_ret":
            # bsd_init ignores the errno, including ENOENT for missing /dev.
            row["path"] = "/dev"
            self.expected = "init_bootstrap"
        else:
            row["path"] = PATHS[stage[:-4]]
            if stage == "init_path_ret" and w0:
                self.expected = "init_fallback"
                self._arm(watch, self.sites["init_path"], self.expected)

    def observe(self, stage, mem, regs, watch):
        """Use either advance.Walk or Saved. Unrelated stages need no reads."""
        if not stage.startswith("init_"):
            return {}
        require(stage == self.expected, "unexpected stop " + stage)
        require(regs["cpsr"] & 0x1f in (4, 5) and regs["sp"] % 16 == 0 and
                0xffffff8000000000 <= regs["sp"] <= (1 << 64)-0xe0, "expected EL1 and kernel SP")
        row = dict(el0_observed=False)
        if stage in CALLS:
            self._entry(stage, mem, regs, watch, row)
        elif stage == "init_root_set":
            require(regs["pc"] == self.installed and regs["sp"] == self.bsd_sp and
                    mem.read(self.installed-4, 4, "init.unlock") == self.unlock, "root install point")

            def read(sym, size=8):
                return int.from_bytes(mem.read(self.symbols[sym], size, "init." + sym), "little")

            vnode = read("_rootvnode")
            row.update(rootvnode=hex(vnode), rootvp=hex(read("_rootvp")), rootdev=hex(read("_rootdev", 4)),
                       matches_output=vnode != 0 and vnode == self.root, same_sp=True)
            self.expected = "init_devfs"
        else:
            self._return(stage, mem, regs, watch, row)
        return row
