"""Measure dispatch metadata for syscall 366 in sealed OPD2511 link products."""
import struct

from . import historical as h
from .pthread_user import check, direct, immediate, page_reference
from offline.check_candidate import chains
from offline.check_fixups import parse, walk

ROOT = h.ROOT.parent / "m1-work/kernel"
PRODUCTS = {
    "ordinary": (ROOT / "52076903323/mach.opd2511.standalone",
                 "f9c8e4f5a2c50b4b5723ebd8371dbcdb6669dfdc74ac52e2d927ad55174e7b71", 26238680),
    "entrylog": (ROOT / "52109868284/mach.opd2511.entrylog",
                 "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51", 26238800),
    "armvirt": (h.DEFAULT_KERNEL, *h.prelink.COMPRESSED),
}
# Opt-in only. Keep the three original inputs and their serialized report unchanged.
ENFORCED = (ROOT.parent / "enforced/52137415235/mach.opd2511.standalone",
            "cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121", 26222360)
STARTUP = "___startup_EARLY_BOOT_entry_source_pthread_bootstrap_23"
BOOTSTRAP = "_source_pthread_bootstrap"
TABLE = "_pthread_internal_functions"
SHIM = "_bsdthread_register"
HANDLER = "__bsdthread_register"
NAMES = {STARTUP, BOOTSTRAP, TABLE, SHIM, HANDLER, "_pthread_start", "_pthread_kext_register",
         "_pthread_functions", "_pthread519_pthread_kern", "__pthread_init", "_copyin", "_copyout",
         "_sysent", "_nsysent", "_source_pthread_status"}
SELECTOR = 366


class Product:
    def __init__(self, role):
        path, pin, size = ENFORCED if role == "enforced" else PRODUCTS[role]
        self.data = h.sealed(path, pin, size)
        kc = h.Mach(self.data, 0, 12) if role == "armvirt" else None
        self.member = h.Mach(self.data, kc.files[h.KERNEL][1] if kc else 0, 2)
        self.names = h.named(self.member, NAMES)
        check(len(set(self.names.values())) == len(NAMES), "ambiguous symbol targets")
        self.pin = pin
        if kc:
            labels = {addr: key for key, addr in self.names.items()}
            targets = {source: labels.get(dest) for source, dest, *_ in chains(kc, 8, {})}
            self.target = targets.get
        else:
            _, sections, *_ = parse(self.data)
            stats, pointers = walk(path, False)
            check(stats["sha256"] == pin, "standalone fixup input drift")

            def normalized(value):
                matches = [(*key, value-begin) for key, (begin, end) in sections.items()
                           if begin <= value < end]
                check(len(matches) == 1, "ambiguous section")
                return matches[0]

            labels = {normalized(value): name for name, value in self.names.items()}
            self.target = lambda va: labels.get(pointers.get(normalized(va), (None,))[0])

    def fields(self, name, delta, fmt):
        va = self.names[name]+delta
        n = struct.calcsize("<"+fmt)
        for start, _, off, size in self.member.segments.values():
            if start <= va < va+n <= start+size:
                return struct.unpack_from("<"+fmt, self.data, off+va-start)
        raise ValueError("unbacked kernel field " + name)

    def call(self, name, delta, target):
        word, = self.fields(name, delta, "I")
        check(direct(self.names[name]+delta, word) == self.names[target], "kernel call target")

    def reference(self, name, delta, reg, target, *, load=False):
        page, op = self.fields(name, delta, "II")
        base = page_reference(self.names[name]+delta, page, reg)
        code = 0xf9400000 if load else 0x91000000
        check(op & 0xffc003ff == code | (reg << 5) | reg and
              base + ((op >> 10) & 4095)*(8 if load else 1) == self.names[target],
              "kernel table reference")

    def verify(self, name, delta, *expected):
        check(self.fields(name, delta, str(len(expected))+"I") == expected,
              f"ABI changed in {name} + {delta:#x}")


def registration(k):
    check(k.fields(STARTUP, 0, "II") == (18, 1) and k.fields(STARTUP, 16, "Q") == (0,)
          and k.target(k.names[STARTUP]+8) == BOOTSTRAP, "EARLY_BOOT registration entry")
    k.call(BOOTSTRAP, 24, "_pthread_start")
    k.reference("_pthread_start", 12, 0, TABLE)
    k.reference("_pthread_start", 20, 1, "_pthread519_pthread_kern")
    k.call("_pthread_start", 28, "_pthread_kext_register")
    check(k.fields(TABLE, 0, "I") == (0,) and k.target(k.names[TABLE]+8) == "__pthread_init"
          and k.target(k.names[TABLE]+88) == HANDLER, "v0 registration callback")
    check(k.fields("_pthread_functions", 0, "Q") == (0,)
          and k.fields("_source_pthread_status", 0, "I") == (5,), "unexpected initial file state")

    check(k.fields("_nsysent", 0, "I") == (558,) and
          k.fields("_sysent", SELECTOR*24+16, "iHH") == (1, 7, 28) and
          k.target(k.names["_sysent"]+SELECTOR*24) == SHIM, "sysent row")
    k.reference(SHIM, 0x38, 8, "_pthread_functions", load=True)
    k.verify(SHIM, 0x40, 0xb9400109, 0xa9400aa1, 0xb94012a3, 0xa94196a4, 0xb9402aa6)
    # version < 1 selects the callback slot at 88, then passes the return location in X7.
    k.verify(SHIM, 0x54, 0x7100053f, 0x5400018b, 0xf9407108)
    k.verify(SHIM, 0x88, 0xf9402d10, 0xaa1403e0, 0xaa1303e7)
    return dict(early_boot_subsystem=18, rank=1, initial_file_status=5, selector=SELECTOR,
                sysent_count=558, row_stride=24, arguments=7, compat32_argument_bytes=28,
                callback_table_version=0, registration_slot=88, forwarded_user_fields=6)


def transfer(k):
    """Review only the descriptor copy bounds and the successful path's baseline bits."""
    k.verify(HANDLER, 0x3c, 0xaa0703f3)
    k.verify(HANDLER, 0x48, 0xf10020bf, 0x54000ae3)
    # X22 retains the supplied size. X25 receives min(X5, 56) for copyin and copyout.
    k.verify(HANDLER, 0x5c, 0xf100e0bf, 0x52800708, 0xaa0503f6, 0x9a8830b9,
             0x9100a3e1, 0xf90007e4, 0xaa0403e0, 0xaa1903e2)
    k.call(HANDLER, 0x7c, "_copyin")
    # The version check compares the copied first field with the supplied size.
    k.verify(HANDLER, 0x80, 0x35000960, 0xf94017e8, 0xeb16011f, 0x540008e1)
    k.verify(HANDLER, 0xac, 0xf90003f9)
    k.verify(HANDLER, 0x350, 0x52800709, 0xf90017e9)
    k.verify(HANDLER, 0x414, 0x9100a3e0, 0xaa1703e1, 0xf94003e2)
    k.call(HANDLER, 0x420, "_copyout")
    k.verify(HANDLER, 0x424, 0x35ffec20)
    lo, hi, write = k.fields(HANDLER, 0x42c, "III")
    mask = immediate(lo, 9) | immediate(hi, 9, high=True)
    check(write == 0xb9000269, "baseline feature store")
    return dict(minimum_header_bytes=8, maximum_copy_bytes=56, version_matches_supplied_size=True,
                reply_version=56, positive_base_features=hex(mask))


def review():
    results = {}
    for role in PRODUCTS:
        image = Product(role)
        results[role] = dict(**registration(image), **transfer(image))
    check(all(r == results["ordinary"] for r in results.values()), "registration ABI differs")
    return dict(links_sha256={role: spec[1] for role, spec in PRODUCTS.items()},
                common_fields=results["ordinary"])
