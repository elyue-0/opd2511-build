"""Small in-memory controls. No firmware, kernel, private archive or compiler required."""
import struct
import unittest

from boot_contract import check as c


def synthetic():
    pa, size = 0x108004000, 768 << 20
    addr, top = 0x1107fc000, 0x127800000
    va = c.VBASE
    tree = bytes(10404)
    tree_va = va + addr + 4096 - pa
    video = [0x46ca0000, 1, 3200, 800, 600, 32]
    raw = bytearray(c.ARG_SIZE)
    struct.pack_into("<HHI4Q", raw, 0, 2, 2, 0, va, pa, size, top)
    struct.pack_into("<QI", raw, 0x60, tree_va, len(tree))
    struct.pack_into("<Q", raw, 0x478, size)
    cmd = b"-noprogress vc-text=1 -v use_contiguous_hint=0 offline-apfs-load=1 rd=md0"
    raw[0x6c:0x6c+len(cmd)] = cmd
    before = bytes(raw)
    struct.pack_into("<6Q", raw, 0x28, *video)
    layout = dict(video=video, args_pa=hex(addr), kernel_pa=hex(pa), window=size, top_pa=hex(top),
                  adt_va=hex(tree_va), adt_pa=hex(addr+4096), tree_bytes=len(tree))
    regs = dict(SCTLR="0xfc54793d", TCR_EL1="0x80022a5192519", x0=hex(va+addr-pa),
                x20=hex(addr), x22=hex(va), x23=hex(pa), x24=hex(size), x26="0x0")
    return [raw, before, layout, regs, tree, "native19"]


class ContractTest(unittest.TestCase):
    def test_unsigned_ldr(self):
        loads = [0xf9400696, 0xf9400a97, 0xf9400e98, 0xf9423a9a]
        self.assertEqual(c.direct_loads(struct.pack("<4I", *loads))["x26"], "0x470")
        for bit in (1, 1 << 5, 1 << 10, 1 << 30):
            words = [*loads[:3], loads[3] ^ bit]
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, "LDR sequence"):
                c.direct_loads(struct.pack("<4I", *words))
        with self.assertRaisesRegex(ValueError, "LDR sequence"):
            c.direct_loads(struct.pack("<5I", *loads, loads[1]))
        with self.assertRaisesRegex(ValueError, "instruction alignment"):
            c.direct_loads(bytes(3))

    def test_gop_update_only(self):
        case = synthetic()
        c.recovery_contract(*case)
        for i in (0, 0x28, 0x58, 0x60, 0x68, 0x6c, 0x478):
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "GOP changes"):
                case[0][i] ^= 1
                try:
                    c.recovery_contract(*case)
                finally:
                    case[0][i] ^= 1

    def test_coherent_but_wrong_bytes(self):
        for i, reason in ((0, "ABI fields"), (4, "ABI fields"), (0x58, "ABI fields"),
                          (0x60, "ADT placement"), (0x64, "ADT placement"), (0x68, "ADT placement"),
                          (0x6c, "recovery command"), (0x46b, "recovery command"),
                          (0x46c, "ABI fields"), (0x470, "ABI fields"), (0x478, "ABI fields")):
            case = synthetic()
            case[1] = bytearray(case[1])
            case[0][i] ^= 1
            case[1][i] ^= 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, reason):
                c.recovery_contract(*case)

    def test_physical_vs_virtual(self):
        for key, value, reason in (("x20", "0x107fc000", "register"),
                                   ("x0", "0x1107fc000", "KVA"),
                                   ("x23", "0x08004000", "register"),
                                   ("x24", "0x100000000", "register"),
                                   ("x26", "0x1", "register"),
                                   ("SCTLR", "0x0", "translation state"),
                                   ("TCR_EL1", "0x0", "TG0 or TG1"),
                                   ("TCR_EL1", "0x80022a519a519", "TG0 or TG1")):
            case = synthetic()
            case[3][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, reason):
                c.recovery_contract(*case)

    def test_cold_mmu_and_continuation(self):
        raw, _, _, regs, _, _ = synthetic()
        regs["SCTLR"] = "0x30d00988"
        addr = int(regs["x20"], 16)
        c.check_registers(raw, addr, regs, translated=False)
        regs["SCTLR"] = "0x30d00989"
        with self.assertRaisesRegex(ValueError, "translation state"):
            c.check_registers(raw, addr, regs, translated=False)
        case = synthetic()
        case[4] = case[4][:-4]
        with self.assertRaisesRegex(ValueError, "ADT placement"):
            c.recovery_contract(*case)
        case = synthetic()
        case[5] = "scaled24"
        with self.assertRaisesRegex(ValueError, "recovery command"):
            c.recovery_contract(*case)


if __name__ == "__main__":
    unittest.main()
