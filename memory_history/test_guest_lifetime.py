"""Host-only controls and replay of the optional original QEMU receipts."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from memory_history import guest_lifetime as g

CAPTURE = Path(os.environ.get("OPD_VM_CAPTURE", "chain/test-6_b7wuta"))
MEDIA = Path(os.environ.get("OPD_DESKTOP_MEDIA", "../round4/a07"))


def example():
    # Two bytes crossing a 4 KiB boundary, with non-adjacent physical leaves.
    regs = dict(TCR_EL1=2 << 30 | 25 << 16, TTBR1_EL1=0x50000000)
    parts = []
    for i, pa in enumerate((0x60000fff, 0x60002000)):
        va = 0xffffff8000000fff+i
        path = [["0x50000000", "0x50001003"], ["0x50001000", "0x50002003"],
                [hex(0x50002000+i*8), hex((pa & -g.PAGE) | 3)]]
        parts.append(dict(va=hex(va), pa=hex(pa), size=1, path=path))
    item = dict(pages=parts, raw="0102", sha256=sha256(b"\x01\x02").hexdigest())
    return dict(reads={"field": item}), regs


class Controls(unittest.TestCase):
    def test_discontinuous_pages_and_shared_slots(self):
        reads, slots = g.observed_addresses(*example())
        self.assertEqual(reads, [(0x60000fff, 0x60001000), (0x60002000, 0x60002001)])
        self.assertEqual(len(slots), 4)

    def test_corrupt_path_data_boundaries(self):
        for change in ("bad_slot", "alias", "pa", "va", "large", "truncated", "empty", "hash", "tcr"):
            data, regs = example()
            item = data["reads"]["field"]
            last = item["pages"][-1]
            if change == "bad_slot":
                last["path"][-1][0] = "0x50002000"
            if change == "alias":
                # Same next table but a different descriptor at one physical slot.
                last["path"][0][1] = "0x2000000050001003"
            if change in ("pa", "va"):
                last[change] = hex(int(last[change], 16)+1)
            if change == "large":
                last["size"] = 2
            if change == "truncated":
                item["pages"].pop()
            if change == "empty":
                last["path"].clear()
            if change == "hash":
                item["raw"] = "0103"
            if change == "tcr":
                regs["TCR_EL1"] = 0
            with self.subTest(change=change), self.assertRaises(ValueError):
                g.observed_addresses(data, regs)

    def test_unions_across_stops_are_not_peaks(self):
        a = dict(stage="a", tables={0x1000, 0x2000}, slots={0x1008, 0x2000}, reads=[(0, 12)],
                 leaves={("image", 0, 4096)}, ttbr0=0, ttbr1=0x1000)
        b = dict(a, stage="b", tables={0x1000, 0x3000}, slots={0x1008, 0x3008}, reads=[(8, 16)], ttbr0=1)
        out = g.aggregate([a, b])
        self.assertEqual((out["distinct_tables"], out["max_tables_at_one_stop"]), (3, 2))
        self.assertEqual((out["observed_bytes"], out["distinct_byte_addresses"]), (20, 16))
        self.assertEqual(out["leaf_union_bytes"], 4096)
        self.assertNotIn("ttbr0_base", out)

    def test_last_cluster_and_touching_page(self):
        limits = dict(esp_tail_bytes=16384, loader_tail_bytes=32768)
        samples = dict(pages=[dict(role="table", page="0x14000")],
                       phases=[dict(ttbr0_base="0x10000")]*2)
        cases = g.budget({"exact": 16384, "plus": 16385}, limits, samples, 0x10000)
        self.assertEqual(cases["exact"]["esp_delta_bytes"], 0)
        self.assertEqual(cases["exact"]["historical_page_intersections"]["table"], 0)
        self.assertEqual(cases["plus"]["esp_delta_bytes"], -16384)
        self.assertEqual(cases["plus"]["loader_delta_bytes"], 0)
        self.assertEqual(cases["plus"]["historical_page_intersections"], dict(table=1, dynamic=0, ttbr0=1))
        for size in (False, -1, 0, 1.5):
            with self.assertRaises(ValueError):
                g.budget({"bad": size}, limits, samples, 0x10000)


@unittest.skipUnless((CAPTURE/"result.json").is_file(), "pinned trace unavailable")
class Trace(unittest.TestCase):
    def test_occupancy(self):
        out = g.review(CAPTURE)
        self.assertNotIn("hypothetical_single_append", out)
        self.assertEqual(out["limits"], dict(mapped_tail_bytes=276824064, loader_tail_bytes=274743296,
                                             esp_tail_bytes=141328384, fixed_profile_extra_bytes=0))
        spans, trace = out["ranges"], out["samples"]
        self.assertEqual(spans["ramdisk"]["end_exclusive"], spans["vm_roots"]["start"])
        self.assertEqual(spans["efi_stack"]["end_exclusive"], spans["loaded_efi"]["start"])
        self.assertEqual((spans["ramfb"]["bytes"], spans["pixels"]["bytes"]), (3145728, 1920000))
        total = trace["total"]
        self.assertEqual((total["stops"], total["chunks"], total["distinct_byte_addresses"]),
                         (119, 3291, 44166))
        self.assertEqual((total["distinct_tables"], total["max_tables_at_one_stop"],
                          total["distinct_descriptor_slots"]), (21, 13, 106))
        self.assertEqual(total["highest_table_end"], "0x128530000")
        self.assertEqual(trace["highest_dynamic_end"], "0x1297de000")
        self.assertEqual([p["stops"] for p in trace["phases"]], [48, 49, 22])
        self.assertEqual(trace["phases"][-1]["ttbr0_base"], "0x1284ff000")
        self.assertNotIn("nonce", json.dumps(out))

    @unittest.skipUnless((MEDIA/"canonical.json").is_file(), "pinned receipts unavailable")
    def test_media(self):
        cases = g.review(CAPTURE, MEDIA)["hypothetical_single_append"]
        self.assertEqual(cases["roots_and_caches"]["historical_page_intersections"],
                         dict(table=15, dynamic=0, ttbr0=1))
        packed = cases["with_app_and_msys"]
        self.assertEqual((packed["raw_bytes"], packed["esp_delta_bytes"]), (134023031, 7290880))
        self.assertEqual(packed["historical_page_intersections"], dict(table=21, dynamic=7, ttbr0=2))
        self.assertEqual(cases["with_app_and_expanded_msys"]["loader_delta_bytes"], -7225344)

    @unittest.skipUnless((MEDIA/"canonical.json").is_file(), "pinned receipts unavailable")
    def test_declared_or_mismatched_original(self):
        media = json.loads(g.read(MEDIA/"media.json", g.MEDIA))
        index = json.loads(g.read(MEDIA/"canonical.json", g.INDEX))
        changed = deepcopy(media)
        changed["media"]["SystemOS"]["objects"]["Cryptex1,SystemOS"]["bytes_checked"] = True
        with self.assertRaises(ValueError):
            g.media_cases(changed, index)
        index["origin"]["bytes"] += 1
        with self.assertRaises(ValueError):
            g.media_cases(media, index)


if __name__ == "__main__":
    unittest.main()
