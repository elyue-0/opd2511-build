"""Host-only replay checks. No QEMU subprocess or memory access."""
import json
import os
import struct
import unittest

from . import bootlog as b


class Intervals(unittest.TestCase):
    def test_clipped(self):
        text = bytes(range(256))*90
        prefix = b.merge(b"", 10000, text[:10000])
        self.assertEqual(b.merge(prefix, len(text), text[-16384:]), text)
        self.assertEqual(b.merge(prefix, len(prefix), prefix), prefix)

    def test_gap_wrap_rewind_conflict(self):
        for n, tail in ((16389, bytes(16384)), (131072, bytes(16384)), (3, b"abc"),
                        (6, b"abCdef"), (6, b"cdef")):
            with self.subTest(n=n), self.assertRaises(ValueError):
                b.merge(b"abcd", n, tail)

    def test_early_append_only(self):
        event = struct.pack("<Q32sQIIQ", 2, b"two", 0, 0x07020010, 0, 0)
        log = dict(state={"_kd_early_done": 0, "_kd_early_index": 1, "_kd_early_overflow": 0},
                   kdebug="EARLY_RECORDS", events=b.decode_kd(event, 1))
        self.assertEqual(b.check_event(log, b"", event), event)
        with self.assertRaises(ValueError):
            b.check_event(log, b"\x01"*64, event)
        log["state"]["_kd_early_overflow"] = 1
        with self.assertRaises(ValueError):
            b.check_event(log, b"", event)

    def test_closed_data_rejected(self):
        log = dict(state={"_kd_early_done": 1, "_kd_early_index": 22, "_kd_early_overflow": 0},
                   kdebug="CLOSED_BUFFER_MAY_BE_FREED", reads={})
        previous = bytes(21*64)
        self.assertEqual(b.check_event(log, previous, b""), previous)
        with self.assertRaises(ValueError):
            b.check_event(log, previous, bytes(22*64))
        log["reads"]["kd_early_buffer"] = {}
        with self.assertRaises(ValueError):
            b.check_event(log, previous, b"")

    def test_shape_and_ambiguity(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            b.glyphs(bytes(4096))
        with self.assertRaisesRegex(ValueError, "cursor"):
            b.decode_frame(bytes(800*600*4), {bytes(128): (32, False)})
        with self.assertRaisesRegex(ValueError, "unknown"):
            b.decode_frame(bytes(800*600*4), {})

    def test_translation(self):
        path = [["0x1000", "0x2003"], ["0x2000", "0x400401"]]
        record = dict(pages=[dict(va="0x24", pa="0x400024", size=1, path=path)],
                      raw="42", sha256=b.digest(b"B"))
        self.assertEqual(b.translated(record, 0x1000, 36, 0x400000), b"B")
        for slot, entry in (("0x2008", "0x400401"), ("0x2000", "0x400001"),
                            ("0x2000", "0x600401"), ("0x2000", "0x400403")):
            path[-1] = slot, entry
            with self.assertRaises(ValueError):
                b.translated(record, 0x1000, 36, 0x400000)


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "set OPD_SOURCE_CHAIN to the local chain captures")
class Replay(unittest.TestCase):
    def test_all(self):
        result = b.run()
        self.assertEqual((result["snapshots"], result["matched_rows"]), (524, 540))
        self.assertEqual(result["observed_event_22"], "ktrace")
        self.assertEqual(result["runs"][b.TRACE_RUN]["closure"]["sha256"],
                         "4f3ff9417edadb10974f7cefc9d12d4fcc4b4242bc951afb6a398eabe08d34a6")
        self.assertEqual([r["recovered_prefix"] for r in result["runs"].values() if r["fileset"]],
                         [6209, 6209, 6209, 6208])

    def test_closure_registers(self):
        ordinary, _ = b.ordinary_stops()
        root = b.CHAIN/("test-"+b.TRACE_RUN)
        files = json.loads(b.sealed(root/"result.json", b.ARCHIVES[b.TRACE_RUN]))["files"]
        syms = {k: int(v, 16) for k, v in json.loads(b.sealed(root/"symbols.json", files["symbols.json"])).items()}
        for field in ("x0", "x30", "pc", "TTBR1_EL1"):
            def changed(name):
                raw = b.sealed(root/name, files[name])
                if name == "kd_begin.json":
                    return json.dumps(json.loads(raw) | {field: "0x1"}).encode()
                return raw
            with self.subTest(field=field), self.assertRaises(ValueError):
                b.closure(changed, ordinary, syms)


if __name__ == "__main__":
    unittest.main()
