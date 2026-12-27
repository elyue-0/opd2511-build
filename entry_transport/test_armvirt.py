"""No firmware needed. Validate the trace decoder against synthetic mutations."""
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from . import armvirt as a


def row():
    witness = ("BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE "
               "BACKUP_OK BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK CLOCK "
               "RESTORE_BEGIN RESTORE_OK FREE_OK HOLD").split()
    witness[9] += " 00000000000000AA"
    witness[14] += " 0000000080000000 000000000124F800 000000000635EEBB"
    witness[16] += " 00000000000000AA"
    witness[-1] += " DWELL"
    return dict(blocks=[[2528, 1032064, 0], [1034592, 128, 0]],
                allocation=[2, 2, 196612, 0x108000000, 0, 0x108000000],
                read=[0x108004000, 528465920, 0, 528465919], first_bytes="5245414454455354",
                boundary="530000", eof=[], close=[0, 0], io_rejected=1, video=[0]*6,
                witness_free=[0x4632f000, 48, 0], efi_return=0x8000000000000007, witness=witness)


class Loader(unittest.TestCase):
    def test_trace_request_completion_and_invalid_events(self):
        head = "virtio_blk_handle_read vdev a req x sector 2528 nsectors 1032064\n"
        tail = "virtio_blk_handle_read vdev a req y sector 1034592 nsectors 128\n"
        good = "virtio_blk_req_complete vdev a req x status 0\n"
        bad = "virtio_blk_req_complete vdev a req y status 1\n"
        self.assertEqual(a.sectors(head+tail+bad+good), [[2528, 1032064, 0], [1034592, 128, 1]])
        for data in (head+head, head+tail+good, bad, head.replace("read", "write")+good,
                     head.replace("2528", "100000000")+good, good.replace("0", "2")):
            with self.subTest(trace=data), self.assertRaises(ValueError):
                a.sectors(data)

    def test_short_read_must_stop_before_eof_or_video(self):
        short = row()
        a.verify("short", short)
        for field, change in (("eof", [1, 0, 0]), ("read", [a.PA, a.N, 0, a.N]),
                              ("boundary", "537500"), ("io_rejected", True),
                              ("video", [1]*6), ("first_bytes", "00"*8), ("close", [1, 0]),
                              ("witness_free", [a.PA, 196612, 0]), ("efi_return", 0),
                              ("witness", short["witness"][:-1] + ["EBS_ATTEMPT_ONCE"]),
                              ("unverified_authority", 1)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                a.verify("short", {**short, field: change})

    def test_error_count_zero_does_not_clear_memory(self):
        fault = dict(row(), read=[a.PA, a.N, a.DEVICE_ERROR, 0], boundary="000000")
        fault["blocks"][1][2] = 1
        a.verify("tail-io", fault)
        with self.assertRaises(ValueError):
            a.verify("tail-io", dict(fault, first_bytes="00"*8))
        fault["blocks"] = [[2528, 1032064, 1]]
        with self.assertRaises(ValueError):
            a.verify("first-io", fault)
        a.verify("first-io", dict(fault, first_bytes="00"*8))

    def test_eof_probe_is_distinct_from_tail_payload(self):
        full = dict(row(), read=[a.PA, a.N, 0, a.N], boundary="537500", eof=[1, 0, 1, "ca"])
        a.verify("extra", full)
        with self.assertRaises(ValueError):
            a.verify("extra", dict(full, eof=[1, 0, 0]))
        with self.assertRaises(ValueError):
            a.verify("exact-invalid-adt", full)
        full.update(eof=[1, 0, 0], io_rejected=0, video=[0x46ca0000, 1, 3200, 800, 600, 32])
        a.verify("exact-invalid-adt", full)

    def test_file_and_report_drift(self):
        with tempfile.TemporaryDirectory() as name:
            d = Path(name)
            (d/"result.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                a.inputs(d)
            for data in (b'{"cases":{},"cases":{}}', json.dumps({"cases": {}}).encode()):
                report = d/"test.json"
                report.write_bytes(data)
                with self.assertRaises(ValueError):
                    a.replay(report)

    @unittest.skipUnless(os.name == "posix", "Linux sparse FAT16 control")
    def test_extra_cluster_both_fats_and_read_only_sparse_disk(self):
        with tempfile.TemporaryDirectory() as name:
            d = Path(name)
            path = d/a.medium(d, b"test-only", "extra")
            esp = a.esp
            with path.open("rb") as f:
                disk = f.read(esp.IMAGE)
                self.assertEqual(struct.unpack_from("<I", disk, esp.ROOT+92)[0], a.N+1)
                end = 5 + a.N//esp.CLUSTER
                for start in (esp.FAT, esp.FAT+esp.FAT_SECTORS*esp.SECTOR):
                    self.assertEqual(struct.unpack_from("<HH", disk, start+2*(end-1)), (end, 65535))
                f.seek(esp.IMAGE+a.N-2)
                self.assertEqual(f.read(3), b"\x53\x75\xca")
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            self.assertLess(path.stat().st_blocks*512, 4 << 20)


if __name__ == "__main__":
    unittest.main()
