import unittest
from pathlib import Path
from unittest.mock import patch

from build_host import budget as b


class Budget(unittest.TestCase):
    def calculate(self, available=7547, disk=10000, cap=None, slots=16, **kw):
        host = {"MemTotal":7547*b.MIB,"MemAvailable":available*b.MIB}
        quota = (None if cap is None else cap*b.MIB,slots)
        tools = kw.pop("tools",dict(ninja="1",clang="22",qemu="8"))
        return b.plan(host,quota,disk*b.MIB,tools,b.recipe(),**kw)

    def test_ram_disk_and_busy(self):
        def resume(**kwargs):
            return self.calculate(**kwargs)["alternatives"]["m3_restore"]
        self.assertEqual(resume(available=6640,disk=3704)["max_guests"],1)
        for bad in (dict(available=6639),dict(disk=3703),dict(cap=6639),
                    dict(slots=1),dict(job_mib=4096),dict(busy=True)):
            result = resume(**bad)
            self.assertEqual(result["max_guests"],0)
            self.assertTrue(result["blocked_by"])
            self.assertEqual(result["preparation_workers"],0)
        self.assertEqual(resume()["independent_workers"],0)

    def test_worker_limits(self):
        def workers(**kwargs):
            row = self.calculate(**kwargs)["alternatives"]["cached_compile"]
            self.assertEqual(row["guests"],0)
            self.assertEqual(row["fits_fixed_four"],row["max_workers"]==4)
            return row["max_workers"]
        self.assertEqual(workers(),4)
        self.assertEqual(workers(available=768+2047),1)
        self.assertEqual(workers(disk=2048+512),2)
        self.assertEqual(workers(cap=767),0)
        self.assertEqual(workers(slots=3),3)
        self.assertEqual(workers(busy=True),0)
        self.assertEqual(workers(job_mib=3072),2)
        with self.assertRaises(ValueError):
            workers(job_mib=0)

    def test_tools(self):
        rows = self.calculate(tools=dict(ninja=None,clang="22",qemu=None))["alternatives"]
        self.assertEqual(rows["cached_compile"]["ninja_jobs"],0)
        self.assertEqual(rows["m3_restore"]["max_guests"],0)
        self.assertEqual(rows["cached_compile"]["max_workers"],4)

    def test_cgroup_hierarchy(self):
        root = Path("/cgroup")
        files = {}
        for place,limit,high,used,cpu,mask in (
            (root,"max","max","999","max 100000","0-5,8,10-15"),
            (root/"a","8192","6000","3000","250000 100000","1,3-5"),
            (root/"a"/"b","3500","max","4","max 100000","1,3-5")):
            files.update({place/"memory.max":limit,place/"memory.high":high,
                          place/"memory.current":used,place/"cpu.max":cpu,
                          place/"cpuset.cpus.effective":mask})
        with patch.object(Path,"read_text",lambda p:files[p]),patch.object(Path,"exists",lambda p:p in files):
            self.assertEqual(b.limits("0::/",root),(None,13))
            self.assertEqual(b.limits("0::/a/b",root),(3000,2))
            files[root/"a"/"b"/"memory.current"]="4200"
            self.assertEqual(b.limits("0::/a/b",root),(0,2))
        for malformed in ("0::/../path","1:memory:/x","0::/a\n0::/b"):
            with self.assertRaises(ValueError):
                b.limits(malformed,root)
        with self.assertRaises(ValueError):
            b.cpus("0-2,1-3")

    def test_meminfo(self):
        sample = "MemTotal: 100 kB\nMemFree: 2 kB\nMemAvailable: 50 kB\nSwapFree: 100 kB\n"
        self.assertEqual(b.meminfo(sample)["MemAvailable"],51200)
        for bad in (sample*2,sample.replace("Available","Cache"),sample.replace("50","110")):
            with self.assertRaises(ValueError):
                b.meminfo(bad)

    def test_both_readback_profiles(self):
        old = 'check(loaded.read_bytes()==buf,"guest payload mismatch at "+stamp)'
        new = """
        READBACK_CHUNK = 1 << 20
        def payload_matches(stream, expected):
            block = bytearray(min(READBACK_CHUNK, len(reference)))
            count = stream.readinto(block)
            return stream.read(1) == b""
        with loaded.open("rb") as stream:
            check(payload_matches(stream,buf),"guest payload mismatch at "+stamp)
        """
        for source,mode,size in ((old,"whole",504),(new,"stream_1mib",1)):
            self.assertEqual(b.readback_profile(source),mode)
            with patch.object(b,"recipe",return_value=b.recipe()|{"readback":mode}):
                costs = self.calculate()["estimates_mib"]
            self.assertEqual(costs["readback_buffer"],size)
            self.assertEqual(costs["readback_extra_reserve"],504-size)
            self.assertEqual(costs["m3_min_available"],6640)
        for source in ("",old+"\n"+new,new*2,new.replace("1 << 20","2 << 20"),
                       new.replace("stream.readinto(block)","stream.read()")):
            with self.assertRaisesRegex(ValueError,"readback"):
                b.readback_profile(source)

    def test_recipe_change(self):
        original = Path.read_text
        for before,after in (("4 << 30, 34","8 << 30, 34"),("640 << 20","720 << 20"),
                             ("-n 2 ","-n 8 "),("0x1f7fc000","0x207fc000")):
            with patch.object(Path,"read_text",lambda p:original(p).replace(before,after)):
                with self.assertRaisesRegex(ValueError,"changed recipe"):
                    b.recipe()


if __name__=="__main__":
    unittest.main()
