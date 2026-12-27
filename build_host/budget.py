"""Read-only WSL capacity estimate for cached work. Does not start a build or guest."""
import argparse
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MIB = 1 << 20
TOOLS = {"ninja":"/usr/bin/ninja", "clang":"/usr/lib/llvm-22/bin/clang",
         "qemu":"/usr/bin/qemu-system-aarch64"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def readback_profile(source):
    """Recognize the two reviewed comparisons without executing the recipe."""
    lines = [line.strip() for line in source.splitlines()]
    old = 'check(loaded.read_bytes()==buf,"guest payload mismatch at "+stamp)'
    streamed = ('READBACK_CHUNK = 1 << 20', 'def payload_matches(stream, expected):',
                'block = bytearray(min(READBACK_CHUNK, len(reference)))',
                'count = stream.readinto(block)', 'return stream.read(1) == b""',
                'with loaded.open("rb") as stream:',
                'check(payload_matches(stream,buf),"guest payload mismatch at "+stamp)')
    if lines.count(old)==1 and not any(line in lines for line in streamed):
        return "whole"
    require("loaded.read_bytes()" not in source and all(lines.count(s)==1 for s in streamed),
            "review changed recipe chain/run.py readback")
    return "stream_1mib"


def recipe(root=ROOT):
    """Read source as text. Never import a build script or open the cached inputs."""
    def check(name, *strings):
        text = (root/name).read_text()
        require(all(text.count(s)==1 for s in strings), "review changed recipe "+name)
        return text
    check("entry/entry.py", "LOW_DRAM, HIGH_DRAM, SPARSE_DRAM = 1 << 30, 4 << 30, 34 << 30")
    chain = check("chain/run.py", 'opt.high and not opt.historic_pa', 'HIGH_DRAM if opt.high',
          '"-smp","1"', 'ram.attach(buf,tree,pa,args,out,origin)',
          'esp.build(temp,image.read_bytes(),buf)', 'ROOT/"handoff/build.sh"')
    mode = readback_profile(chain)
    check("chain/esp.py", "DISK = 640 << 20", "PAYLOAD = 0x1f7fc000")
    check("offline/ram_layout/layout.py", "RESTORE_WINDOW = 768 << 20", "RESTORE_BYTES = 368 << 20")
    check("platform_lab/ram.py", "RD_PA = 0x110800000", "BOOT_PA = 0x108004000")
    check("handoff/build.sh", "CLANG_BIN=/usr/lib/llvm-22/bin/", "-t CLANGPDB -n 2 ")
    check("offline/wsl_objects.py", "concurrent.futures.ThreadPoolExecutor(4)")
    payload = 0x110800000 + 368*MIB - 0x108004000
    require(payload == 0x1f7fc000, "restore geometry")
    return dict(guest_mib=4096, vcpu=1, restore_mib=368, window_mib=768,
                payload_bytes=payload, readback=mode, esp_mib=640, edk_workers=2, object_workers=4)


def meminfo(text):
    values = {}
    for name in ("MemTotal","MemAvailable"):
        matches = re.findall(r"^"+name+r":\s+(\d+) kB$",text,re.M)
        require(len(matches)==1, "missing or duplicate "+name)
        values[name] = int(matches[0])*1024
    require(0<=values["MemAvailable"]<=values["MemTotal"] and values["MemTotal"]>0,
            "invalid memory figures")
    return values


def cpus(text):
    count, last = 0, -1
    for token in text.split(","):
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", token)
        require(m, "invalid CPU set")
        lo,hi = int(m[1]),int(m[2] or m[1])
        require(last<lo<=hi, "overlapping CPU set")
        count += hi-lo+1
        last = hi
    return count


def limits(group, root=Path("/sys/fs/cgroup")):
    """Consider the caller's cgroup v2 and every visible ancestor."""
    require(group.startswith("0::/") and "\n" not in group and ".." not in group.split("/"),
            "expected unified cgroup v2")
    parts = group[3:].strip("/").split("/") if group!="0::/" else []
    require(all(s and s!="." for s in parts), "invalid cgroup path")
    memory, slots = [], []
    for i in range(len(parts)+1):
        parent = root.joinpath(*parts[:i])
        def read(name):
            return (parent/name).read_text().strip()
        for key in ("memory.max","memory.high"):
            limit = read(key)
            if limit!="max":
                current = read("memory.current")
                require(limit.isdecimal() and current.isdecimal(), "invalid memory quota")
                memory.append(max(0,int(limit)-int(current)))
        quota, period = read("cpu.max").split()
        require(period.isdecimal() and int(period)>0, "invalid CPU period")
        if quota!="max":
            require(quota.isdecimal() and int(quota)>0, "invalid CPU quota")
            slots.append(max(1,int(quota)//int(period)))
        if (parent/"cpuset.cpus.effective").exists():
            slots.append(cpus(read("cpuset.cpus.effective")))
    return min(memory,default=None), min(slots,default=1)


def run(*cmd):
    return subprocess.check_output(cmd,env={"LC_ALL":"C","PATH":"/usr/bin:/bin"},
                                   stderr=subprocess.DEVNULL, text=True, timeout=4)


def versions():
    result = {}
    for key,path in TOOLS.items():
        try:
            result[key] = run(path,"--version").splitlines()[0]
        except (OSError,IndexError,subprocess.SubprocessError):
            result[key] = None
    return result


def plan(host,quota,disk,tools,cfg,*,busy=False,job_mib=1024):
    headroom,slots = quota
    require(disk>=0 and slots>0 and job_mib>0, "invalid capacity")
    available = host["MemAvailable"]
    usable = min(available,headroom) if headroom is not None else available
    payload = (cfg["payload_bytes"]+MIB-1)//MIB
    # Deliberate estimates, not measured RSS or a guarantee of future availability.
    reserve, disk_floor, overhead, scratch, per_job_disk = 768,2048,768,512,256
    ram = max(0,usable//MIB-reserve)
    space = max(0,disk//MIB-disk_floor)
    build = min(cfg["object_workers"],slots,ram//job_mib,space//per_job_disk)
    if busy or not tools["clang"]:
        build = 0
    # During prepare() the two EDK workers share the host with the prepared
    # buffer. The VM starts only after they return. Keep the whole-buffer
    # allowance even on streaming builds until an actual peak is established.
    edk = cfg["edk_workers"]
    prepare = payload + edk*job_mib + overhead
    readback = 1 if cfg["readback"]=="stream_1mib" else payload
    runtime = cfg["guest_mib"] + 2*payload + overhead
    disk_peak = max(cfg["esp_mib"]+payload,edk*per_job_disk) + scratch
    blockers = [msg for failed,msg in (
        (busy,"another heavy batch"),
        (not tools["clang"] or not tools["qemu"],"tool unavailable"),
        (slots<edk,"CPU budget for EDK"),
        (ram<max(prepare,runtime),"memory budget"),
        (space<disk_peak,"disk budget")) if failed]
    return dict(
        scope="Choose at most one row across all agents. Cached inputs assumed. No reservation or lock.",
        host=dict(total_mib=host["MemTotal"]//MIB,available_mib=available//MIB,
                  cgroup_free_mib=None if headroom is None else headroom//MIB,
                  effective_mib=usable//MIB,cpu_slots=slots,disk_free_mib=disk//MIB),
        tools=tools,recipe=cfg,
        estimates_mib=dict(host_reserve=reserve,disk_reserve=disk_floor,worker=job_mib,
            worker_disk=per_job_disk,trace_scratch=scratch,vm_and_python_overhead=overhead,
            m3_prepare=prepare,m3_runtime=runtime,m3_disk=disk_peak,
            readback_buffer=readback,readback_extra_reserve=payload-readback,
            m3_min_available=max(prepare,runtime)+reserve,m3_min_disk=disk_peak+disk_floor),
        alternatives=dict(
            cached_compile=dict(max_workers=build,guests=0,
                                ninja_jobs=build if tools["ninja"] else 0,
                                fits_fixed_four=build>=cfg["object_workers"]),
            m3_restore=dict(max_guests=int(not blockers),independent_workers=0,
                            preparation_workers=edk if not blockers else 0,blocked_by=blockers)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busy",action="store_true",help="an existing heavy batch is active")
    parser.add_argument("--job-mib",type=int,default=1024,help="budget per compiler worker")
    args = parser.parse_args()
    try:
        cfg = recipe()
        host = meminfo(Path("/proc/meminfo").read_text())
        quota = limits(Path("/proc/self/cgroup").read_text().strip())
        disk = int(run("/usr/bin/df","-B1","--output=avail","--",str(ROOT)).splitlines()[-1])
        report = plan(host,quota,disk,versions(),cfg,busy=args.busy,job_mib=args.job_mib)
    except (OSError,ValueError,IndexError,subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
