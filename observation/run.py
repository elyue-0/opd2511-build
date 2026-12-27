"""Build and observe two ArmVirt runs without a block device, network, XNU or a physical target."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import subprocess
import time

from stage import HERE, OUT
from verify import check, command, FW, FW_SHA256, QMP, record, sha, verify


def capture(q, folder, stage, pa, *, stopped=False):
    if stopped:
        check(q.call("query-status")["running"] is False, "expected a debugger stop")
    else:
        q.freeze()

    def dump(addr, size, suffix):
        check(0 < size <= 1920000 and 0x40000000 <= addr <= 0x80000000-size, "QEMU RAM range")
        path = folder/(stage+suffix)
        q.call("pmemsave", val=addr, size=size, filename=str(path))
        check(path.stat().st_size == size, "short RAM capture")

    dump(pa, 35*8, ".bin")
    r = record(folder, stage)
    check(r.state == dict(pre=1, retained=3, post=2, rejected=4)[stage], "missed QMP sample")
    addr, count, stride = r[6:9] if stage == "pre" else r[22:25]
    check(0 < count <= 256 and 40 <= stride <= 64, "map size")
    dump(addr, count*stride, ".map")
    dump(r.fb, 1920000, ".bgrx")
    q.call("screendump", filename=str(folder/(stage+".ppm")))
    regs = q.call("human-monitor-command", **{"command-line":"info registers"})
    (folder/(stage+".txt")).write_text(regs)
    if stage in ("post", "rejected"):
        pc = int(re.search(r"\bPC=([0-9A-Fa-f]+)", regs)[1], 16)
        check(r.image+36 <= pc < r.image+r.size-8, "terminal PC outside image")
        dump(pc-36, 44, ".pc")
    check(q.call("query-status")["running"] is False, "CPU running")


def run(folder, *, tracer=None):
    image = folder/"QemuObservation.efi"
    check(sha(FW) == FW_SHA256 and "QEMU_OBSERVATION_ONLY".encode("utf-16le") in image.read_bytes(),
          "wrong VM or executable")
    expected = sha(image)
    negative = folder.name == "1"
    serial = folder/"serial.log"
    cmd = command(folder, debug=tracer is not None)
    (folder/"args.json").write_text(json.dumps(cmd))
    with serial.open("xb") as out:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
    try:
        end = time.monotonic()+90

        def wait(marker):
            while proc.poll() is None and time.monotonic() < end:
                check(serial.stat().st_size < 1 << 24, "serial overflow")
                text = serial.read_text(errors="replace")
                check("\nB28 HOLD " not in text, "guest refused")
                if "\nB28 "+marker+"\n" in text:
                    return text
                time.sleep(.025)
            raise ValueError("timeout or exit waiting for "+marker)

        text = wait("DWELL_BEGIN")
        check("B28 EBS_ATTEMPT_ONCE" not in text, "late pre")
        pa = int(re.search(r"^B28 OBS ([0-9A-F]{16}) ", text, re.M)[1], 16)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(folder/"q"))
            q = QMP(client)
            devices = q.call("query-block")
            check(devices == [], "unexpected block device")
            (folder/"block.json").write_text(json.dumps(devices))
            capture(q, folder, "pre", pa)
            if tracer:
                tracer(q, folder, pa)
            else:
                q.call("cont")
                if not negative:
                    wait("POST_RETAIN_DWELL")
                    capture(q, folder, "retained", pa)
                    q.call("cont")
                wait("EBS_REFUSED" if negative else "POST_MARKER_MEMORY_PASS")
                time.sleep(.08)
                capture(q, folder, "rejected" if negative else "post", pa)
            q.call("quit")
            check(proc.wait(timeout=10) == 0 and sha(image) == expected, "VM or image drift")
        result = verify(folder, debug=tracer is not None)
        (folder/"result.json").write_text(json.dumps(result, indent=2)+"\n")
        print(folder.name, result["status"], result["pre"], flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def both(path):
    check(path.parent == OUT and path.name.startswith("run-"), "outside observation workspace")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(run, [path/"0", path/"1"]))


if __name__ == "__main__":
    out = Path(subprocess.check_output(["bash", HERE/"build.sh"], text=True).strip())
    print(out, flush=True)
    both(out)
