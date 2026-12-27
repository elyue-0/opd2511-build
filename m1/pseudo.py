"""OPD bring-up device list. Keep the XNU development ABI and its checks.

This platform does not provide an Apple text-protection declaration. Do not
attach the three optional text instrumentation providers. All other device
initializers and XNU source options must survive doconf unchanged.
"""
from hashlib import sha256
import re

BEFORE = "3df8d392f00be6c18f8eb4d70531a1160de404c6af58327da699236ffcc94d7a"
AFTER = "e9c0d80c20e87238d8ae475bdc177420b61fd2359666af2351514e78926c510a"
SOC = "ae27300e09116b6c6045e2e4adec6ed525c2cd00265c5a15be1a6cc76eaa95cd"
NAMES = ("sdt", "systrace", "fbt")
DEFER = {name+"_init" for name in NAMES}
KEEP = {"mdevinit", "random_init", "dtrace_init", "helper_init", "lockstat_init", "lockprof_init", "profile_init"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def configure(source):
    config = source/"config"
    need(sha256((config/"MASTER.arm64.bcm2837").read_bytes()).hexdigest() == SOC, "changed SoC config")
    master = config/"MASTER"
    raw = master.read_bytes()
    need(sha256(raw).hexdigest() == BEFORE, "changed MASTER")
    for name in NAMES:
        tabs = "\t" if name == "systrace" else "\t\t"
        line = f"pseudo-device\t{name}{tabs}1\tinit\t{name}_init\t# <config_dtrace>\n".encode()
        need(raw.count(line) == 1, "device declaration drift "+name)
        raw = raw.replace(line, b"")
    need(sha256(raw).hexdigest() == AFTER, "unexpected MASTER differential")
    master.write_bytes(raw)
    return AFTER


def initializers(text):
    items = re.findall(r"^\s*\{(\d+),\s*(\w+)\},", text, re.M)
    names = re.findall(r"^extern int (\w+)\(int\);", text, re.M)
    need(items and items[-1] == ("0","0") and names == [name for _,name in items[:-1]],
         "unexpected generated pseudo-device table")
    return items[:-1]


def expected(previous):
    items = initializers(previous)
    names = [k for n,k in items]
    need(KEEP <= set(names) and all(names.count(k) == 1 and ("1", k) in items for k in DEFER),
         "unexpected baseline devices")
    return [(n,k) for n,k in items if k not in DEFER]


def audit(obj, previous, nm):
    folder = obj/"bsd/DEVELOPMENT"
    target = folder/"ioconf.o"
    actual = initializers((folder/"ioconf.c").read_text())
    need(actual == expected(previous), "generated device registration mismatch")
    required = {"_"+k for _,k in actual}
    refs = nm(target, "-u")
    need(required <= refs and not refs.intersection("_"+k for k in DEFER),
         "generated ioconf object mismatch")
    return dict(initializers=[k for _,k in actual], deferred=sorted(DEFER),
                object_sha256=sha256(target.read_bytes()).hexdigest())
