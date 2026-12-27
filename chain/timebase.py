"""Read-only clock evidence for two fixed ArmVirt profiles. No physical I/O."""
import re
import struct
from entry import check

PROFILES = ("native19", "scaled24")
HARDWARE = 19_200_000
DEFAULT = 62_500_000
CLOCKS = {"_gPEClockFrequencyInfo":80, "_ml_timebase_scale_num":4, "_ml_timebase_scale_den":4,
          "_armcpu_timer_interrupts":8, "_armcpu_core_timer":4}
DRIVER = ("_armcpu_registered", "_armcpu_gic_ready", "_armcpu_gic_stride", "_armcpu_irq_phase",
          "_armcpu_irq_id")
STAGES = ("vm_return","_clock_init","_kernel_bootstrap_thread","_InitIOKit","_panic")


def rate(profile):
    check(profile is None or profile in PROFILES, "unsupported timebase")
    return DEFAULT if profile is None else HARDWARE


def command(base,profile,plain=False,*,apfs=False,ram=False):
    rate(profile)
    if plain:
        check(profile and base.endswith(b"\0"), "unprofiled page layout")
        base = base[:-1] + b" use_contiguous_hint=0\0"
    if apfs:
        check(plain, "APFS probe requires BSD profile")
        base = base[:-1] + b" offline-apfs-load=1\0"
    if ram:
        check(apfs, "RAM root requires APFS probe")
        base = base[:-1] + b" rd=md0\0"
    return base[:-1]+b" timebase-hz=24000000\0" if profile=="scaled24" else base


def firmware(words, serial):
    mp, hz, tick = words[16:19]
    pre, = re.findall(r"^B28 CLOCK ([0-9A-F]{16} [0-9A-F]{16} [0-9A-F]{16})$",serial,re.M)
    a,b,c = (int(n,16) for n in pre.split())
    check(a==mp==0x80000000 and b==hz==HARDWARE and 0<c<tick and not any(words[19:]),
          "unexpected guest CPU or counter")
    return dict(mpidr=hex(mp),cntfrq_hz=hz,before=c,after=tick)


def addresses(data,meta,watch=True):
    import advance
    keys=(*CLOCKS,*DRIVER,*WATCH) if watch else (*CLOCKS,*DRIVER)
    syms=advance._load_symbols(data,header=meta.get("kernel_header_offset",0),extra=keys)
    check(all(k in syms for k in keys), "missing clock or ArmCpu symbol")
    return {k:syms[k] for k in keys}


def sample(mem,syms,cpsr=None):
    raw={k:mem.read(syms[k],n,"timer."+k) for k,n in CLOCKS.items()}
    def num(name):
        return int.from_bytes(raw[name],"little")
    pe=struct.unpack("<10Q",raw["_gPEClockFrequencyInfo"])
    row=dict(apb=pe[0],cpu=pe[1],dec=pe[2],bus_to_dec_den=pe[8],reported_hz=pe[9],
                scale=[num("_ml_timebase_scale_num"),num("_ml_timebase_scale_den")],
                timer_irqs=num("_armcpu_timer_interrupts"),core0_irqs=num("_armcpu_core_timer"))
    if cpsr is not None:
        row["driver"]={k.removeprefix("_armcpu_"):int.from_bytes(mem.read(syms[k],4,"timer."+k),"little")
                       for k in DRIVER}
        row["driver"]["irq_masked"]=bool(cpsr & 0x80)
    return row


def coverage(terminal):
    check(terminal in ("_panic", "_bsd_init"), "clock endpoint")
    return (*STAGES[:-1], terminal)


def validate(profile,rows,terminal="_panic"):
    labels = coverage(terminal)
    check(profile in PROFILES and set(rows)==set(labels),"clock coverage")
    effective=HARDWARE if profile=="native19" else 24_000_000
    last=0
    previous=(0,0)
    detailed="driver" in rows[STAGES[0]]
    for name in labels:
        v=rows[name]
        check(v["apb"]==24_000_000 and v["cpu"]==1_000_000_000 and
              v["dec"]==v["reported_hz"]==effective and v["bus_to_dec_den"]==1 and
              v["scale"]==([1,1] if profile=="native19" else [5,4]),"kernel clock drift at "+name)
        check(last<=v["timer_irqs"]==v["core0_irqs"],"timer counters at "+name)
        check(("driver" in v)==detailed, "incomplete driver evidence")
        if detailed:
            state=v["driver"]
            check(0<=state["irq_phase"]<=7 and 0<=state["irq_id"]<=0xffffff and
                  state["gic_stride"] in (0,0x20000,0x30000,0x40000), "ArmCpu fields at "+name)
            flags=(state["registered"], state["gic_ready"])
            if name!=terminal:
                check(flags==(0,0) and not v["timer_irqs"] and state["irq_phase"]==0 and
                      state["irq_id"]==1023 and not state["gic_stride"], "premature ArmCpu state at "+name)
            check(all(old<=new<=1 for old,new in zip(previous,flags)) and
                  (flags[1] or not v["timer_irqs"]), "ArmCpu state at "+name)
            previous=flags
        last=v["timer_irqs"]
    return effective


# The first positive control is already in advance.EXTRA. Watch each entry
# until it is observed once, or until the guest stops.
WATCH = ("_ConfigureIOKit", "_StartIOKitMatching",
         "__ZN13ArmDTPlatform9configureEP9IOService",
         "__ZN13ArmDTPlatform16createDeviceNubsEP9IOService",
         "__ZN6ArmCpu5probeEP9IOServicePi", "__ZN6ArmCpu5startEP9IOService",
         "__ZN6ArmCpu10prepareGicEv", "__ZN6ArmCpu9enableGicEv")


def armed(addresses):
    return {name:hex(pc) for pc,name in addresses.items() if name in WATCH}


def validate_watch(syms,stages,events):
    check(stages[0]=="vm_return" and len(events)==len(stages)-1, "incomplete driver watch")
    expected={k:hex(syms[k]) for k in WATCH}
    hits=[]
    for name,row in zip(stages[1:],events):
        check(row==dict(stop=name,armed=expected), "driver watch drift at "+name)
        if name in expected:
            hits.append(name)
            del expected[name]
    check(hits and hits[0]=="_ConfigureIOKit", "missing IOKit control")
    return hits
