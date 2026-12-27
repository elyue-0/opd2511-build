"""Independent replayer for the guarded AArch64 boot services boundary."""
import json
import re
import struct
from hashlib import sha256

from board_entry_memory import entry_paths as paths
from board_entry_memory.pe_audit import need

STACK_LO = 40 * 4096
STACK_TOP = 80 * 4096
MIN_SERVICE_ROOM = 128 * 1024
RAW = 32 + 256*40
MAP_BYTES = RAW + 16384
CALLS = ("initial_call", "initial_return", "map_checked",
         "late_map", "late_call", "late_return", "late_captured", "late_checked")


def map_fields(data):
    """Compare initialized fields only, including interleaved stride padding checks in the consumer."""
    need(len(data) == MAP_BYTES, "service map length")
    key, count, stride, rev = struct.unpack_from("<3QI",data)
    need(0 < count <= 256 and rev == 1 and 40 <= stride <= 64 and stride % 8 == 0 and
         count*stride <= 16384, "service map geometry")
    rows = []
    for index in range(count):
        raw = struct.unpack_from("<I4x4Q",data,RAW+stride*index)
        need(raw == struct.unpack_from("<I4x4Q",data,32+40*index), "descriptor copy")
        rows.append(raw)
    return (key,count,stride,rev,tuple(rows))


def abi(directory, label, loc, regs):
    values = json.loads((directory/(label+"_abi.json")).read_bytes())
    hmp = (directory/(label+"_call.txt")).read_text()
    need(set(values) == {"x2","x3","x4","x9","x19"}, "GetMemoryMap register names")
    for key, value in values.items():
        text, = re.findall(r"\bX%02d=([0-9a-fA-F]{16})\b" % int(key[1:]), hmp)
        need(type(value) is int and int(text,16) == value, "GetMemoryMap argument drift")
    need(regs["x1"] == loc+RAW and values["x2"] == values["x19"] == loc and
         values["x3"] == loc+16 and values["x4"] == loc+24 and
         regs["sp"] <= regs["x0"] <= regs["sp"]+0x28 and regs["x0"]%8 == 0,
         "GetMemoryMap pointers")
    return values["x9"]


def verify(directory, p, base, context, regs, registers):
    sites = p["paths"]["Qemu"]["sites"]
    expected = p["paths"]["Qemu"]["available_stack_bytes"]
    locate = dict(initial_call="final_map", initial_return="final_map_return",
                  late_call="final_map", late_return="final_map_return")
    rows = {n: registers(directory,n,base+sites[locate.get(n,n)]) for n in CALLS}
    gate = regs["exit"]
    before_vbar = regs["worker"]["VBAR"]
    need(all(row["SCTLR"] == gate["SCTLR"] and row["TCR_EL1"] == gate["TCR_EL1"] and
             row["ESR_EL1"] == gate["ESR_EL1"] and row["VBAR"] == before_vbar and
             row["sp"]%16 == 0 and context+STACK_LO <= row["sp"] < context+STACK_TOP
             for row in rows.values()), "service execution environment")
    need(all(rows[k]["x0"] == 1 for k in ("map_checked","late_captured","late_checked"))
         and rows["late_map"]["x0"] == context, "guarded service checks")
    need(gate["VBAR"] == before_vbar and rows["map_checked"]["sp"] == gate["sp"] ==
         rows["late_map"]["sp"] == rows["late_checked"]["sp"], "worker continuity")
    room = {"exit":gate["sp"]-context-STACK_LO}
    callbacks = set()
    final = map_fields((directory/"map.bin").read_bytes())
    need(gate["x1"] == final[0], "EBS map key")
    images = {}
    for phase, loc in (("initial",context+paths.MAP), ("late",base+sites["map_scratch"])):
        call, ret = (rows[phase+s] for s in ("_call","_return"))
        callbacks.add(abi(directory,phase,loc,call))
        need(call["sp"] == ret["sp"] and ret["x0"] == 0, "firmware map call failed")
        room[phase+"_map"] = call["sp"]-context-STACK_LO
        evidence = (directory/(phase+"_map.bin")).read_bytes()
        need(map_fields(evidence) == final, "map differs before EBS")
        images[phase] = sha256(evidence).hexdigest()
    need(len(callbacks) == 1 and next(iter(callbacks)) % 4 == 0 and
         0x40000000 <= next(iter(callbacks)) < 0x80000000, "GetMemoryMap callback")
    need(room == expected and min(room.values()) >= MIN_SERVICE_ROOM, "service stack headroom")
    raw = regs["raw"]["cpsr"] & 0x3c0
    vector = base+sites["vectors"]
    need(before_vbar != vector and vector % 2048 == 0, "vector address")
    need(all(regs[n]["VBAR"] == before_vbar for n in ("raw","mask","vbar")) and
         all(regs[n]["VBAR"] == vector for n in ("status","post","cyan_dwell","orange_dwell")) and
         all(regs[n]["cpsr"] & 0x3c0 == 0x3c0 for n in ("vbar","status","post","cyan_dwell","orange_dwell")),
         "mask and vector transition")
    need(all(regs[n]["x0"] == 0 for n in ("raw","mask","vbar","status")) and
         regs["mask"]["cpsr"] & 0x3c0 == raw and
         all(regs[n]["x20"] == raw for n in ("mask","vbar","status")) and
         regs["post"]["x1"] == raw and regs["post"]["x0"] == context, "EBS status or DAIF mismatch")
    start = registers(directory,"start",p["r"]["entry"])
    first = registers(directory,"first_cpu",p["r"]["first"])
    need(start["VBAR"] == first["VBAR"] == vector and not start["SCTLR"] & 0x1005,
         "vector not retained through MMU-off entry")
    return dict(map_captures=images, same_key_and_descriptors=True, descriptors=final[1],
                service_stack_free_bytes=room, firmware_vbar=hex(before_vbar), owned_vbar=hex(vector),
                retained_to_first_cpu=True, exception_slots=16)
