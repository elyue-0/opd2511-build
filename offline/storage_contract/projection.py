"""Reserved for the QEMU virt 8.2 ARM FDT. No media or MMIO accesses."""
import struct

BUS = 0x08000000
VIRTIO = 0x0a000000
STRIDE = 0x200
GIC = [(BUS, 0x10000), (BUS+0xa0000, 0xf60000)]
CELLS = ("#address-cells", "#size-cells")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def windows(dt, root):
    """A DTB describes available transports, not which slot has DeviceID=2."""
    check(root.strings("compatible") == ["linux,dummy-virt"] and
          [root.scalar(k) for k in CELLS] == [2, 2], "virt FDT")
    gic, = [n for n in root.walk() if "arm,gic-v3" in n.strings("compatible")]
    check(gic.enabled() and dt.registers(gic) == GIC and gic.scalar("#interrupt-cells") == 3 and
          gic.scalar("phandle") == root.scalar("interrupt-parent"), "interrupt parent")
    rows = []
    for n in root.walk():
        if "virtio,mmio" not in n.strings("compatible"):
            continue
        check(n.enabled() and n.parent is root and n.properties.get("dma-coherent") == b"" and
              n.strings("compatible") == ["virtio,mmio"], "transport parent or coherency")
        check(n.scalar("interrupt-parent", root.scalar("interrupt-parent")) == gic.scalar("phandle"),
              "wrong interrupt controller")
        (start, size), = dt.registers(n)
        rows.append((start, size, n.cells("interrupts")))
    rows.sort()
    geometry(rows)
    return rows


def geometry(rows):
    check(len(rows) == 32, "transport count")
    for i, (start, size, irq) in enumerate(rows):
        check((start, size) == (VIRTIO+i*STRIDE, STRIDE), "transport geometry")
        check(irq == [0, 16+i, 1], "SPI type, index or flags")


def project(tree, rows):
    """Host-only address experiment matching UniXNU's virtio-mmio node format.
    Preserve the existing GIC. Do not import reference UFS or invent an IRQ binding.
    """
    geometry(rows)
    check(all(tree[p][k] == struct.pack("<I", 2) for p in ("", "/arm-io") for k in CELLS),
          "cell counts")
    check(tree["/arm-io"]["ranges"] == struct.pack("<3Q", 0, BUS, 0x1000000) and
          tree["/arm-io/intc"]["reg"] == struct.pack("<4Q", 0, GIC[0][1], GIC[1][0]-BUS, GIC[1][1]),
          "unexpected bus or GIC")
    check([p for p in tree if p.startswith("/arm-io/")] == ["/arm-io/intc"], "not the GIC-only ADT")
    out = {name: dict(props) for name, props in tree.items()}
    # A single ranges triplet is required by ArmCpu::mapGic. Bound it at the
    # last observed slot instead of copying the reference platform's UFS span.
    end = rows[-1][0] + rows[-1][1]
    out["/arm-io"]["ranges"] = struct.pack("<3Q", 0, BUS, end-BUS)
    for i, (start, size, _) in enumerate(rows):
        out["/arm-io/virtio-mmio-"+str(i)] = {
            "compatible": b"virtio,mmio\0", "reg": struct.pack("<QQ", start-BUS, size),
            "dma-coherent": b""}
    return out


def check_plan(transport, block):
    """Type-check the separate block backend policy. No filename is bound or opened."""
    check(transport == "virtio-mmio.force-legacy=false", "modern transport required")
    check(set(block) == {"driver", "node-name", "read-only", "file"} and
          block["driver"] == "raw" and block["node-name"] == "offline-block" and
          block["read-only"] is True, "raw read-only policy")
    inner = block["file"]
    check(set(inner) == {"driver", "read-only"} and inner["driver"] == "file" and
          inner["read-only"] is True, "file read-only policy")
