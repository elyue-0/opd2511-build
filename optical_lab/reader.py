"""LAB1 readout over synthetic samples only. No image, camera, device or file API."""
from binascii import crc_hqx, crc32
from dataclasses import dataclass
from statistics import median

TOP = ((1, 1, 0, 0, None, None), (None, None, 0, 0, 1, 1))
BOTTOM = ((1, 1, 1, 0, 0, 0), (0, 0, 1, 1, 1, 0))


def require(value, message):
    if not value:
        raise ValueError(message)


@dataclass(frozen=True)
class Rail:
    side: int
    ordinal: int
    header: int
    token: int
    piece: int


@dataclass(frozen=True)
class Exposure:
    index: int
    pts_us: int
    left: Rail
    right: Rail


def _rail_fields(bits, side):
    """Read each side independently. No observed bit is filled from its peer."""
    require(side in (0, 1) and len(bits) == 72 and all(b in (0, 1) for b in bits), "rail shape")
    stop = bits[4 if side == 0 else 1]
    expected = (1, 1, 0, 0, stop, 1-stop) if not side else (1-stop, stop, 0, 0, 1, 1)
    require(tuple(bits[:6]) == expected and tuple(bits[-6:]) == BOTTOM[side], "anchors or STOP pair")
    value = 0
    for i, cell in enumerate(bits[6:-6]):
        value = (value << 1) | (cell ^ ((1 + i//6 + i%6) & 1))
    header, token, piece = value >> 52, (value >> 44) & 255, (value >> 16) & 0xfffffff
    body = bytes([0xa1 + side, header, token]) + piece.to_bytes(4, "big")
    require(crc_hqx(body, 65535) == value & 0xffff, "rail CRC")
    return header, token, piece, stop


def rail(bits, side):
    header, token, piece, stop = _rail_fields(bits, side)
    ordinal = 5*((header >> 4) & 1) + (header & 7)
    require(header >> 5 == 5 and (header & 7) < 5 and ((header >> 3) & 1) == stop == int(ordinal == 9),
            "header, slot or STOP")
    return Rail(side, ordinal, header, token, piece)


def _quantized_bits(samples, side):
    """Interpolate local anchors in each rail. All nine points must agree."""
    require(side in (0, 1) and len(samples) == 72 and all(len(xs) == 9 for xs in samples),
            "missing sample")
    require(all(type(v) in (int, float) and 0 <= v <= 255 for xs in samples for v in xs),
            "out of range sample")
    refs = []
    for row, known in ((0, TOP[side]), (11, BOTTOM[side])):
        levels = [median(p for col, v in enumerate(known) if v == bit
                         for p in samples[row*6+col]) for bit in (0, 1)]
        require(0 <= levels[0] < levels[1] <= 255 and levels[1] - levels[0] >= 70, "anchor contrast")
        refs.append(levels)
    bits = []
    for i, block in enumerate(samples):
        row = i//6
        dark, light = [((11-row)*a + row*b)/11 for a, b in zip(*refs)]
        lo, hi = min(block), max(block)
        delta = light - dark
        require(0 <= lo <= hi <= 255 and hi-lo <= .30*delta, "sample dispersion")
        require(hi <= dark + .35*delta or lo >= dark + .65*delta, "ambiguous samples")
        bits.append(int(lo >= dark + .65*delta))
    return bits


def quantize(samples, side):
    return rail(_quantized_bits(samples, side), side)


def join(a, b):
    require(a.side == 0 and b.side == 1 and a.ordinal == b.ordinal and
            a.header == b.header and a.token == b.token, "mixed rails")
    data = ((a.piece << 28) | b.piece).to_bytes(7, "big")
    hint = (crc_hqx(bytes([a.header])+data, 65535) & 255) ^ a.token
    return data, hint


def _record(body, phase):
    require(len(body) == 35, "record length")
    check = crc32(body[:31])
    require(int.from_bytes(body[31:], "big") == check, "record CRC")
    require(body[:4] == bytes([0xf1+phase]) + b"SYN" and body[26] == (0x02, 0x83)[phase],
            "synthetic record type")
    run = int.from_bytes(body[4:8], "big")
    require(run and body[25] & 15 == 15, "invalid run or status")
    return dict(label=body[:4].hex(), run=run, cpu=body[8:13].hex(),
                clock=int.from_bytes(body[13:17], "big"), word=body[17:25].hex(),
                status=body[25], stop_intent=bool(body[26] & 128),
                previous=int.from_bytes(body[27:31], "big"), crc32=check)


def _plateaus(exposures, final_ordinal):
    """Require all immutable fragments on one monotonic timeline."""
    records, counts, hints = [], [], []
    previous = current = mixed = None
    start = last = count = splits = 0
    ordinal = -1

    def close():
        require(count >= 8 and last - start >= 300000, "short plateau")
        data, hint = join(*current)
        records.append(data)
        hints.append(hint)
        counts.append(count)

    for frame in exposures:
        require(type(frame.index) == type(frame.pts_us) == int and frame.index >= 0 and frame.pts_us >= 0,
                "invalid exposure index or time")
        if previous is not None:
            require(frame.index == previous.index + 1 and 0 < frame.pts_us - previous.pts_us <= 66667,
                    "skipped exposure or timestamp gap")
        previous = frame
        a, b = pair = (frame.left, frame.right)
        require(a.side == 0 and b.side == 1, "lane position")
        if a.ordinal != b.ordinal:
            require(0 <= ordinal < final_ordinal and mixed is None and
                    {a.ordinal, b.ordinal} == {ordinal, ordinal+1}, "unresolved transition")
            old = 0 if a.ordinal == ordinal else 1
            require(pair[old] == current[old], "stale old rail")
            mixed = pair
            splits += 1
            continue
        if a.ordinal == ordinal:
            require(mixed is None and pair == current, "fragment changed or reversed")
            last = frame.pts_us
            count += 1
            continue
        require(a.ordinal == ordinal+1, "fragment order")
        if current is not None:
            close()
            require(frame.pts_us-last <= 100000, "long transition")
        if mixed is not None:
            new = 0 if mixed[0].ordinal == a.ordinal else 1
            require(mixed[new] == pair[new], "unconfirmed new rail")
            mixed = None
        ordinal, current, count = a.ordinal, pair, 1
        start = last = frame.pts_us
    require(ordinal == final_ordinal and mixed is None, "missing final STOP")
    close()
    return records, counts, hints, splits


def sequence(exposures):
    """Two ordered stages, five immutable fragments each."""
    records, counts, hints, splits = _plateaus(exposures, 9)
    a = _record(b"".join(records[:5]), 0)
    b = _record(b"".join(records[5:]), 1)
    require(a["previous"] == 0 and b["previous"] == a["crc32"] and
            all(a[k] == b[k] for k in ("run", "cpu", "clock")), "cross-stage linkage")
    run = a["run"].to_bytes(4, "big")
    require(set(hints) == {run[0] ^ run[1] ^ run[2] ^ run[3]}, "pair token linkage")
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY", physical_handoff="HOLD", boot_demonstrated=False,
                same_execution_verified=False, stop_pc_verified=False, input_origin_verified=False,
                records=[a, b], samples=counts, split_exposures=splits)
