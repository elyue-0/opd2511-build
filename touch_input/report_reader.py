"""Offline reader for the short-item digitizer profile in NativeHidInput.

Input is one already-framed report, starting with the Report ID byte.
No OS I/O, transport, delivery, device or calibration is implemented here.
"""
from dataclasses import dataclass


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


# (usage page, usage) -> semantic name. These are usages, not byte offsets.
_FINGER = {(13, 0x42): "tip", (13, 0x47): "confidence", (13, 0x51): "identifier",
           (1, 0x30): "x", (1, 0x31): "y", None: "pad"}
_PROFILE = {"tip": (1, 1), "confidence": (1, 1), "identifier": (8, 255),
            "x": (16, 32767), "y": (16, 32767), "pad": (6, None)}
_COUNT = (13, 0x54)


@dataclass(frozen=True)
class Field:
    bit: int
    width: int
    maximum: int | None

    def get(self, payload):
        value = (payload >> self.bit) & ((1 << self.width) - 1)
        if self.maximum is not None:
            _require(value <= self.maximum, "logical maximum")
        return value


@dataclass(frozen=True)
class Contact:
    identifier: int
    tip: int
    confidence: int
    x: int
    y: int
    pad: int


@dataclass(frozen=True)
class Layout:
    report_id: int
    length: int
    slots: tuple
    count: Field

    def unpack(self, report: bytes):
        """Return the declared count and all slots, before OPD2511 checks."""
        _require(len(report) == self.length, "report length")
        _require(report[0] == self.report_id, "report ID")
        payload = int.from_bytes(report[1:], "little")
        return self.count.get(payload), tuple(
            Contact(**{key: field.get(payload) for key, field in slot}) for slot in self.slots)


def _items(descriptor):
    _require(0 < len(descriptor) <= 4096, "descriptor length")
    i = 0
    while i < len(descriptor):
        tag = descriptor[i]
        i += 1
        n = (0, 1, 2, 4)[tag & 3]
        _require(tag != 0xfe and i+n <= len(descriptor), "unsupported long or truncated item")
        yield tag & 0xfc, n, int.from_bytes(descriptor[i:i+n], "little")
        i += n


def parse(descriptor: bytes) -> Layout:
    """Compile this Report 3 profile. Reject other HID dialects explicitly."""
    page = usage = report_id = width = count = minimum = maximum = None
    opened = closed = False
    slots, current, total = [], None, None
    bits = 0
    for tag, n, value in _items(descriptor):
        _require(not closed and (n == 0 if tag == 0xc0 else n in (1, 2)), "item size or tail")
        if tag == 0x04:
            page = value
        elif tag == 0x08:
            _require(usage is None and page is not None, "local usage list")
            usage = page, value
        elif tag == 0x14:
            minimum = value
            _require(minimum == 0, "logical minimum")
        elif tag == 0x24:
            maximum = value
        elif tag == 0x74:
            width = value
        elif tag == 0x94:
            count = value
        elif tag == 0x84:
            _require(opened and report_id is None and n == 1 and value == 3, "descriptor report ID")
            report_id = value
        elif tag == 0xa0:
            if not opened:
                _require(usage == (13, 4) and value == 1, "Touch Screen application")
                opened = True
            else:
                _require(current is None and total is None and len(slots) < 10 and
                         usage == (13, 0x22) and value == 2, "Finger collection")
                current = {}
            usage = None
        elif tag == 0xc0:
            _require(opened and usage is None, "unbalanced collection")
            if current is None:
                _require(total is not None, "missing Contact Count")
                closed = True
            else:
                _require(current.keys() == _PROFILE.keys(), "incomplete Finger")
                slots.append(tuple(current.items()))
                current = None
        elif tag == 0x80:
            _require(report_id and minimum == 0 and count == 1 and n == 1, "input globals")
            if current is None:
                _require(total is None and len(slots) == 10 and usage == _COUNT and
                         (value, width, maximum) == (2, 8, 255), "Contact Count")
                total = Field(bits, width, maximum)
            else:
                _require(usage in _FINGER, "unknown Finger field")
                key = _FINGER[usage]
                padding = key == "pad"
                _require(key not in current and value == (3 if padding else 2), "input flags or duplicate")
                limit = None if padding else maximum
                _require((width, limit) == _PROFILE[key], "input width or logical maximum")
                current[key] = Field(bits, width, limit)
            bits += width
            usage = None
        else:
            raise ValueError("unsupported HID item")
    _require(closed and bits == 488, "incomplete profile")
    return Layout(report_id, 1 + bits//8, tuple(slots), total)


@dataclass(frozen=True)
class Event:
    slot: int
    identifier: int
    phase: str
    logical: tuple[int, int]
    pixel: tuple[int, int]


def _pixel(value, span):
    # Invert onto the board's ten subpixels per pixel, then select the
    # containing pixel. This is a prediction, not a WindowServer measurement.
    return ((value * (span * 10 - 1) + 16383) // 32767) // 10


class ReportReader:
    """One contiguous delivered stream from a known all-up boundary.

    A slot is transient. Reject a broken transition atomically. Never infer
    releases from an empty, missing or damaged report.
    """
    def __init__(self, descriptor: bytes):
        self.layout = parse(descriptor)
        self._held = {}
        self._degrees = None

    @property
    def active(self):
        return tuple(self._held)

    def accept(self, report: bytes, degrees: int) -> tuple[Event, ...]:
        """degrees is the effective display mapping used by the producer."""
        count, records = self.layout.unpack(report)
        _require(degrees in (0, 90, 180, 270), "orientation")
        _require(not self._held or self._degrees == degrees, "orientation changed during contact")
        _require(1 <= count <= len(records), "record count")
        _require(all(c == Contact(0, 0, 0, 0, 0, 0) for c in records[count:]), "unused slot")
        width, height = (2400, 3392) if degrees % 180 else (3392, 2400)
        seen, held, events = set(), {}, []
        for slot, c in enumerate(records[:count]):
            _require(c.confidence and not c.pad, "confidence or padding")
            key = c.identifier
            _require(1 <= key <= 10 and key not in seen, "OPD2511 contact ID")
            seen.add(key)
            point = c.x, c.y
            previous = self._held.get(key)
            if not c.tip:
                _require(previous == point, "orphan or displaced lift")
                phase = "up"
            else:
                held[key] = point
                phase = "down" if previous is None else ("hold" if previous == point else "move")
            pixel = _pixel(c.x, width), _pixel(c.y, height)
            events.append(Event(slot, key, phase, point, pixel))
        _require(self._held.keys() <= seen, "missing explicit lift")
        self._held, self._degrees = held, degrees
        return tuple(events)
