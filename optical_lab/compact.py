"""LAB2. Host-only synthetic two-tile summary, with no media or hardware interface."""
from binascii import crc_hqx
import json

from . import reader, rolling
from .reader import require

HEADERS = (0xc2, 0xda)       # deliberately disjoint from LAB1
STATUS = (0x7f, 0xff)        # invented values only


def _check(data):
    """Independent serializer check for comparison with the binascii decoder."""
    v = 65535
    for byte in data:
        v ^= byte << 8
        for _ in range(8):
            v = ((v << 1) ^ (0x1021 if v & 0x8000 else 0)) & 65535
    return v


def fixtures():
    """Two fixed synthetic runs, no caller-supplied payload."""
    result = {}
    for run in (1,2):
        tiles = []
        previous = 0
        for stage,head in enumerate(HEADERS):
            data = run.to_bytes(4, "big")+bytes([STATUS[stage]])+previous.to_bytes(2, "big")
            previous = _check(bytes([head])+data)
            token = (previous & 255) ^ data[0] ^ data[1] ^ data[2] ^ data[3]
            tile = [list(map(int,"110010010011" if stage else "110001100011"))]
            tile += [[0]*12 for _ in range(10)]
            tile += [list(map(int,"111000001110"))]
            for side in (0,1):
                part = (int.from_bytes(data,"big") >> (28-28*side)) & 0xfffffff
                protected = bytes([0xa1+side,head,token])+part.to_bytes(4,"big")
                word = (head << 52) | (token << 44) | (part << 16) | _check(protected)
                for i in range(60):
                    y,x = 1+i//6, side*6+i%6
                    tile[y][x] = ((word >> (59-i)) ^ x ^ y) & 1
            tiles.append(tuple(map(tuple,tile)))
        result[run] = tiles
    return result


def _rail(bits, side):
    header,token,piece,stop = reader._rail_fields(bits,side)
    require(header == HEADERS[stop], "not a LAB2 summary")
    return reader.Rail(side,stop,header,token,piece)


def exact(tile):
    return tuple(_rail([v for row in tile for v in row[6*s:6*s+6]],s) for s in (0,1))


def decode(samples,side):
    return _rail(reader._quantized_bits(samples,side),side)


def sequence(exposures):
    """Read one two-stage summary, giving no credit for missing long-form data."""
    def checked():
        for frame in exposures:
            require(all(r.ordinal in (0,1) and r.header == HEADERS[r.ordinal]
                        for r in (frame.left,frame.right)), "not a LAB2 exposure")
            yield frame

    bodies,counts,hints,splits = reader._plateaus(checked(),1)
    records = []
    previous = 0
    for stage,body in enumerate(bodies):
        run = int.from_bytes(body[:4],"big")
        require(run in (1,2) and body[4] == STATUS[stage], "synthetic status")
        require(body[5:] == previous.to_bytes(2,"big"), "previous summary mismatch")
        require(hints[stage] == body[0]^body[1]^body[2]^body[3], "pair token")
        records.append(dict(label=f"SYN-{HEADERS[stage]:02X}",run=run,status=body[4],
                            stop_intent=bool(stage),previous=previous))
        previous = crc_hqx(bytes([HEADERS[stage]])+body,65535)
    require(records[0]["run"] == records[1]["run"], "different synthetic runs")
    return dict(status="SYNTHETIC_EXPERIMENT_ONLY",physical_handoff="HOLD",
                boot_demonstrated=False,same_execution_verified=False,stop_pc_verified=False,
                input_origin_verified=False,records=records,samples=counts,split_exposures=splits,
                unavailable=["cpu","clock","word","record_crc32"])


def profile(tiles,*args):
    return rolling._profile(tiles,*args,exact=exact,decode=decode,sequence=sequence)


if __name__ == "__main__":
    outcome = rolling.experiment(fixtures(),profile)
    print(json.dumps(dict(format="LAB2_SYNTHETIC_SUMMARY",**outcome),indent=2))
