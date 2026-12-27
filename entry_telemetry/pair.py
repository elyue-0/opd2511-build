"""Associate a takeover orange still and a yellow bootstrap still by reviewed IDs.

Both labels and original digests are mandatory. A matching low 28-bit tag
is an association hint. It does not prove chronology, execution or device
identity. Exact VM mode checks the whole plane outside the tile as well.
For board camera mode supply both quadrilaterals in raw TL TR BR BL order.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from telemetry.decode import require
from telemetry.optical import raster
from telemetry_ladder import takeover, takeover_bits
from entry_telemetry import decode, placement


def _labels(ebs_id, entry_id, camera):
    require(type(ebs_id) is int and type(entry_id) is int, "need integer IDs")
    require((ebs_id >> 28, entry_id >> 28) == ((13, 11) if camera else (4, 5)),
            "wrong pair profiles")
    tag = ebs_id & 0xfffffff
    require(tag and tag == entry_id & 0xfffffff, "empty or unpaired launch tag")
    return tag


def _edges(before, after, h1, h2):
    # Preserve exact source distinctions. A PNG has no BGRX reserved channel.
    require(before.suffix.lower() == after.suffix.lower() in (".png", ".bgrx"),
            "use two screen files of the same format")
    if before.suffix.lower() == ".bgrx":
        a, b = before.read_bytes(), after.read_bytes()
        require(sha256(a).hexdigest() == h1 and sha256(b).hexdigest() == h2, "screen drift")
        require(len(a) == len(b) == 800*600*4, "frame size")
        require(a[3::4] == b[3::4], "changed X channel")
        for y in range(600):
            start, end = y*3200, (y+1)*3200
            if 252 <= y < 348:
                require(a[start:start+352*4] == b[start:start+352*4]
                        and a[start+448*4:end] == b[start+448*4:end], "change outside tile")
            else:
                require(a[start:end] == b[start:end], "change outside tile")
        return dict(outside_rgb_equal=True, all_reserved_bytes_equal=True)
    def screen(path, digest):
        original = path.read_bytes()
        require(sha256(original).hexdigest() == digest, "PNG drift")
        require(original[24:26] in (b"\x08\x02", b"\x08\x06"), "need 8-bit RGB or RGBA PNG")
        w, h, sample = raster(path)
        require((w, h) == (800, 600) and path.read_bytes() == original, "PNG drift")
        return sample

    left, right = screen(before, h1), screen(after, h2)
    for y in range(600):
        for x in range(800):
            if not (352 <= x < 448 and 252 <= y < 348):
                require(left(x, y) == right(x, y), "change outside tile")
    return dict(outside_rgb_equal=True, all_reserved_bytes_equal=None)


def inspect(ebs_path, entry_path, *, ebs_id, entry_id, ebs_sha256, entry_sha256,
            ebs_quad=None, entry_quad=None, kernel_path=None, kernel_sha256=None,
            expected_kernel_pa=None):
    camera = ebs_quad is not None
    require(camera == (entry_quad is not None), "need either both camera quads or none")
    tag = _labels(ebs_id, entry_id, camera)
    first, second = Path(ebs_path), Path(entry_path)
    require(isinstance(ebs_sha256, str) and isinstance(entry_sha256, str), "two digests required")
    h1, h2 = ebs_sha256.lower(), entry_sha256.lower()
    require(h1 != h2, "identical input digests")
    if camera:
        a = takeover_bits.inspect(first, h1, ebs_quad, expected=ebs_id)
        b = decode.camera(second, h2, entry_quad, expected=entry_id)
        old = a["decoded"]
        status = "CALIBRATED" if a["status"] == b["status"] == "CALIBRATED" else "BINARY_ONLY"
        edge = dict(outside_rgb_equal=None, all_reserved_bytes_equal=None)
    else:
        require(first.is_file() and first.stat().st_size <= 64 << 20
                and sha256(first.read_bytes()).hexdigest() == h1, "original EBS digest mismatch")
        a = old = takeover.inspect(first, ebs_id)
        b = decode.inspect(second, entry_id, digest=h2)
        require(a["sha256"] == h1 and b["source"] == "armvirt-screen-layout",
                "two complete ArmVirt screens required")
        edge = _edges(first, second, h1, h2)
        status = "EXACT"
    require(old["marker"] == "orange" and old.get("sample_point") == takeover.RETURN_POINT
            and old["code"] >> 4 == 3 and old["post"]["stage"] == 2, "expected coded orange")
    post, entry = old["post"], b["entry"]
    require(post["tile_id"] == ebs_id and entry["tile_id"] == entry_id,
            "unreviewed observed label")
    require(post["mpidr"] == entry["mpidr"] and post["hz"] == entry["hz"], "CPU or clock mismatch")
    require(post["daif"] == entry["daif"] == takeover.MASKED, "post-entry masks disagree")
    result = decode.LIMITS | dict(
        status=status, shared_tag=hex(tag), ebs_id=hex(ebs_id), entry_id=hex(entry_id),
        source="static-camera-pair" if camera else "armvirt-screen-pair", comparison=edge,
        scope="Two stills with matching fields. Order and common execution unverified.",
        same_execution_verified=False, chronological_order_verified=False,
        first_return_daif=old["return_daif"], after_retention_daif=post["daif"],
        kernel_daif=entry["daif"], takeover_appearance=a, entry_appearance=b)
    return placement.compare(result, kernel_path=kernel_path, kernel_sha256=kernel_sha256,
                             expected_kernel_pa=expected_kernel_pa)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ebs", "entry"):
        parser.add_argument("--"+name, type=Path, required=True)
        parser.add_argument("--"+name+"-id", type=lambda s:int(s, 0), required=True)
        parser.add_argument("--"+name+"-sha256", required=True)
        parser.add_argument("--"+name+"-quad", type=float, nargs=8)
    placement.arguments(parser)
    args = vars(parser.parse_args(argv))
    first, second = args.pop("ebs"), args.pop("entry")
    try:
        result = inspect(first, second, **args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 3 if result["status"] == "BINARY_ONLY" else 0


if __name__ == "__main__":
    raise SystemExit(main())
