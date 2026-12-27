"""Read-only NT36536 payload matching and host parser test. No firmware outputs."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from board_evidence import HERE, REF, DT, PINS, CAPTURE_SHA, check, file_blob, value

NODE = "/soc/qcom,qupv3_4_geni_se@1ac0000/spi@1a80000/nt36536@0"
FW = "FW_NT36536_HUAXING.img"
META_SHA = "9207f8c8a48f8f2913f045878bc561ffdc9dd4559e220dd6667c47dcf4328f77"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    check(digest(DT.read_bytes()) == CAPTURE_SHA, "DTB drift")
    check(value(NODE, "chip-name", "s") == "NT36536", "wrong touch node")
    check(value(NODE, "firmware_name", "s") == "0x2XN251CN00", "firmware name")
    check(value(NODE, "platform_support_project") == [25926, 25927, 25978], "project")
    check(value(NODE, "platform_support_project_dir") == [25926]*3, "project directory")
    payload = bytes(value(NODE, "firmware-data-0", "bx"))
    fwroot = DT.parent / "vendor-fw"
    manifest = (fwroot / "manifest-20261226-080015.json").read_bytes()
    check(digest(manifest) == META_SHA, "vendor inventory drift")
    item, = [row for row in json.loads(manifest) if row["name"] == FW and row["group"] == "touch-fw"]
    expected = f"tp/25926/{FW}"
    check(item["source"] == f"/odm/firmware/{expected}", "source")
    raw = (fwroot / "touch-fw" / FW).read_bytes()
    check(digest(raw) == item["sha256"] and len(raw) == item["bytes"], "image hash")
    check(raw[:5] == b"FwUp!" and raw[20:80].split(b"\0", 1)[0].decode() == expected, "container")
    length, = struct.unpack_from("<I", raw, 12)
    check(length == len(payload) == 0x3f000 and len(raw) == 0x50 + length + 128, "dimensions")
    check(raw[0x50:0x50+length] == payload, "different DTB and ODM payload")
    src = REF / "canoe-kernel/board/opd2511/package/touch"
    parser = src / "IcelandNvtProtocol.c"
    check(file_blob(parser) == "7fee445fcff55394a4b5610ef2286ca59098460f", "parser source")
    check(file_blob(parser.with_suffix(".h")) == PINS["board"]["touch/IcelandNvtProtocol.h"], "parser header")
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        exe = Path(temp) / "test"
        subprocess.run(["clang-22", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
                        "-Wl,--gc-sections", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-I", src, HERE / "touch_parser_test.c", parser, "-o", exe], check=True)
        names = subprocess.check_output(["nm", "-g", "--defined-only", "-j", exe], text=True).splitlines()
        check({s for s in names if s.startswith("nvt_")} == {"nvt_fw_parse_nt36536", "nvt_crc32_words"}, "parser isolation")
        parts = json.loads(subprocess.check_output([exe], input=payload))
    print(json.dumps(dict(dtb_sha256=CAPTURE_SHA, image_sha256=digest(raw), payload_sha256=digest(payload),
                          bytes=length, identical=True, prefix=80, suffix=128, parts=parts,
                          crc_matches=all(p["stored"] == p["calculated"] for p in parts),
                          hardware="HOLD", signed_image_qualified=False), indent=2))


if __name__ == "__main__":
    main()
