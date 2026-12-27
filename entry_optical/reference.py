"""Show only the original, independently checked ArmVirt captures as a framing aid."""
import argparse
import base64

from board_entry_memory.check import WORK, sealed
from entry_optical.sequence import CANDIDATES, reviewed
from entry_telemetry import pair
from telemetry.decode import require

VM = {
    "d9f319bc": ("vm-uiat_8u1",0x47c855df,0x57c855df,
        "0c3fa8c1c52ed9e5337d374d240767582a3de0b29d823b0016b59220b52a54ef",
        "bc28d1eb19d47ad5ca6db63d0d4638c2fcaf413bf5d0fd0c3d37c9d683d6489f"),
    "d6681808": ("vm-ywmdxtsu",0x4b2f28e8,0x5b2f28e8,
        "bf103a0b21970a4a09d201129c102689bcd07d44349dd6feb1f5f6cc8ac08b17",
        "389848370883fee294eb2f32a8e13bbb2ba20b885e9075453ca4dcd07ea65f94"),
}


def reference_evidence(key):
    capture, orange, yellow, before, after = VM[key]
    root = WORK / "entry-integration" / CANDIDATES[key].source / capture / "Qemu"
    a,b = root/"orange.png", root/"after.png"
    result = pair.inspect(a,b,ebs_id=orange,entry_id=yellow,ebs_sha256=before,entry_sha256=after)
    require(result["status"] == "EXACT" and result["comparison"]["outside_rgb_equal"] and
            result["source"] == "armvirt-screen-pair", "changed reference capture")
    return result, ((orange,sealed(a,before)), (yellow,sealed(b,after)))


def checked_pair(key):
    return reference_evidence(key)[1]


def page(key):
    profile = reviewed(key)
    pictures = checked_pair(key)
    parts = ["""<!doctype html>
<html lang="zh-Hans"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>OPD2511 · ArmVirt 拍摄参考</title>
<style>
*{box-sizing:border-box}body{margin:0 auto;padding:3vw;max-width:1200px;background:#131719;color:#f1f4f5;
font:16px/1.6 system-ui,sans-serif}h1{margin:0;font-size:clamp(22px,3vw,35px);letter-spacing:.02em}
p{color:#c2ccd1;margin:.4em 0 1.3em}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,350px),1fr));gap:2vw}
figure{margin:0;padding:1.3em;background:#1d2327;border:1px solid #38414a;border-radius:12px}
figcaption{display:flex;justify-content:space-between;gap:8px;margin-bottom:1em;align-items:center}
b{color:#ffb368}figure+figure b{color:#ffe45d}code{font:1em ui-monospace,monospace}
div{position:relative;overflow:hidden;width:100%;aspect-ratio:1}
img{position:absolute;image-rendering:pixelated;width:833.333333%;left:50%;top:50%;transform:translate(-50%,-50%)}
aside{padding-top:1em}li{margin:.3em 0}
</style><h1>OPD2511 · ArmVirt 取景参考</h1>
<p>仅供检查焦距、曝光和方向。两图来自虚拟机原始截图，不能作为真机执行证据。</p><main>"""]
    for title,(label,png) in zip(("橙色角标 · EFI","黄色整框 · XNU"),pictures):
        data = base64.b64encode(png).decode("ascii")
        parts.append(f'<figure><figcaption><b>{title}</b><code>VM 0x{label:08X}</code></figcaption>'
                     f'<div><img alt="ArmVirt {label:08X}" src="data:image/png;base64,{data}"></div></figure>')
    parts.append(f"""</main><aside><strong>板端待核验标签</strong>
<code>0x{profile.orange:08X}</code> → <code>0x{profile.yellow:08X}</code>
<ul><li>保留四条完整边框和左上蓝色定位格。橙框四边有黑白编码，黄框四边为连续黄色。</li>
<li>固定相机并锁定焦点和曝光。建议原始录像中图块每边至少 512 像素，避免明亮白格的光晕淹没黑格。</li>
<li>板端标签、地图摘要和页表地址与样图不同。请保留未剪辑的原始录像，勿按样图补格。</li></ul>
</aside></html>""")
    return "\n".join(parts)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--candidate", choices=tuple(CANDIDATES), required=True)
    try:
        print(page(cli.parse_args().candidate))
    except (OSError,ValueError) as exc:
        cli.error(str(exc))
