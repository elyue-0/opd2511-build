"""Decode a photographed tile from four supplied outer corners, with no repair.

Use raw raster coordinates in the file, starting at the blue corner, continuing
clockwise. Ignore EXIF display rotation. Inputs are read-only.
"""
import argparse
import ctypes as ct
import json
import math
import os
from pathlib import Path
from statistics import median

from telemetry.decode import pair, record, require, read_ppm


def raster(path):
    # Use Ubuntu's existing GdkPixbuf for local JPEG / PNG, without conversion.
    if path.suffix.lower() == ".ppm":
        w,h,raw = read_ppm(path)
        return w,h,lambda x,y: raw[(y*w+x)*3:(y*w+x+1)*3]
    require(path.stat().st_size <= 64 << 20, "input size")
    with path.open("rb") as f:
        require(f.read(8).startswith((b"\xff\xd8\xff",b"\x89PNG\r\n\x1a\n")), "expected PNG or JPEG")
    lib = ct.CDLL("libgdk_pixbuf-2.0.so.0")

    def fn(name, result, *args):
        fun = getattr(lib, name)
        fun.restype, fun.argtypes = result, args
        return fun
    ptr, integer = ct.c_void_p, ct.c_int
    encoded = os.fsencode(path)
    info = fn("gdk_pixbuf_get_file_info", ptr, ct.c_char_p, ct.POINTER(integer), ct.POINTER(integer))
    width, height = integer(), integer()
    require(info(encoded, ct.byref(width), ct.byref(height)) and
            0 < width.value * height.value <= 64_000_000, "image dimensions")
    img = fn("gdk_pixbuf_new_from_file", ptr, ct.c_char_p, ptr)(encoded,None)
    require(img, "image read failed")
    try:
        w,h,n,s,bits = [fn("gdk_pixbuf_get_"+k, integer, ptr)(img)
                        for k in ("width","height","n_channels","rowstride","bits_per_sample")]
        require((w,h) == (width.value,height.value) and n in (3,4) and bits == 8 and s >= w*n,
                "unexpected raster")
        length = ct.c_uint()
        data = fn("gdk_pixbuf_get_pixels_with_length", ptr, ptr, ct.POINTER(ct.c_uint))(img,ct.byref(length))
        size = s*(h-1)+w*n
        require(data and size <= length.value <= 256 << 20, "raster length")
        raw = ct.string_at(data, size)
    finally:
        fn("g_object_unref", None, ptr)(img)

    def sample(x,y):
        off = y*s+x*n
        require(n == 3 or raw[off+3] == 255, "transparent module")
        return raw[off:off+3]
    return w,h,sample


def project(w,h,xy):
    # Homography from the unit square to a convex clockwise quadrilateral.
    require(len(xy) == 8 and all(math.isfinite(a) for a in xy), "corner count")
    points = list(zip(xy[::2],xy[1::2]))
    require(all(0 <= x <= w and 0 <= y <= h for x,y in points), "crop outside raster")
    for i in range(4):
        (a,b),(c,d),(e,f) = (points[(i+j)%4] for j in range(3))
        require(math.hypot(c-a,d-b) >= 64 and (c-a)*(f-d)-(d-b)*(e-c) >= 2048,
                "undersampled or nonconvex frame")
    x0,y0,x1,y1,x2,y2,x3,y3 = xy
    ax,bx,cx = x1-x2,x3-x2,x0-x1+x2-x3
    ay,by,cy = y1-y2,y3-y2,y0-y1+y2-y3
    den = ax*by-bx*ay
    g,k = (cx*by-bx*cy)/den,(ax*cy-cx*ay)/den

    def pos(u,v):
        t = 1+g*u+k*v
        require(t > 0, "invalid perspective")
        x = (x0+(x1-x0+g*x1)*u+(x3-x0+k*x3)*v)/t
        y = (y0+(y1-y0+g*y1)*u+(y3-y0+k*y3)*v)/t
        require(0 <= x < w and 0 <= y < h, "projection outside raster")
        return int(x),int(y)
    return pos


def sample_grid(w,h,sample,xy):
    pos = project(w,h,xy)
    raw = {}
    for y in range(16):
        for x in range(16):
            pts = {pos((x+i)/16,(y+j)/16) for i in (.29,.5,.71) for j in (.29,.5,.71)}
            require(len(pts) >= 4, "insufficient sampling")
            values = [sample(a,b) for a,b in pts]
            raw[x,y] = tuple(median(channel) for channel in zip(*values))
    gray = {(x,y): sum(raw[x,y])/3 for x in range(1,15) for y in range(1,15)}
    levels = sorted(gray.values())
    low,high = levels[18],levels[-19]
    require(high-low >= 75, "low contrast")
    threshold = (low+high)/2
    grid = []
    for y in range(16):
        row = []
        for x in range(16):
            r,g,b = raw[x,y]
            if (x,y) in gray:
                level = gray[x,y]
                require(abs(level-threshold) >= .12*(high-low) and max(r,g,b)-min(r,g,b) < 95,
                        "uncertain module")
                row.append(int(level > threshold))
            elif b-max(r,g) > 25:
                row.append("origin")
            elif g-max(r,b) > 30:
                row.append("pre")
            elif r-max(g,b) > 30:
                row.append("post")
            else:
                raise ValueError("uncertain border color")
        grid.append(row)
    return record(grid)


def photo(path,xy):
    w,h,sample = raster(path)
    return sample_grid(w,h,sample,xy)


def read_frames(pre, post, expected):
    require(pre["stage"] == 1 and pre["tile_id"] == expected, "unexpected initial label")
    return {"pre":pre} if post is None else pair(pre,post,expected)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--tile-id", required=True, type=lambda s:int(s,0))
    for stage in ("pre","post"):
        cli.add_argument("--"+stage, required=stage=="pre", type=Path)
        cli.add_argument("--"+stage+"-quad", required=stage=="pre", type=float, nargs=8)
    args = cli.parse_args()
    if bool(args.post) != bool(args.post_quad):
        cli.error("second photo and its corners must be supplied together")
    pre = photo(args.pre,args.pre_quad)
    post = photo(args.post,args.post_quad) if args.post else None
    print(json.dumps(read_frames(pre,post,args.tile_id), indent=2))
