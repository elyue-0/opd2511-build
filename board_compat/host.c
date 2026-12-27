// Linux host harness. No firmware protocol calls or IO mappings.
#define _DEFAULT_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bounded_text.h"
#include "BootArgs.h"
#include "BootVideo.h"
#include "types.inc"

_Static_assert(sizeof(boot_args) == sizeof(DARWIN_BOOT_ARGS) && sizeof(Boot_Video) == 48 &&
               offsetof(boot_args,Video) == 0x28 && offsetof(boot_args,deviceTreeP) == 0x60,
               "ARM64 boot arguments");
_Static_assert(sizeof(EFI_GRAPHICS_OUTPUT_MODE_INFORMATION)==36, "GOP data record");

static struct { PE_Video video; } PE_state;
static struct vc_info vinfo;
static unsigned vc_uiscale;
#define __unused __attribute__((unused))
#include "painter.inc"

_Static_assert(ISO_CHAR_WIDTH == CELL_W && ISO_CHAR_HEIGHT == CELL_H, "font geometry");
static void project(boot_args *boot_args_ptr) {
#include "pe_video.inc"
}

// Record the requested mode only. No serial output, console switches or IO.
static unsigned input_text, observed_op;
bool console_mirror;
static void PE_parse_boot_argn(const char *key, uint32_t *v, size_t n) {
    assert(!strcmp(key,"vc-text") && n == sizeof(*v));
    *v = input_text;
}
static void PE_initialize_console(PE_Video *video, int mode) {
    assert(video==&PE_state.video);
    observed_op = mode;
}
static unsigned mode(unsigned text) {
    input_text = text;
    observed_op = 0;
    console_mirror = false;
#include "dispatch.inc"
    assert(console_mirror == (text!=0));
    return observed_op;
}

// Only the ARM64 parameter and length calculations from initialize_screen.
// Deliberately stop before ml_io_map_unmappable.
static unsigned initial_extent(PE_Video *boot_vinfo) {
    struct vc_info new_vinfo = {0};
    const unsigned kernel_map = 0, op = kPETextMode;
    unsigned newMapSize;
#define VM_MAP_NULL 0
#define round_page(v) (((v) + 4095u) & ~4095u)
    uintptr_t newVideoVirt;
    bool makeMapping;
#include "dimensions.inc"
    assert(makeMapping && !newVideoVirt && new_vinfo.v_physaddr == boot_vinfo->v_baseAddr);
    vinfo = new_vinfo;
    vc_initialize(&vinfo);
    return newMapSize;
}

static EFI_STATUS gop(const B22_FRAME *f, size_t info_bytes, UINT64 video[6]) {
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION info = {
        .Version=f->Version,.HorizontalResolution=f->Width,.VerticalResolution=f->Height,
        .PixelFormat=f->Format,.PixelsPerScanLine=f->Stride
    };
    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE mode = {
        .MaxMode=1,.Mode=0,.Info=&info,.SizeOfInfo=info_bytes,
        .FrameBufferBase=f->Base,.FrameBufferSize=f->Bytes
    };
    EFI_GRAPHICS_OUTPUT_PROTOCOL proto = {.Mode=&mode};
    return DarwinBootVideoFromGop(&proto,video);
}

static void check_loader(const B22_FRAME *f) {
    UINT64 video[6];
    assert(gop(f,35,video)==EFI_COMPROMISED_DATA);
    for(unsigned i=0; i<5; i++) {
        B22_FRAME bad=*f;
        switch(i) {
          case 0: bad.Format=0; break;
          case 1: bad.Stride--; break;
          case 2: bad.Bytes--; break;
          case 3: bad.Base++; break;
          case 4: bad.Base=UINT64_MAX-3; break;
        }
        memset(video,0xAA,sizeof(video));
        assert(gop(&bad,36,video)==(i?EFI_COMPROMISED_DATA:EFI_UNSUPPORTED));
        for(unsigned k=0;k<6;k++) assert(!video[k]);
    }
    // The generic GOP conversion accepts the portrait template with a
    // matching pitch. Its pixel count cannot identify the OPD2511 layout.
    B22_FRAME rotated=*f;
    rotated.Width=rotated.Stride=f->Height;
    rotated.Height=f->Width;
    assert(gop(&rotated,36,video)==EFI_SUCCESS && video[2]*video[4]==f->Bytes);
}

static void render(const B22_FRAME *f,const B25_REGION *region,const uint8_t *characters) {
    uint8_t *plane=malloc(f->Bytes);
    assert(plane);
    memset(plane,0xA5,f->Bytes);
    // One native draw in ordinary host memory shows the fourth byte loss.
    vinfo.v_baseaddr=(uintptr_t)plane;
    vc_color_fore=vc_colors[1][vc_color_index_table[vinfo.v_depth]];
    vc_color_back=vc_colors[4][vc_color_index_table[vinfo.v_depth]];
    vc_paint_char_32(0,0,'A',0,0,0);
    for(size_t y=0;y<CELL_H;y++) for(size_t x=0;x<CELL_W;x++)
        assert(plane[4*(y*f->Stride+x)+3]==0);
    memset(plane,0xA5,f->Bytes);

    uint32_t glyph[GLYPH_PIXELS];
    vinfo.v_baseaddr=(uintptr_t)glyph;
    vinfo.v_rowbytes=4*CELL_W;
    for(unsigned line=0;line<B25_N/CELL_H;line++) for(unsigned col=0;col<B25_N/CELL_W;col++) {
        unsigned ch=characters[line*(B25_N/CELL_W)+col];
        vc_paint_char_32(0,0,ch,0,0,0);
        assert(opd_preview_cell(plane,f->Bytes,f,region,col,line,glyph));
    }
    B25_REGION changed=*region;
    changed.X++;
    assert(!opd_preview_cell(plane,f->Bytes,f,&changed,0,0,glyph));
    assert(!opd_preview_cell(plane,f->Bytes-1,f,region,0,0,glyph));
    assert(!opd_preview_cell(plane,f->Bytes,f,region,B25_N/CELL_W,0,glyph));
    assert(!opd_preview_cell(plane,f->Bytes,f,region,0,B25_N/CELL_H,glyph));
    assert(!opd_preview_cell(plane,f->Bytes,f,region,SIZE_MAX,SIZE_MAX,glyph));
    B22_FRAME bad=*f;
    bad.Format=0;
    assert(!opd_preview_cell(plane,f->Bytes,&bad,region,0,0,glyph));
    bad=*f;
    bad.Width=bad.Stride=f->Height;
    bad.Height=f->Width;
    assert(B25Region(&bad,&changed));
    assert(!opd_preview_cell(plane,f->Bytes,&bad,&changed,0,0,glyph));

    size_t cells=0;
    for(size_t y=0;y<f->Height;y++) for(size_t x=0;x<f->Stride;x++) {
        const uint8_t *p = plane+4*(y*f->Stride+x);
        assert(p[3]==0xA5);
        size_t dx=x-region->X, dy=y-region->Y;
        if(dx<B25_N && dy<B25_N) {
            unsigned ch=characters[(dy/CELL_H)*(B25_N/CELL_W)+dx/CELL_W];
            bool red=iso_font[ch*CELL_H+dy%CELL_H] & (1u<<(dx%CELL_W));
            assert(p[0]==(red?0:255) && p[1]==0 && p[2]==(red?255:0));
            ++cells;
        } else {
            assert(p[0]==0xA5 && p[1]==0xA5 && p[2]==0xA5);
        }
    }
    assert(cells==B25_PIXELS);
    free(plane);
}

// A second input mode replays only archived guest observations. The VC offsets
// below are from the matching LP64 kernel header. Never use the sampled VA.
static bool from_guest(uint8_t *characters, size_t count) {
    boot_args args;
    struct vc_info observed={0};
    uint8_t font[sizeof(iso_font)];
    _Static_assert(offsetof(struct vc_info,v_physaddr)==64 &&
                   offsetof(struct vc_info,v_rotate)==88, "VC layout");
    if (fread(&args,sizeof(args),1,stdin)!=1 || fread(&observed,96,1,stdin)!=1 ||
        fread(font,sizeof(font),1,stdin)!=1 || fread(characters,count,1,stdin)!=1 ||
        memcmp(iso_font,font,sizeof(font)) || args.Video.v_width!=800 || args.Video.v_height!=600 ||
        args.Video.v_rowBytes!=3200 || args.Video.v_depth!=32 || args.Video.v_display!=1 ||
        !args.Video.v_baseAddr || (args.Video.v_baseAddr&4095)) return false;
    project(&args);
    if (mode(1)!=kPETextMode || initial_extent(&PE_state.video)!=1921024 ||
        observed.v_physaddr!=vinfo.v_physaddr || observed.v_width!=vinfo.v_width ||
        observed.v_height!=vinfo.v_height || observed.v_depth!=vinfo.v_depth ||
        observed.v_rows!=vinfo.v_rows || observed.v_columns!=vinfo.v_columns ||
        observed.v_rowbytes!=vinfo.v_rowbytes || observed.v_rowscanbytes!=vinfo.v_rowscanbytes ||
        observed.v_scale!=vinfo.v_scale || observed.v_rotate!=vinfo.v_rotate) return false;
    return true;
}

int main(int argc,char **argv) {
    uint8_t characters[(B25_N/CELL_W)*(B25_N/CELL_H)];
    if (argc==2 && !strcmp(argv[1],"--vm")) {
        if (!from_guest(characters,sizeof(characters))) return 4;
    } else if (argc==1) {
        for (unsigned i=0;i<sizeof(characters);++i) characters[i]=(uint8_t)(33+i);
    } else return 2;
    B22_FRAME f;
    B22_MAP map={0};
    uint64_t meta[4];
    B25_REGION area;
    if(fread(&f,sizeof(f),1,stdin)!=1 || fread(meta,sizeof(meta),1,stdin)!=1 ||
       meta[0]>OPD_MAX_ROWS || meta[2]!=1) return 2;
    map.Count=meta[0]; map.Stride=meta[1]; map.Version=meta[2];
    if(fread(map.Rows,sizeof(OPD_ROW),map.Count,stdin)!=map.Count || fgetc(stdin)!=EOF ||
       OpdMapHash(map.Rows,map.Count)!=meta[3] || !B22FrameOk(&map,&f,TRUE) ||
       !B25Region(&f,&area) || f.Width!=3392 || f.Height!=2400 || f.Stride!=f.Width ||
       f.Format!=1 || f.Bytes!=f.Height*f.Stride*4) return 3;

    check_loader(&f);
    DARWIN_BOOT_ARGS loader = {.Revision=2,.Version=2};
    assert(gop(&f,36,loader.Video)==EFI_SUCCESS);
    boot_args kernel;
    memcpy(&kernel,&loader,sizeof(kernel));
    project(&kernel);
    PE_Video *v=&PE_state.video;
    assert(v->v_baseAddr==f.Base && v->v_rowBytes==f.Stride*4 && v->v_display==1 &&
           v->v_width==f.Width && v->v_height==f.Height && v->v_depth==32 &&
           !v->v_rotate && v->v_scale==1 && !v->v_offset && !v->v_length &&
           !strcmp(v->v_pixelFormat,"BBBBBBBBGGGGGGGGRRRRRRRR"));
    assert(mode(0)==kPEGraphicsMode && mode(1)==kPETextMode);
    unsigned mapped=initial_extent(v);
    assert(mapped==f.Bytes && vc_uiscale==1 && vinfo.v_rowscanbytes==v->v_rowBytes);
    render(&f,&area,characters);
    printf("%u %u %u %u %u %u %u %u\n",mapped,vinfo.v_columns,vinfo.v_rows,vinfo.v_rowscanbytes,
           B25_N/CELL_W,B25_N/CELL_H,B25_PIXELS,GLYPH_PIXELS);
    return 0;
}
