// Native-only simulation. Device addresses are integer keys, never host pointers.
// The only storage exposed to the core is allocated by this process.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Protocol/GraphicsOutput.h>
#define B27_NO_EBS 1
#include "BoardAdmission.c"
#include "Policy.c"
#include "Tile.h"

STATIC UINT32 LadderSource(CONST VOID *,UINTN,UINTN);
STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);
#include "host_visual.h"
#include "host_core.inc"

typedef EFI_GRAPHICS_OUTPUT_BLT_PIXEL Pixel;
static B22_CONTEXT c, view;
static B22_FRAME frame;
static B25_REGION region;
static UINT32 *buffer, *origin;
static UINT32 grid[2][9216];
static UINTN border[2124], reads, writes, fail_at;
static BOOLEAN historical, post, translated, image_ok, gop_ok, rewrite;
static UINT64 daif, fake_sp;
enum Fault { NONE, STALE, DROP, TAG, LATE_GATE, LATE_INTERIOR };
static enum Fault fault;
static const UINT32 guard=0x971de00d;

// The fixture uses real map/geometry predicates. Flags model the independent
// CPU, translation, image and GOP checks, never an actual board admission.
static BOOLEAN ScreenImage(const B22_CONTEXT *ctx) {
    return ctx==&c && image_ok;
}
static BOOLEAN SameGop(const B22_CONTEXT *ctx) {
    assert(!post);
    return ctx==&c && gop_ok;
}
static BOOLEAN RegionPages(const B22_CONTEXT *ctx) {
    B25_REGION exact;
    return translated && B22FrameOk(&ctx->Map,&ctx->Frame,historical) &&
           B25Region(&ctx->Frame,&exact) && !memcmp(&ctx->Region,&exact,sizeof(exact));
}
static BOOLEAN SnapshotReady(const B22_CONTEXT *ctx) {
    assert(post);
    return (daif&0xc0)==0xc0 && ScreenImage(ctx) && RegionPages(ctx) &&
           fake_sp>=ctx->Allocation+B25_DATA && fake_sp<ctx->Allocation+B25_BYTES &&
           !(fake_sp&15) && ctx->MapHash==OpdMapHash(ctx->Map.Rows,ctx->Map.Count);
}
static UINT32 Color(const VOID *ctx,UINTN x,UINTN y,UINTN stage) {
    assert(ctx==&c && x<96 && y<96 && (stage==1||stage==2));
    return grid[stage-1][y*96+x];
}
static BOOLEAN raw_host(const B22_CONTEXT *ctx,const Pixel *pixels,UINT64 *hash) {
    assert(ctx==&c && !memcmp(&c.Frame,&frame,sizeof(frame)) &&
           !memcmp(&c.Region,&region,sizeof(region)));
    // The copied B28 RawMatches sees a rebased, process-owned view only.
    return RawMatches(&view,pixels,hash);
}
static UINT32 DirectRead(VOID *,UINT64);
static VOID DirectWrite(VOID *,UINT64,UINT32);

// Replace only the single ARM stack register read in this native translation
// unit. The shared include is not edited. test_host.py checks the exact anchor.
#define __asm__
#define __volatile__(...) Sp=fake_sp
#define RawMatches raw_host
#include "FrameStep.inc"
#undef RawMatches
#undef __volatile__
#undef __asm__

_Static_assert(B25_N==96 && B25_PIXELS==9216 && LADDER_WRITES==2124,"unexpected budget");
_Static_assert(sizeof(Pixel)==4 && sizeof(UINT32)==4,"unexpected storage");

static UINT32 tag(UINTN i) { return (UINT32)((i*31+5)&255)<<24; }
static UINT32 *at(UINTN i) {
    assert(i<9216);
    return origin+(i/96)*frame.Stride+i%96;
}
static UINTN slot(UINT64 addr) {
    assert(addr>=region.Address && !(addr&3) && addr<=frame.Base+frame.Bytes-4);
    UINT64 off=(addr-region.Address)/4, row=off/frame.Stride, col=off%frame.Stride;
    assert(row<96 && col<96);
    UINTN i=row*96+col;
    assert(at(i)==buffer+1+(addr-frame.Base)/4);
    return i;
}
static UINT32 DirectRead(VOID *ctx,UINT64 addr) {
    UINTN i=slot(addr);
    if(rewrite) {
        assert(ctx==&c && reads<3*9216);
        if(reads<9216)assert(!writes && i==reads);
        else assert(i==(reads-9216)/2);
    } else {
        assert(!ctx && reads<2*2124 && i==border[reads/2] && writes==(reads+1)/2);
        if(!(reads&1) && fault==STALE && writes+1==fail_at)*at(i)^=1;
    }
    ++reads;
    return *at(i);
}
static VOID DirectWrite(VOID *ctx,UINT64 addr,UINT32 value) {
    UINTN i=slot(addr);
    assert((value&0xff000000U)==tag(i));
    if(rewrite) {
        assert(ctx==&c && i==writes && reads==9216+2*writes+1);
        assert(value==(tag(i)|grid[1][i]));
    } else {
        assert(!ctx && writes<2124 && i==border[writes] && reads==2*writes+1);
        assert(value==(tag(i)|(post?0x00ffffU:0xb000ffU)));
    }
    ++writes;
    if(fault==DROP && writes==fail_at)return;
    *at(i)=value ^ (fault==TAG && writes==fail_at ? 0x01000000U:0);
    if(writes==2124) {
        if(fault==LATE_GATE)translated=FALSE;
        if(fault==LATE_INTERIOR)*at(48*96+48)^=1;
    }
}
static void init(BOOLEAN after) {
    post=after;rewrite=FALSE;reads=writes=fail_at=0;fault=NONE;
    c.Frame=frame;c.Region=region;
    c.Painted=translated=image_ok=gop_ok=TRUE;c.FinalMask=255;
    c.MapHash=OpdMapHash(c.Map.Rows,c.Map.Count);
    fake_sp=c.Allocation+B25_BYTES-128;
    daif=post?0x2c0:0x200;
    for(UINTN i=0;i<9216;i++) {
        UINT32 w=grid[0][i];
        if(post && w==0x00ff40U)w=0xb000ffU;
        *at(i)=w|tag(i);
        c.Pattern[i]=(Pixel){(UINT8)w,(UINT8)(w>>8),(UINT8)(w>>16),0};
    }
    assert(raw_host(&c,c.Pattern,&c.FinalTileHash));
}
static void check_mark(BOOLEAN success,UINT64 stores) {
    UINT64 count=MAX_UINT64,old=c.FinalTileHash,h;
    assert(LadderMark(&c,post,&count)==success);
    assert(count==stores && writes==stores);
    if(success) {
        assert(count==2124 && reads==4248 && raw_host(&c,c.Pattern,&h));
        assert(h==c.FinalTileHash && h!=old);
    } else assert(c.FinalTileHash==old);
}
static void check_outside(void) {
    assert(buffer[0]==guard && buffer[frame.Bytes/4+1]==guard);
    for(UINTN i=0;i<frame.Bytes/4;i++) {
        UINTN x=i%frame.Stride,y=i/frame.Stride;
        if(x<region.X || x>=region.X+96 || y<region.Y || y>=region.Y+96)
            assert(buffer[1+i]==guard);
    }
}
static void full_path(void) {
    init(FALSE);
    check_mark(TRUE,2124);
    for(UINTN i=0;i<9216;i++) {
        UINT32 w=grid[0][i]==0x00ff40U?0xb000ffU:grid[0][i];
        c.Check[i]=(Pixel){(UINT8)w,(UINT8)(w>>8),(UINT8)(w>>16),0};
    }
    assert(RgbEqual(c.Check,c.Pattern));
    check_outside();
    post=TRUE;daif=0x2c0;reads=writes=0;
    check_mark(TRUE,2124);
    for(UINTN i=0;i<9216;i++)
        assert(*at(i)==(tag(i)|LadderSource(&c,i%96,i/96)));
    check_outside();
    rewrite=TRUE;reads=writes=0;
    UINTN n=0;
    assert(B27Rewrite(&frame,&region,DirectRead,DirectWrite,&c,&n));
    assert(n==9216 && writes==n && reads==3*n);
    for(UINTN i=0;i<n;i++)assert(*at(i)==(tag(i)|grid[1][i]));
    check_outside();
}
static void failures(BOOLEAN after) {
    for(UINTN k=1;k<=2124;k++) {
        for(enum Fault f=STALE;f<=TAG;f++) {
            init(after);fail_at=k;fault=f;
            check_mark(FALSE,f==STALE?k-1:k);
            assert(reads==2*k-(f==STALE));
            // The failed position has not been accepted into Pattern.
            UINTN i=border[k-1];
            assert(c.Pattern[i].Blue==(after?0xff:0x40));
            if(f==DROP)assert(*at(i)==(tag(i)|(after?0xb000ff:0x00ff40)));
            if(f==TAG)assert((*at(i)&0xff000000U)==(tag(i)^0x01000000U));
        }
    }
    init(after);fault=LATE_GATE;check_mark(FALSE,2124);
    init(after);fault=LATE_INTERIOR;check_mark(FALSE,2124);
    init(after);c.Painted=FALSE;check_mark(FALSE,0);
    init(after);c.FinalMask=127;check_mark(FALSE,0);
    init(after);c.MapHash^=1;check_mark(FALSE,0);
    init(after);fake_sp++;check_mark(FALSE,0);
    init(after);fake_sp=c.Allocation+B25_DATA-16;check_mark(FALSE,0);
    init(after);image_ok=FALSE;check_mark(FALSE,0);
    init(after);c.Region.Address+=4;check_mark(FALSE,0);
    init(after);c.Frame.Stride--;check_mark(FALSE,0);
    init(after);c.Frame.Bytes=frame.Height*frame.Stride*4-4;check_mark(FALSE,0);
    init(after);c.FinalTileHash^=1;check_mark(FALSE,0);
    init(after);*at(0)^=1;check_mark(FALSE,0);
    init(after);*at(500)^=1;c.Pattern[500].Blue^=1;
    assert(raw_host(&c,c.Pattern,&c.FinalTileHash));check_mark(FALSE,0);
    if(after) {
        for(UINTN mask=0;mask<16;mask++) {
            init(TRUE);daif=mask<<6;
            check_mark((mask&3)==3,(mask&3)==3?2124:0);
        }
    } else { init(FALSE);gop_ok=FALSE;check_mark(FALSE,0); }
    check_outside();
}
static void geometry(BOOLEAN board) {
    historical=board;
    c.Map.Count=c.Map.Version=1;c.Map.Stride=48;
    if(board) {
        frame=(B22_FRAME){0xfc800000,0x1f0e000,3392,2400,3392,1,0x1000,0xfe6dc4c0};
        c.Map.Rows[0]=(OPD_ROW){0,0xfc800000,0,0x2b00,0x100f};
    } else {
        frame=(B22_FRAME){0x46cb0000,0x300000,800,600,800,1,0,0x46cb0000+4*(584*800+784)};
        c.Map.Rows[0]=(OPD_ROW){0,0x46cb0000,0,768,8};
    }
    assert(B22FrameOk(&c.Map,&frame,board) && B25Region(&frame,&region));
    assert(region.X==(board?1648:352) && region.Y==(board?1152:252));
    buffer=malloc(frame.Bytes+8);
    assert(buffer);
    for(UINTN i=0;i<frame.Bytes/4+2;i++)buffer[i]=guard;
    origin=buffer+1+(region.Address-frame.Base)/4;
    view.Frame=frame;view.Region=region;view.Region.Address=(UINTN)origin;
    c.Allocation=(UINTN)&c;
    full_path();failures(FALSE);failures(TRUE);
    printf("HOST_ONLY %lux%lu center=(%lu,%lu) transitions=2124+2124+9216 exhaustive_faults=12744\n",
           (unsigned long)frame.Width,(unsigned long)frame.Height,
           (unsigned long)region.X,(unsigned long)region.Y);
    free(buffer);
}
int main(void) {
    UINTN n=0;
    for(UINTN i=0;i<9216;i++) {
        UINTN x=i%96,y=i/96;
        BOOLEAN edge=((x/6==0 || x/6==15 || y/6==0 || y/6==15) && (x/6 || y/6));
        assert(LadderBorder(x,y)==edge);
        if(edge){assert(n<2124);border[n++]=i;}
        for(UINTN k=0;k<2;k++)
            grid[k][i]=OpdTilePixel(x,y,k+1,0x80000000,62500000,k+1,k?0x2c0:0x200);
        assert((grid[0][i]==0x00ff40U)==edge);
    }
    assert(n==2124);
    geometry(TRUE);geometry(FALSE);
}
