// Native UBSan fixture. No EFI calls, machine state or mapped device memory.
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
enum Stage { GREEN, VIOLET, CYAN, ORANGE };
enum Fault { NONE, STALE, DROP, TAG, LATE_GATE, LATE_INTERIOR };
static enum Stage target;
static enum Fault fault;
static B22_CONTEXT c, view;
#ifdef TEST_RETURN_TILE
typedef struct { UINT64 prior[33], PreDaif, PostDaif; } OBS;
static struct { OBS obs; UINT64 first; UINT64 guard; } rw;
#define sample rw.obs
#define WIT(ctx) ((void)(ctx),&sample)
#else
static struct { UINT64 PreDaif, PostDaif; } sample;
#define WIT(ctx) (&sample)
#endif
static B22_FRAME frame;
static B25_REGION region;
static UINT32 tile[4][9216], *buffer, *origin;
static UINTN border[2124], reads, writes, fail_at;
static UINT64 fake_sp;
static BOOLEAN historical, valid, image, gop;
static const UINT32 guard=0x971de00d;

// Simulated external predicates. This tests the frame core, not CPU admission.
static BOOLEAN ScreenImage(const B22_CONTEXT *p) { return p==&c && image; }
static BOOLEAN SameGop(const B22_CONTEXT *p) { assert(target==VIOLET);return p==&c && gop; }
static BOOLEAN RegionPages(const B22_CONTEXT *p) {
    B25_REGION r;
    return valid && B22FrameOk(&p->Map,&p->Frame,historical) &&
           B25Region(&p->Frame,&r) && !memcmp(&p->Region,&r,sizeof(r));
}
static BOOLEAN SnapshotReady(const B22_CONTEXT *p) {
    assert(target==CYAN);
    return (sample.PostDaif&0xc0)==0xc0 && ScreenImage(p) && RegionPages(p) &&
           fake_sp>=p->Allocation+B25_DATA && fake_sp<p->Allocation+B25_BYTES &&
           !(fake_sp&15) && p->MapHash==OpdMapHash(p->Map.Rows,p->Map.Count);
}
#ifdef TEST_RETURN_TILE
static UINT32 PayloadColor(const VOID *ctx,UINTN x,UINTN y,UINTN stage) {
    assert(ctx==&c && x<96 && y<96 && (stage==1||stage==2));
    return OpdTilePixel(x,y,stage,0x80000000,62500000,stage,sample.PostDaif*(stage==2)+sample.PreDaif*(stage==1));
}
#include "ReturnTile.inc"
#else
static UINT32 Color(const VOID *ctx,UINTN x,UINTN y,UINTN stage) {
    assert(ctx==&c && x<96 && y<96 && (stage==1||stage==2));
    return tile[stage==1?GREEN:ORANGE][y*96+x];
}
#endif
static BOOLEAN raw_host(const B22_CONTEXT *p,const Pixel *pixels,UINT64 *hash) {
    assert(p==&c && !memcmp(&c.Frame,&frame,sizeof(frame)) &&
           !memcmp(&c.Region,&region,sizeof(region)));
    return RawMatches(&view,pixels,hash);
}
static UINT32 DirectRead(VOID *,UINT64);
static VOID DirectWrite(VOID *,UINT64,UINT32);
#define __asm__
#define __volatile__(...) Sp=fake_sp
#define RawMatches raw_host
#include <FrameStep.inc>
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
    UINTN i=slot(addr), pre=target==ORANGE?9216:0;
    assert(ctx==(pre?&c:NULL));
    if(reads<pre)assert(!writes && i==reads);
    else {
        UINTN n=reads-pre;
        assert(n<(pre?18432:4248) && writes==(n+1)/2);
        assert(i==(pre?n/2:border[n/2]));
        if(!(n&1) && fault==STALE && writes+1==fail_at)*at(i)^=1;
    }
    ++reads;
    return *at(i);
}
static VOID DirectWrite(VOID *ctx,UINT64 addr,UINT32 value) {
    UINTN i=slot(addr);
    if(target==ORANGE)assert(ctx==&c && i==writes && reads==9216+2*writes+1);
    else assert(!ctx && writes<2124 && i==border[writes] && reads==2*writes+1);
    assert(value==(tag(i)|tile[target][i]));
    ++writes;
    if(fault==DROP && writes==fail_at)return;
    *at(i)=value ^ (fault==TAG && writes==fail_at ? 0x01000000U:0);
    if(writes==2124) {
        if(fault==LATE_GATE)valid=FALSE;
        if(fault==LATE_INTERIOR)*at(48*96+48)^=1;
    }
}

// Reference encoder uses independent bit positions, not PhaseColor or its code.
static void reference(enum Stage s,UINT64 d) {
    const UINTN bits[6]={s==CYAN,s==VIOLET,!!(d&512),!!(d&256),!!(d&128),!!(d&64)};
    UINTN bw=0, solid=0, blue=0, inner=0;
    for(UINTN i=0;i<9216;i++){
        UINTN x=i%96/6,y=i/96/6;
        UINT32 w=tile[GREEN][i];
        if(!x && !y){assert(w==0x0080ff);blue++;}
        else if(x && x<15 && y && y<15)inner++;
        else {
            assert(w==0x00ff40);
            UINTN m=(!y || y==15)?x:y;
            if(m>=1 && m<=12) {
                w=bits[(m-1)/2] == (m%2) ? 0xffffff : 0;
                bw++;
            } else { w=s==CYAN?0x00ffff:0xb000ff;solid++; }
        }
        tile[s][i]=w;
    }
    assert(bw==48*36 && solid==11*36 && blue==36 && inner==196*36);
}
#ifdef TEST_RETURN_TILE
static void orange_reference(void) {
    const UINTN bits[6]={1,1,!!(rw.first&512),!!(rw.first&256),!!(rw.first&128),!!(rw.first&64)};
    for(UINTN k=0;k<2124;k++){
        UINTN i=border[k],x=i%96/6,y=i/96/6,m=(!y||y==15)?x:y;
        if(m>=1 && m<=12)tile[ORANGE][i]=bits[(m-1)/2]==(m%2)?0xffffff:0;
    }
}
#endif
static void samples(UINT64 before,UINT64 after) {
    c.Arch.Daif=before;
    sample.PostDaif=after;
    reference(VIOLET,before);
    reference(CYAN,after);
    for(UINTN i=0;i<9216;i++)
        tile[ORANGE][i]=OpdTilePixel(i%96,i/96,2,0x80000000,62500000,2,after);
#ifdef TEST_RETURN_TILE
    orange_reference();
#endif
}
static Pixel pixel(UINT32 w) {
    return (Pixel){(UINT8)w,(UINT8)(w>>8),(UINT8)(w>>16),0};
}
static void check(enum Stage s) {
    for(UINTN i=0;i<9216;i++) {
        assert(*at(i)==(tile[s][i]|tag(i)));
        c.Check[i]=pixel(tile[s][i]);
        if(s==CYAN)assert(LadderSource(&c,i%96,i/96)==tile[s][i]);
    }
    UINT64 h;
    assert(raw_host(&c,c.Check,&h));
    if(s!=ORANGE)assert(RgbEqual(c.Pattern,c.Check) && h==c.FinalTileHash);
#ifdef TEST_RETURN_TILE
    if(s==GREEN)return;
#else
    if(s!=VIOLET && s!=CYAN)return;
#endif
    // Decode the four stripes from framebuffer samples, independently of tile[].
    const UINTN start[4]={3*96+9,93*96+9,9*96+3,9*96+93};
    for(UINTN edge=0;edge<4;edge++) {
        UINTN code=0,stride=edge<2?6:6*96;
        for(UINTN k=0;k<6;k++) {
            UINTN a=start[edge]+2*k*stride;
            UINT32 w=*at(a)&0xffffff;
            assert((w==0||w==0xffffff) && w==((*at(a+stride)&0xffffff)^0xffffff));
            code=code*2+(w==0xffffff);
        }
#ifdef TEST_RETURN_TILE
        if(s==ORANGE){assert(code==0x30+rw.first/64);continue;}
#endif
        assert(code==(s==VIOLET?0x10+c.Arch.Daif/64:0x20+sample.PostDaif/64));
    }
}
static void step(enum Stage s,enum Fault f,UINTN k) {
    target=s;fault=f;fail_at=k;reads=writes=0;
}
static void init(enum Stage s) {
    step(s,NONE,0);
    c.Frame=frame;c.Region=region;
    c.Painted=valid=image=gop=TRUE;c.FinalMask=255;
    c.MapHash=OpdMapHash(c.Map.Rows,c.Map.Count);
    fake_sp=c.Allocation+B25_BYTES-128;
    for(UINTN i=0;i<9216;i++) {
        UINT32 w=tile[s-1][i];
        *at(i)=w|tag(i);
        c.Pattern[i]=pixel(w);
    }
    assert(raw_host(&c,c.Pattern,&c.FinalTileHash));
}
static void mark(BOOLEAN success,UINT64 stores) {
    UINT64 n=MAX_UINT64,old=c.FinalTileHash;
    assert(LadderMark(&c,target==CYAN,&n)==success && n==stores && writes==n);
    if(success) {
        assert(n==2124 && reads==4248 && c.FinalTileHash!=old);
        check(target);
    } else assert(c.FinalTileHash==old);
}
static void rewrite(BOOLEAN success,UINTN expected) {
    UINTN n=MAX_UINT64;
    assert(B27Rewrite(&frame,&region,DirectRead,DirectWrite,&c,&n)==success);
    assert(n==expected && writes==n);
    if(success) { assert(n==9216 && reads==3*n);check(ORANGE); }
}

static void paths(void) {
#ifdef TEST_RETURN_TILE
    rw.guard=0xf0f0f0f0a5a5a5a5ULL;
    for(UINTN pre=0;pre<16;pre++)for(UINTN raw=0;raw<16;raw++){
        UINTN post=15;
        RETURN_DAIF(&c)=raw*64;
        assert(rw.first==raw*64);
#else
    for(UINTN pre=0;pre<16;pre++)for(UINTN post=0;post<16;post++){
#endif
        samples(pre<<6,post<<6);
        init(VIOLET);
        check(GREEN);
        mark(TRUE,2124);
        step(CYAN,NONE,0);
        if((post&3)!=3) {
            mark(FALSE,0);
            assert(!reads);
            check(VIOLET);
            continue;
        }
        mark(TRUE,2124);
        step(ORANGE,NONE,0);
        rewrite(TRUE,9216);
#ifdef TEST_RETURN_TILE
        assert(sample.PreDaif==0x300 && sample.PostDaif==0x3c0 && rw.first==raw*64);
        assert(rw.guard==0xf0f0f0f0a5a5a5a5ULL);
#endif
        *at(0)^=1;
        UINT64 h;
        assert(!raw_host(&c,c.Check,&h));
    }
}
static void failures(enum Stage s) {
    // Complementary DAIF and phase bits mean every border word must change.
    samples(0,0x3c0);
    for(UINTN k=1;k<=2124;k++) {
        UINTN i=border[k-1];
        assert(tile[s-1][i]!=tile[s][i]);
        for(enum Fault f=STALE;f<=TAG;f++) {
            init(s);fail_at=k;fault=f;
            mark(FALSE,f==STALE?k-1:k);
            assert(reads==2*k-(f==STALE));
            Pixel old=pixel(tile[s-1][i]);
            assert(!memcmp(&old,&c.Pattern[i],sizeof(old)));
            if(f==DROP)assert(*at(i)==(tag(i)|tile[s-1][i]));
            if(f==TAG)assert((*at(i)&0xff000000U)==(tag(i)^0x01000000U));
        }
    }
    init(s);fault=LATE_GATE;mark(FALSE,2124);
    init(s);fault=LATE_INTERIOR;mark(FALSE,2124);
    init(s);c.Painted=FALSE;mark(FALSE,0);
    init(s);c.FinalMask=127;mark(FALSE,0);
    init(s);c.MapHash^=1;mark(FALSE,0);
    init(s);fake_sp++;mark(FALSE,0);
    init(s);fake_sp=c.Allocation+B25_DATA-16;mark(FALSE,0);
    init(s);image=FALSE;mark(FALSE,0);
    init(s);c.Region.Address+=4;mark(FALSE,0);
    init(s);c.Frame.Stride--;mark(FALSE,0);
    init(s);c.Frame.Bytes=frame.Height*frame.Stride*4-4;mark(FALSE,0);
    init(s);c.FinalTileHash^=1;mark(FALSE,0);
    init(s);*at(0)^=1;mark(FALSE,0);
    init(s);*at(6)^=1;c.Pattern[6].Blue^=1;
    assert(raw_host(&c,c.Pattern,&c.FinalTileHash));
    mark(FALSE,0);
    init(s);assert(!LadderMark(&c,s==CYAN,NULL) && !reads && !writes);
    if(s==VIOLET){init(s);gop=FALSE;mark(FALSE,0);}
    else {
        init(s);c.Arch.Daif^=0x40;mark(FALSE,0); // violet now claims different pre sample
        assert(!reads);c.Arch.Daif^=0x40;
    }
}
static void equal_words(void) {
    // Two shared DAIF bits leave 576 words identical. Losing one such write
    // cannot be distinguished by a framebuffer read, even with byte 4 checked.
    samples(0x300,0x3c0);
    UINTN same=0;
    for(UINTN k=1;k<=2124;k++) {
        UINTN i=border[k-1];
        BOOLEAN equal=tile[VIOLET][i]==tile[CYAN][i];
        init(CYAN);fail_at=k;fault=DROP;
        mark(equal,equal?2124:k);
        same+=equal;
    }
    assert(same==2*2*4*36);
}
static void reject(B22_FRAME f,B25_REGION r) {
    UINTN n=MAX_UINT64;
    assert(!B27Rewrite(&f,&r,DirectRead,DirectWrite,&c,&n));
    assert(!n && !reads && !writes);
}
static void final_failures(void) {
    init(ORANGE);
    B22_FRAME f=frame;
    B25_REGION r=region;
    r.X++;reject(f,r);
    r=region;r.Y--;reject(f,r);
    r=region;r.Address+=4;reject(f,r);
    r=region;r.Address=f.Tile;reject(f,r);
    r=region;f.Bytes=f.Height*f.Stride*4-4;reject(f,r);
    f=frame;f.Base=MAX_UINT64-f.Bytes+1;reject(f,r);
    f=frame;f.Base++;r.Address++;reject(f,r);
    r=region;f=frame;f.Bytes--;reject(f,r);
    f=frame;f.Stride=f.Width-1;reject(f,r);
    f=frame;f.Format=2;reject(f,r);
    f=frame;f.Height=95;reject(f,r);
    f=frame;f.Width=95;reject(f,r);
    assert(!B27Rewrite(&frame,&region,DirectRead,DirectWrite,&c,NULL));
    assert(!reads && !writes);
    sample.PostDaif^=0x100;rewrite(FALSE,0);sample.PostDaif^=0x100;
    // Every single stale RGB pixel, including the entire coded border, must
    // stop B27 during the read-only scan before its first write.
    for(UINTN i=0;i<9216;i++){
        step(ORANGE,NONE,0);*at(i)^=1;
        rewrite(FALSE,0);assert(reads==i+1);
        *at(i)^=1;
    }
    const UINTN positions[]={1,7,79,90,96,577,583,4609,8665,9216};
    for(UINTN i=0;i<sizeof(positions)/sizeof(*positions);i++) {
        UINTN k=positions[i];
        for(enum Fault f=STALE;f<=TAG;f++) {
            init(ORANGE);fail_at=k;fault=f;
            BOOLEAN equal=f==DROP && tile[CYAN][k-1]==tile[ORANGE][k-1];
            rewrite(equal,equal?9216:k-(f==STALE));
            if(!equal)assert(reads==9216+2*k-(f==STALE));
        }
    }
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
    paths();failures(VIOLET);failures(CYAN);equal_words();final_failures();
    for(UINTN i=0;i<9216;i++)*at(i)=guard;
    for(UINTN i=0;i<frame.Bytes/4+2;i++)assert(buffer[i]==guard);
    free(buffer);
#ifdef TEST_RETURN_TILE
    printf("HOST_OS_ENTRY %lux%lu worker_and_return_pairs=256 retained_DAIF=3c0 sides=4 "
#else
    printf("HOST_PHASE %lux%lu DAIF_pairs=256 complete=64 blocked=192 sides=4 "
#endif
           "border_faults=12744 extra_drops=2124 indistinguishable=576 B27_stale=9216\n",
           (unsigned long)frame.Width,(unsigned long)frame.Height);
}
int main(void) {
    UINTN n=0;
    sample.PreDaif=0x300; // first green sample is distinct from the final pre-exit input
    for(UINTN i=0;i<9216;i++) {
        UINTN x=i%96,y=i/96;
        BOOLEAN edge=((x/6==0 || x/6==15 || y/6==0 || y/6==15) && (x/6 || y/6));
        assert(LadderBorder(x,y)==edge);
        if(edge){assert(n<2124);border[n++]=i;}
        tile[GREEN][i]=OpdTilePixel(x,y,1,0x80000000,62500000,1,sample.PreDaif);
    }
    assert(n==2124);
    geometry(TRUE);geometry(FALSE);
}
