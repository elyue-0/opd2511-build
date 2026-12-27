// Host only. Exact public source fragments are staged by test_input.py.
// There is no IOHIDDevice, I/O Kit substitute, live transport or delivery result.
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "packet.h"
#include "delivery.h"
#include "IcelandTouchBoard.h"
#include "IcelandTouchNoise.h"
#include "publish.inc"
#include "packet.inc"
#include "descriptor.inc"

static_assert(TOUCH_FINGERS == NVT_MAX_FINGERS && 1+TOUCH_FINGERS*6+1 == OPD_REPORT3_SIZE);
namespace edge { volatile uint32_t native_touch_hid_multi[3] = {}; }

struct Upstream {
#include "fields.inc"
    unsigned char bytes[OPD_REPORT3_SIZE] = {};

    // An in-memory snapshot runs only the original packet arithmetic.
    // No hardware reads, callbacks or report submission are exercised.
    void pack() {
        auto *self = this;
        unsigned before = native_touch_seq;
        unsigned count = native_touch_count;
        assert(!(before & 1) && count <= 10);
        int ids[10], xs[10], ys[10];
        for (unsigned i=0; i<count; ++i) {
            ids[i] = native_touch_ids[i];
            xs[i] = native_touch_xs[i];
            ys[i] = native_touch_ys[i];
        }
#include "pack.inc"
        memcpy(bytes, report, sizeof bytes);
        // Compute a hypothetical next state for comparison only, no I/O.
#include "remember.inc"
    }
};

static void descriptor() {
    unsigned bits=0, size=0, count=0, report=0, x=0, y=0, tips=0, valid=0;
    for (size_t i=0; i<sizeof touchDescriptor;) {
        unsigned tag=touchDescriptor[i++];
        unsigned len=tag&3u;
        assert(tag != 0xfe && len<=2 && i+len<=sizeof touchDescriptor);
        unsigned value=0;
        for (unsigned j=0; j<len; ++j)
            value |= unsigned(touchDescriptor[i++]) << (8*j);
        switch (tag) {
        case 0x75: size=value; break;
        case 0x95: count=value; break;
        case 0x85: report=value; break;
        case 0x81: assert(report==3); bits+=size*count; break;
        case 0x09:
            x += value==0x30; y += value==0x31;
            tips += value==0x42; valid += value==0x47;
            break;
        }
    }
    assert(bits == 8*(OPD_REPORT3_SIZE-1) && x==10 && y==10 && tips==10 && valid==10);
}

static void subsets() {
    // Endpoint coordinates make both scaling rules exact. Order the new list
    // in reverse so slot pairing cannot accidentally pass as ID pairing.
    unsigned pairs = 0;
    for (unsigned old=0; old<1024; ++old) {
        opd2511_report_state previous{};
        for (unsigned i=0; i<10; ++i) {
            if (!(old & (1u<<i))) continue;
            unsigned j=previous.count++;
            previous.id[j]=i+1;
            previous.logical[j]={uint16_t(i*331), uint16_t(30000-213*i)};
        }
        for (unsigned present=0; present<1024; ++present) {
            Upstream ref;
            for (unsigned i=0; i<previous.count; ++i) {
                ref.prevIds[i]=previous.id[i];
                ref.prevX[i]=previous.logical[i].x;
                ref.prevY[i]=previous.logical[i].y;
            }
            opd2511_frame frame{};
            frame.extent10={33920,24000};
            nvt_finger fingers[10]{};
            for (unsigned id=10; id>0; --id) {
                if (!(present & (1u<<(id-1)))) continue;
                unsigned j=frame.count++;
                frame.id[j]=id;
                frame.point10[j]={uint16_t((id&1)?33919:0),uint16_t((id&2)?23999:0)};
                fingers[j]={uint8_t(id),1,uint16_t(23999-frame.point10[j].y),frame.point10[j].x,0,0};
            }
            publishFingers(fingers,frame.count,1,0,nullptr,nullptr);
            ref.pack();
            opd2511_report_plan plan{};
            auto result=opd2511_report3(&previous,&frame,&plan);
            ++pairs;
            if (!(old|present)) {
                assert(result==OPD_REPORT_IDLE && !ref.bytes[0]);
                continue;
            }
            assert(result==OPD_REPORT_READY && !memcmp(plan.bytes,ref.bytes,sizeof ref.bytes));
            assert(plan.bytes[61]==__builtin_popcount(old|present));
            const auto &n=plan.after_delivery;
            assert(n.count==frame.count && ref.hasActiveSlots==(present!=0));
            for (unsigned i=0; i<10; ++i) {
                if (i<n.count) {
                    assert(n.id[i]==ref.prevIds[i]);
                    assert(n.logical[i].x==ref.prevX[i] && n.logical[i].y==ref.prevY[i]);
                } else {
                    assert(!n.id[i] && !n.logical[i].x && !n.logical[i].y && ref.prevIds[i]==-1);
                }
            }
        }
    }
    assert(pairs==1048576);
    printf("%u mask pairs, original publication and 62-byte Report 3 packing agree at endpoints\n",pairs);
}

static opd2511_touch calibrated(unsigned angle) {
    opd2511_touch s{};
    opd2511_xy anchors[OPD_ANCHORS];
    for (unsigned i=0; i<OPD_ANCHORS; ++i) {
        const auto &p=opd2511_targets[i];
        anchors[i]={uint16_t(23999-p.y*10),uint16_t(p.x*10)};
    }
    assert(opd2511_calibrate(&s,anchors,0,angle));
    return s;
}

static unsigned le16(const uint8_t *bytes) {
    return unsigned(bytes[0]) | (unsigned(bytes[1])<<8);
}

static void scales() {
    auto session=calibrated(0);
    opd2511_report_state empty{};
    unsigned count=0;
    for (unsigned axis=0; axis<2; ++axis) {
        unsigned extent=axis ? 24000 : 33920;
        unsigned maxOld=0, maxNew=0, oldPixelErrors=0, newPixelErrors=0, changed=0;
        unsigned prev=0;
        for (unsigned raw=0; raw<extent; ++raw) {
            nvt_finger f{1,1,uint16_t(axis ? 23999-raw : 0),uint16_t(axis ? 0 : raw),0,0};
            opd2511_frame mapped;
            assert(opd2511_map_contacts(&session,0,&f,1,&mapped));
            assert((axis ? mapped.point10[0].y : mapped.point10[0].x)==raw);
            opd2511_report_plan result;
            assert(opd2511_report3(&empty,&mapped,&result)==OPD_REPORT_READY);
            publishFingers(&f,1,1,0,nullptr,nullptr);
            Upstream upstream; upstream.pack();
            unsigned a=le16(upstream.bytes+3+2*axis), b=le16(result.bytes+3+2*axis);
            assert(b == unsigned((double(raw)*32767/(extent-1))+.5));
            assert(b>=prev && b<=32767 && a<=b);
            if (raw==0 || raw==extent-1)
                assert(a==b && b==(raw ? 32767u : 0u));
            prev=b;
            auto inverse = [&](unsigned hid){ return (hid*(extent-1)+16383u)/32767; };
            auto error = [&](unsigned v){ return v<raw ? raw-v : v-raw; };
            maxOld=std::max(maxOld,error(inverse(a)));
            maxNew=std::max(maxNew,error(inverse(b)));
            oldPixelErrors+=inverse(a)/10!=raw/10;
            newPixelErrors+=inverse(b)/10!=raw/10;
            changed+=a!=b;
            ++count;
        }
        assert(maxNew<=1 && maxNew<maxOld && newPixelErrors<=oldPixelErrors);
        printf("axis %u extent %u, raw inverse max %u -> %u, pixel-bin differences %u -> %u, changed %u\n",
               axis,extent,maxOld,maxNew,oldPixelErrors,newPixelErrors,changed);
    }
    printf("%u raw axis samples, mathematical inverse only\n",count);
}

static bool pace(const nvt_finger *fingers, unsigned cnt, uint64_t nowUs) {
    const unsigned prevCount=1,lastPubCnt=1;
    const uint16_t lastPubX[]={100},lastPubY[]={100};
    const uint8_t lastPubId[]={1};
    const uint64_t lastPubUs=0,moveMinUs=8u*1000-500;
#include "pacing.inc"
    return shouldPub;
}

static void worker() {
    Packet p;
    for (unsigned i=0;i<10;++i) p.set(i,i+1,1,100+i,100);
    nvt_finger f[10];
    assert(read_packet(p,f)==10);
    iceland_tnoise s;
    iceland_tnoise_reset(&s);
    iceland_tnoise_pt pts[10];
    for (unsigned i=0;i<10;++i) pts[i]={f[i].id,f[i].x,f[i].y};
    assert(iceland_tnoise_frame(&s,0,pts,6)==ICELAND_TNOISE_PASS);
    assert(iceland_tnoise_frame(&s,1,pts,7)==ICELAND_TNOISE_LIFT);
    assert(iceland_tnoise_frame(&s,2,pts,10)==ICELAND_TNOISE_DROP);
    assert(iceland_tnoise_frame(&s,121,pts,1)==ICELAND_TNOISE_DROP);
    assert(iceland_tnoise_frame(&s,122,pts,1)==ICELAND_TNOISE_PASS);
    pts[0].x+=5500;
    assert(iceland_tnoise_frame(&s,123,pts,1)==ICELAND_TNOISE_DROP);
    assert(iceland_tnoise_frame(&s,124,pts,1)==ICELAND_TNOISE_DROP);
    assert(iceland_tnoise_frame(&s,125,pts,1)==ICELAND_TNOISE_PASS);
    assert(!pace(f,1,10000));
    f[0].x=102; assert(!pace(f,1,10000));
    f[0].x=103; assert(!pace(f,1,7499) && pace(f,1,7500));
    f[0].x=100; f[0].id=2;
    assert(!pace(f,1,4000) && pace(f,1,7500));
    f[0].id=1;
    assert(pace(f,0,1) && pace(f,2,1));
    puts("original worker fragments: flood >=7, cooldown 120ms, same-count ID change gated to 7500us");
}

static void packet_checks() {
    unsigned tested=0;
    nvt_finger f[10];
    opd2511_packet_notes notes{};
    for (unsigned slot=0; slot<10; ++slot) {
        for (unsigned code=0; code<256; ++code) {
            unsigned id=code>>3,st=code&7u;
            Packet p;
            p.set(slot,id,st,23999,33919);
            unsigned cnt=read_packet(p,f);
            bool valid=id && id<=10;
            unsigned mask=valid ? 1u<<(id-1) : 0;
            assert(opd2511_inspect_packet(0,p.data,sizeof p.data,f,cnt,&notes));
            assert(cnt==unsigned(valid && (st==1 || st==2)));
            assert(notes.active_ids==(cnt ? mask : 0));
            assert(notes.up_ids==(st==3 ? mask : 0));
            assert(notes.palm_ids==(st==5 ? mask : 0));
            assert(notes.hover_ids==(st==6 ? mask : 0));
            assert(notes.all_zero_slots==(1023u^(1u<<slot)));
            assert(notes.other_slots==((!valid || st==0 || st==4 || st==7) ? 1u<<slot : 0));
            assert(!notes.repeated_ids && !notes.bad_active_xy);
            ++tested;
        }
    }
    Packet p;
    p.set(1,2,1,24000,33919);
    p.set(5,2,2,23999,33920);
    p.set(8,10,5,10,20);
    const unsigned cnt=read_packet(p,f);
    assert(cnt==2 && opd2511_inspect_packet(0,p.data,sizeof p.data,f,cnt,&notes));
    assert(notes.bad_active_xy==2 && notes.repeated_ids==2 && notes.palm_ids==512);
    auto invalid=[&](int rc,size_t len,const nvt_finger *decoded,unsigned n){
        auto before=notes;
        assert(!opd2511_inspect_packet(rc,p.data,len,decoded,n,&notes));
        assert(!memcmp(&before,&notes,sizeof notes));
    };
    invalid(NVT_ERR_BUS,65,f,cnt);
    invalid(0,64,f,cnt);
    invalid(0,66,f,cnt);
    invalid(0,65,nullptr,cnt);
    invalid(0,65,f,cnt-1);
    invalid(0,65,f,cnt+1);
    f[1].x^=1;
    invalid(0,65,f,cnt);
    printf("%u original reader slot/header combinations, ignored states and invalid inputs\n",tested);
}

static void boundaries() {
    for (unsigned angle : {0u,90u,180u,270u}) {
        Packet p; p.set(3,9,1,23999,0);
        nvt_finger f[10];
        auto state=calibrated(angle);
        opd2511_frame frame;
        unsigned n=read_packet(p,f);
        assert(n==1 && opd2511_map_contacts(&state,0,f,n,&frame));
        opd2511_report_state prior{};
        opd2511_report_plan output{};
        assert(opd2511_report3(&prior,&frame,&output)==OPD_REPORT_READY);
        assert(output.bytes[1]==3 && output.bytes[2]==9 && output.bytes[61]==1);
        assert(le16(output.bytes+3)==((angle==90 || angle==180) ? 32767u : 0u));
        assert(le16(output.bytes+5)==(angle>=180 ? 32767u : 0u));
        auto invalid=[&](opd2511_report_state old, opd2511_frame bad){
            auto before=output;
            assert(opd2511_report3(&old,&bad,&output)==OPD_REPORT_INVALID);
            assert(!memcmp(output.bytes,before.bytes,sizeof output.bytes));
            assert(!memcmp(output.after_delivery.id,before.after_delivery.id,10));
        };
        auto active=output.after_delivery;
        auto bad=frame;
        bad.point10[0].x=bad.extent10.x; invalid(prior,bad);
        bad=frame; bad.extent10.y=1; invalid(prior,bad);
        bad=frame; bad.count=2; bad.id[1]=9; invalid(prior,bad);
        bad=frame; bad.id[0]=0; invalid(prior,bad);
        bad=frame; bad.id[0]=11; invalid(prior,bad);
        bad=frame; bad.count=11; invalid(prior,bad);
        bad=frame; bad.degrees=1; invalid(prior,bad);
        auto incorrect=active;
        incorrect.degrees=(angle+180)%360; invalid(incorrect,frame);
        incorrect=active; incorrect.logical[0].x=32768; invalid(incorrect,frame);
        incorrect=active; incorrect.count=2; incorrect.id[1]=9; invalid(incorrect,frame);
        assert(opd2511_observe_rotation(&state,(angle+90)%360));
        assert(!opd2511_map_contacts(&state,NVT_ERR_BUS,nullptr,0,&frame));
        assert(state.held && frame.count==1 && frame.degrees==angle);
        auto retry=output;
        assert(opd2511_report3(&prior,&frame,&retry)==OPD_REPORT_READY);
        assert(!memcmp(retry.bytes,output.bytes,OPD_REPORT3_SIZE) && !prior.count);
        p.set(3,9,3,0,0);
        assert(read_packet(p,f)==0);
        assert(opd2511_map_contacts(&state,0,f,0,&frame));
        assert(opd2511_report3(&active,&frame,&output)==OPD_REPORT_READY);
        assert(output.bytes[1]==2 && output.bytes[2]==9 && output.bytes[61]==1);
        assert(!memcmp(output.bytes+3,retry.bytes+3,4) && !output.after_delivery.count);
        assert(opd2511_report3(&output.after_delivery,&frame,&retry)==OPD_REPORT_IDLE);
        p.set(3,2,1,23999,0);
        n=read_packet(p,f);
        assert(opd2511_map_contacts(&state,0,f,n,&frame));
        assert(frame.degrees==(angle+90)%360);
        assert(opd2511_report3(&output.after_delivery,&frame,&retry)==OPD_REPORT_READY);
    }
    puts("4 rotations through original packet reader, retry, explicit lift, relatch and invalid states");
}

// Deterministic synthetic fixtures only. Export the descriptor generated by
// the pinned C++ source and both producers' reports to an independent reader.
static void delivery_checks() {
    nvt_finger f{5,1,23999,33919,0,0};
    assert(opd2511_stage(nullptr,0,&f,1)==OPD_REPORT_INVALID);
    assert(!opd2511_resolve(nullptr,1,OPD_RECEIPT_DELIVERED) && !opd2511_retry(nullptr,1));
    for (unsigned angle: {0u,90u,180u,270u}) {
        opd2511_delivery s{};
        assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_INVALID && !s.ticket);
        s.mapping=calibrated(angle);
        auto observe=[&](unsigned degrees){ assert(opd2511_observe_rotation(&s.mapping,degrees%360)); };
        auto confirm=[&](){
            assert(s.phase==OPD_DELIVERY_WAITING && s.ticket);
            assert(opd2511_resolve(&s,s.ticket,OPD_RECEIPT_DELIVERED));
            assert(!opd2511_resolve(&s,s.ticket,OPD_RECEIPT_DELIVERED));
            assert(!opd2511_retry(&s,s.ticket) && s.phase==OPD_DELIVERY_FREE);
        };
        auto reject_and_retry=[&](){
            const auto ticket=s.ticket;
            const auto saved=s.plan;
            const auto held=s.mapping.held;
            assert(!opd2511_resolve(&s,ticket,OPD_RECEIPT_UNKNOWN));
            assert(!opd2511_resolve(&s,ticket+1,OPD_RECEIPT_DELIVERED));
            assert(!opd2511_retry(&s,ticket));
            assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_BUSY);
            assert(opd2511_stage(&s,0,nullptr,0)==OPD_REPORT_BUSY);
            assert(opd2511_resolve(&s,ticket,OPD_RECEIPT_NOT_SENT));
            assert(!opd2511_resolve(&s,ticket,OPD_RECEIPT_DELIVERED));
            assert(!opd2511_resolve(&s,ticket,OPD_RECEIPT_NOT_SENT));
            assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_BUSY);
            assert(!opd2511_retry(&s,ticket-1));
            assert(opd2511_retry(&s,ticket) && s.ticket==ticket+1);
            assert(!opd2511_resolve(&s,ticket,OPD_RECEIPT_DELIVERED));
            assert(!opd2511_resolve(&s,ticket,OPD_RECEIPT_NOT_SENT));
            assert(s.phase==OPD_DELIVERY_WAITING && s.mapping.held==held);
            assert(!memcmp(s.plan.bytes,saved.bytes,OPD_REPORT3_SIZE));
        };
        assert(opd2511_stage(&s,0,nullptr,0)==OPD_REPORT_IDLE && !s.ticket);
        assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_READY && s.ticket==1);
        assert(!s.delivered.count && s.plan.after_delivery.degrees==angle);
        observe(angle+90);
        reject_and_retry();
        assert(!s.delivered.count);
        confirm();
        assert(s.delivered.count==1 && s.delivered.degrees==angle && s.delivered.id[0]==f.id);
        const auto old=s.delivered.logical[0];
        assert(opd2511_stage(&s,NVT_ERR_BUS,nullptr,0)==OPD_REPORT_INVALID);
        nvt_finger duplicate[]={f,f};
        assert(opd2511_stage(&s,0,duplicate,2)==OPD_REPORT_INVALID);
        assert(s.mapping.held && s.ticket==2 && s.phase==OPD_DELIVERY_FREE);
        nvt_finger moved=f;
        moved.x=100;
        assert(opd2511_stage(&s,0,&moved,1)==OPD_REPORT_READY);
        assert(s.plan.after_delivery.degrees==angle);
        reject_and_retry();
        assert(s.delivered.logical[0].x==old.x && s.delivered.logical[0].y==old.y);
        confirm();
        const auto last=s.delivered.logical[0];
        assert(last.x!=old.x || last.y!=old.y);
        assert(opd2511_stage(&s,0,nullptr,0)==OPD_REPORT_READY);
        assert(s.plan.bytes[1]==2 && s.plan.bytes[2]==f.id && s.plan.bytes[61]==1);
        assert(le16(s.plan.bytes+3)==last.x && le16(s.plan.bytes+5)==last.y);
        observe(angle+180);
        reject_and_retry();
        observe(angle+270);
        reject_and_retry();
        assert(!s.mapping.held && s.delivered.count==1 && s.delivered.degrees==angle);
        confirm();
        assert(!s.delivered.count && opd2511_stage(&s,0,nullptr,0)==OPD_REPORT_IDLE);
        assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_READY);
        confirm();
        assert(s.delivered.degrees==(angle+270)%360 && s.ticket==8);
    }
    for (bool retry: {false,true}) {
        opd2511_delivery s{};
        s.mapping=calibrated(0);
        s.ticket=UINT64_MAX-1;
        assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_READY && s.ticket==UINT64_MAX);
        if (retry) {
            assert(opd2511_resolve(&s,s.ticket,OPD_RECEIPT_NOT_SENT));
            assert(!opd2511_retry(&s,s.ticket) && !s.delivered.count);
        } else {
            assert(opd2511_resolve(&s,s.ticket,OPD_RECEIPT_DELIVERED));
            assert(opd2511_stage(&s,0,nullptr,0)==OPD_REPORT_INVALID && s.delivered.count==1);
        }
        assert(s.ticket==UINT64_MAX && s.phase==OPD_DELIVERY_FAULT);
        assert(!opd2511_resolve(&s,0,OPD_RECEIPT_DELIVERED));
        assert(opd2511_stage(&s,0,&f,1)==OPD_REPORT_INVALID);
    }
    puts("4 orientations, 32 attempts, stale and uncertain receipts, retry, lift and ticket exhaustion");
}

static void hex_line(const uint8_t *p, size_t size) {
    for (size_t i=0; i<size; ++i)
        printf("%02x", unsigned(p[i]));
}

static void trace() {
    hex_line(touchDescriptor, sizeof touchDescriptor);
    putchar('\n');
    opd2511_delivery stream{};
    stream.mapping=calibrated(0);
    const auto &previous=stream.delivered;
    Upstream ref;
    unsigned requested, count;
    int fields;
    while ((fields=scanf("%u%u", &requested, &count))!=EOF) {
        assert(fields==2 && count<=10 && opd2511_observe_rotation(&stream.mapping, requested));
        Packet packet;
        for (unsigned i=0; i<count; ++i) {
            unsigned id, x, y;
            assert(scanf("%u%u%u", &id, &x, &y)==3);
            assert(id>=1 && id<=10 && x<24000 && y<33920);
            bool held=false;
            for (unsigned j=0; j<previous.count; ++j)
                held |= previous.id[j]==id;
            packet.set(i,id,held ? 2 : 1,x,y);
        }
        nvt_finger fingers[10]{};
        unsigned n=read_packet(packet,fingers);
        opd2511_packet_notes notes{};
        assert(n==count && opd2511_inspect_packet(0,packet.data,sizeof packet.data,fingers,n,&notes));
        assert(!notes.repeated_ids && !notes.bad_active_xy && !notes.other_slots);
        const auto result=opd2511_stage(&stream,0,fingers,n);
        assert(result==OPD_REPORT_READY || result==OPD_REPORT_IDLE);
        const auto &frame=stream.mapped;
        // The two APIs use different reference axes. The synthetic anchor
        // configuration here maps native portrait to landscape via mode 1.
        const unsigned modes[]={1,0,3,2};
        publishFingers(fingers,n,modes[frame.degrees/90],0,nullptr,nullptr);
        memset(ref.bytes,0,sizeof ref.bytes);
        ref.pack();
        const auto &output=stream.plan;
        if (result==OPD_REPORT_IDLE) {
            assert(!ref.bytes[0] && !count && !previous.count);
            puts("-");
            continue;
        }
        assert(result==OPD_REPORT_READY && ref.bytes[0]==3);
        printf("%u ",frame.degrees);
        hex_line(ref.bytes,sizeof ref.bytes);
        putchar(' ');
        hex_line(output.bytes,sizeof output.bytes);
        putchar('\n');
        // Advance the synthetic trace as if acknowledged. No transport is open.
        assert(opd2511_resolve(&stream,stream.ticket,OPD_RECEIPT_DELIVERED));
    }
    assert(feof(stdin));
}

int main(int argc, char **argv) {
    if (argc==2 && !strcmp(argv[1],"--synthetic-trace")) {
        trace();
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"--delivery")) {
        delivery_checks();
        return 0;
    }
    assert(argc==1);
    descriptor();
    packet_checks();
    boundaries();
    subsets();
    scales();
    worker();
}
