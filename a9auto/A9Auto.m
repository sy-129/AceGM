// A9Auto.m —— 狂野飙车9 氮气全自动锁定
//
// 不需要用户点任何按钮。装上、正常跑一局，它自己找氮气并锁住。
//
// 识别依据：氮气是 [0,1] 的归一化浮点数，喷气时急降、漂移时缓升；
// 速度(0~400)、转速(0~10000) 的量级完全不同，靠范围就能排除。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/vm_prot.h>
#import <math.h>
#import <unistd.h>
#import <pthread.h>
#import <stdlib.h>
#import <objc/runtime.h>

#ifndef VM_REGION_BASIC_INFO_64
#define VM_REGION_BASIC_INFO_64 9
#endif
#ifndef VM_REGION_BASIC_INFO_COUNT_64
#define VM_REGION_BASIC_INFO_COUNT_64 9
#endif

extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
extern kern_return_t mach_vm_region(vm_map_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t,
                                    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);

#define NLO        0.0f
#define NHI        1.05f      // 归一化氮气上限，留一点余量
#define MAXP       1200000
#define BUDGET     (1400ULL*1024*1024)
#define CHUNK      (2ULL*1024*1024)
#define SAMPLE_MS  100        // 采样间隔
#define DROP_MIN   0.25f      // 认定"喷气"的最小降幅
#define NEED_DROPS 2          // 见过几次下降才认账

typedef struct {
    uint64_t addr;
    float    last;
    float    peak;
    int      drops;           // 见过几次大幅下降
} Cand;

static Cand   *g_c=NULL;
static size_t  g_n=0, g_cap=0;
static volatile int g_run=1, g_armed=0, g_locked=0;
static float   g_hold=0.0f;

static void foreachRegion(void (^b)(uint64_t,uint64_t,int,int)) {
    mach_vm_address_t a=0;
    while(1){
        mach_vm_size_t sz=0; vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt=VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj=MACH_PORT_NULL;
        if(mach_vm_region(mach_task_self(),&a,&sz,VM_REGION_BASIC_INFO_64,(vm_region_info_t)&info,&cnt,&obj)!=KERN_SUCCESS||sz==0)break;
        b((uint64_t)a,(uint64_t)sz,info.protection,(info.shared!=0));
        a+=sz; if(a<(mach_vm_address_t)sz)break;
    }
}
static BOOL rdF(uint64_t a,float*o){
    mach_vm_size_t g=0;
    return mach_vm_read_overwrite(mach_task_self(),(mach_vm_address_t)a,4,(mach_vm_address_t)o,&g)==KERN_SUCCESS&&g==4;
}
static BOOL wrF(uint64_t a,float v){
    return mach_vm_write(mach_task_self(),(mach_vm_address_t)a,(vm_offset_t)&v,4)==KERN_SUCCESS;
}

// 抓归一化浮点池
static size_t buildPool(void){
    if(!g_c){ g_cap=MAXP; g_c=malloc(g_cap*sizeof(Cand)); if(!g_c){g_cap=0;return 0;} }
    g_n=0;
    __block uint64_t scanned=0; __block BOOL stop=NO;
    uint8_t*buf=malloc((size_t)CHUNK); if(!buf)return 0;
    foreachRegion(^(uint64_t base,uint64_t size,int prot,int sh){
        if(stop)return;
        if(!(prot&VM_PROT_READ)||!(prot&VM_PROT_WRITE)||sh)return;
        if(size>0x200000000ULL)return;
        for(uint64_t off=0;off<size;off+=CHUNK){
            if(stop)return;
            uint64_t n=size-off; if(n>CHUNK)n=CHUNK;
            mach_vm_size_t got=0;
            if(mach_vm_read_overwrite(mach_task_self(),(mach_vm_address_t)(base+off),(mach_vm_size_t)n,(mach_vm_address_t)buf,&got)!=KERN_SUCCESS||got<4)continue;
            scanned+=got;
            for(uint64_t i=0;i+4<=got;i+=4){
                float v; memcpy(&v,buf+i,4);
                if(!(v==v))continue;
                if(v>=NLO&&v<=NHI){
                    if(g_n>=g_cap){stop=YES;return;}
                    g_c[g_n].addr=base+off+i; g_c[g_n].last=v;
                    g_c[g_n].peak=v; g_c[g_n].drops=0; g_n++;
                }
            }
            if(scanned>=BUDGET){stop=YES;return;}
        }
    });
    free(buf);
    return g_n;
}

// 主循环：持续采样 → 找急降 → 锁峰值
static void*engine(void*arg){
    (void)arg;
    usleep(3000000);                 // 先等 3 秒让游戏进比赛
    buildPool();
    g_armed=1;

    while(g_run){
        for(size_t i=0;i<g_n;i++){
            float now;
            if(!rdF(g_c[i].addr,&now))continue;
            if(!(now>=NLO&&now<=NHI))continue;
            float prev=g_c[i].last;
            if(now>g_c[i].peak) g_c[i].peak=now;
            if(prev-now >= DROP_MIN) g_c[i].drops++;      // 大幅下降 = 喷气
            g_c[i].last=now;
        }
        // 找见过最多下降的那个，把它钉在峰值
        if(!g_locked){
            int best=-1, bestd=0;
            for(size_t i=0;i<g_n;i++){
                if(g_c[i].drops>=NEED_DROPS && g_c[i].drops>bestd){ bestd=g_c[i].drops; best=(int)i; }
            }
            if(best>=0 && g_c[best].peak>0.05f){
                g_hold=g_c[best].peak;
                g_locked=1;
                // 把候选收窄到"同峰值的这几个"，一起锁，提高命中
            }
        }
        if(g_locked){
            for(size_t i=0;i<g_n;i++){
                if(g_c[i].drops>=NEED_DROPS && fabsf(g_c[i].peak-g_hold)<0.02f)
                    wrF(g_c[i].addr, g_hold);
            }
        }
        usleep(SAMPLE_MS*1000);
    }
    return NULL;
}

// ---------------------------------------------------------------- 极简状态球
static UIWindow *gW; static UIButton *gB; static UILabel *gL;
static CGPoint gBP; static BOOL gBM=NO;
@interface AT : NSObject <UIGestureRecognizerDelegate> @end
@implementation AT
- (void)pan:(UIPanGestureRecognizer*)g{
    UIView*v=g.view;
    if(g.state==UIGestureRecognizerStateBegan||g.state==UIGestureRecognizerStateChanged){
        CGPoint d=[g translationInView:v.superview];
        v.center=CGPointMake(v.center.x+d.x,v.center.y+d.y);
        [g setTranslation:CGPointMake(0,0) inView:v.superview];
        gBP=v.center; gBM=YES;
    }
}
@end
static UIWindow*hostW(void){
    UIWindow*w=gW; if(w&&w.windowScene)return w;
    for(UIScene*sc in [UIApplication sharedApplication].connectedScenes){
        if(![sc isKindOfClass:[UIWindowScene class]])continue;
        for(UIWindow*x in ((UIWindowScene*)sc).windows) if(x.isKeyWindow){gW=x;return x;}
    }
    for(UIScene*sc in [UIApplication sharedApplication].connectedScenes){
        if(![sc isKindOfClass:[UIWindowScene class]])continue;
        NSArray*ws=((UIWindowScene*)sc).windows; if(ws.count){gW=ws.firstObject;return gW;}
    }
    return w;
}
static void attach(void){
    UIWindow*w=hostW(); if(!w)return;
    if(!gB){
        gB=[UIButton buttonWithType:UIButtonTypeCustom];
        gB.frame=CGRectMake(0,0,44,44); gB.layer.cornerRadius=22;
        gB.layer.borderWidth=1.5; gB.layer.borderColor=[UIColor whiteColor].CGColor;
        gB.backgroundColor=[UIColor colorWithRed:0.75 green:0.45 blue:0.1 alpha:0.85];
        [gB setTitle:@"气" forState:UIControlStateNormal];
        [gB setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        gB.titleLabel.font=[UIFont boldSystemFontOfSize:16];
        gB.userInteractionEnabled=YES;
        AT*t=[AT new];
        UIPanGestureRecognizer*pn=[[UIPanGestureRecognizer alloc]initWithTarget:t action:@selector(pan:)];
        pn.delegate=t; [gB addGestureRecognizer:pn];
        objc_setAssociatedObject(gB, "at", t, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if(!gB.superview){ [w addSubview:gB]; if(!gBM)gB.center=CGPointMake(w.bounds.size.width-40,w.bounds.size.height*0.30); }
    if(gBM) gB.center=gBP;
    [w bringSubviewToFront:gB];
    if(!gL){
        gL=[[UILabel alloc]initWithFrame:CGRectMake(0,0,120,16)];
        gL.font=[UIFont systemFontOfSize:9];
        gL.textColor=[UIColor whiteColor];
        gL.backgroundColor=[UIColor colorWithWhite:0 alpha:0.5];
        gL.textAlignment=NSTextAlignmentCenter;
        gL.layer.cornerRadius=4; gL.clipsToBounds=YES;
    }
    gL.center=CGPointMake(gB.center.x, gB.center.y-30);
    gL.text = g_locked ? [NSString stringWithFormat:@"已锁 %.2f", g_hold] : (g_armed ? @"搜索中" : @"待机");
    if(!gL.superview)[w addSubview:gL];
    [w bringSubviewToFront:gL];
}
__attribute__((constructor))
static void a9auto_init(void){
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a,PTHREAD_CREATE_DETACHED);
    pthread_create(&th,&a,engine,NULL); pthread_attr_destroy(&a);
    dispatch_async(dispatch_get_main_queue(),^{
        __block int tr=0;
        NSTimer*t=[NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer*tm){
            tr++; attach(); if(tr>480)[tm invalidate];
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
        NSTimer*hb=[NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer*tm){ attach(); }];
        [[NSRunLoop mainRunLoop] addTimer:hb forMode:NSRunLoopCommonModes];
    });
}
