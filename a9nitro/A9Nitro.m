// A9Nitro.m —— 狂野飙车9 氮气定位与锁定
//
// 两步：先扫出「加速时会下降的浮点值」，再把它锁死。
// 只对本地渲染/本地模拟生效；多人对局的服务端校验不归这里管。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/vm_prot.h>
#import <math.h>
#import <unistd.h>
#import <pthread.h>
#import <stdlib.h>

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

#define FLO        0.0f
#define FHI        100.0f
#define MAX_POOL   1500000
#define BUDGET     (1536ULL*1024*1024)
#define CHUNK      (2ULL*1024*1024)

typedef struct { uint64_t addr; float val; } FH;
static FH     *g_pool=NULL; static size_t g_n=0, g_cap=0;
static int     g_locked=0, g_round=0;
static BOOL    g_freezing=NO;
static float   g_freezeval=0.0f;
static volatile int g_stop=0;

static void foreachRegion(void (^b)(uint64_t,uint64_t,int,int)) {
    mach_vm_address_t a=0;
    while(1){
        mach_vm_size_t sz=0; vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt=VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj=MACH_PORT_NULL;
        kern_return_t kr=mach_vm_region(mach_task_self(),&a,&sz,VM_REGION_BASIC_INFO_64,(vm_region_info_t)&info,&cnt,&obj);
        if(kr!=KERN_SUCCESS||sz==0)break;
        b((uint64_t)a,(uint64_t)sz,info.protection,(info.shared!=0));
        a+=sz; if(a<(mach_vm_address_t)sz)break;
    }
}
static BOOL rdF(uint64_t a,float*o){
    mach_vm_size_t got=0;
    return mach_vm_read_overwrite(mach_task_self(),(mach_vm_address_t)a,4,(mach_vm_address_t)o,&got)==KERN_SUCCESS&&got==4;
}
static BOOL wrF(uint64_t a,float v){
    return mach_vm_write(mach_task_self(),(mach_vm_address_t)a,(vm_offset_t)&v,4)==KERN_SUCCESS;
}

static size_t collect(uint64_t*sc){
    if(!g_pool){ g_cap=MAX_POOL; g_pool=malloc(g_cap*sizeof(FH)); if(!g_pool){g_cap=0;return 0;} }
    g_n=0; __block uint64_t scanned=0; __block BOOL stop=NO;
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
                if(!(v==v))continue;                    // 排除 NaN
                if(v>=FLO&&v<=FHI){
                    if(g_n>=g_cap){stop=YES;return;}
                    g_pool[g_n].addr=base+off+i; g_pool[g_n].val=v; g_n++;
                }
            }
            if(scanned>=BUDGET){stop=YES;return;}
        }
    });
    free(buf); if(sc) *sc=scanned; return g_n;
}
static size_t filterDown(void){
    size_t w=0;
    for(size_t i=0;i<g_n;i++){
        float now;
        if(!rdF(g_pool[i].addr,&now))continue;
        float old=g_pool[i].val;
        if(now<old-0.001f && now>=FLO && now<=FHI){ g_pool[w].addr=g_pool[i].addr; g_pool[w].val=now; w++; }
    }
    g_n=w; return w;
}

// ------------------------------------------------------------ 冻结线程
static void*freezeLoop(void*arg){
    (void)arg;
    while(!g_stop){
        if(g_freezing){
            for(size_t i=0;i<g_n;i++) wrF(g_pool[i].addr, g_freezeval);
        }
        usleep(50000);   // 50ms
    }
    return NULL;
}

// ------------------------------------------------------------ UI
@interface NP : UIView
@property(nonatomic,strong) UIButton *b1,*b2,*bFree,*bStop,*bExp;
@property(nonatomic,strong) UILabel *st;
@property(nonatomic,strong) UITextView *out;
@end
@implementation NP
- (UIButton*)btn:(NSString*)t y:(CGFloat)y c:(UIColor*)c {
    UIButton*b=[UIButton buttonWithType:UIButtonTypeSystem];
    b.frame=CGRectMake(14,y,292,40); [b setTitle:t forState:UIControlStateNormal];
    b.backgroundColor=c; b.layer.cornerRadius=9;
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font=[UIFont boldSystemFontOfSize:14]; return b;
}
- (instancetype)initWithFrame:(CGRect)f{
    if((self=[super initWithFrame:f])){
        self.backgroundColor=[UIColor colorWithWhite:0.08 alpha:0.97];
        self.layer.cornerRadius=16; self.layer.borderWidth=1;
        self.layer.borderColor=[UIColor colorWithRed:1 green:0.55 blue:0.15 alpha:0.9].CGColor;
        UILabel*t=[[UILabel alloc]initWithFrame:CGRectMake(14,10,240,24)];
        t.text=@"氮气定位"; t.textColor=[UIColor colorWithRed:1 green:0.65 blue:0.3 alpha:1];
        t.font=[UIFont boldSystemFontOfSize:17]; [self addSubview:t];
        self.b1=[self btn:@"① 抓浮点池" y:44 c:[UIColor colorWithRed:0.85 green:0.45 blue:0.1 alpha:1]];
        [self.b1 addTarget:self action:@selector(a1) forControlEvents:UIControlEventTouchUpInside]; [self addSubview:self.b1];
        self.b2=[self btn:@"② 加速掉气后筛" y:90 c:[UIColor colorWithRed:0.2 green:0.62 blue:0.42 alpha:1]];
        [self.b2 addTarget:self action:@selector(a2) forControlEvents:UIControlEventTouchUpInside]; [self addSubview:self.b2];
        self.bFree=[self btn:@"③ 锁定（无限氮气）" y:136 c:[UIColor colorWithRed:0.7 green:0.2 blue:0.25 alpha:1]];
        [self.bFree addTarget:self action:@selector(aFree) forControlEvents:UIControlEventTouchUpInside]; [self addSubview:self.bFree];
        self.bStop=[self btn:@"停止锁定" y:182 c:[UIColor colorWithWhite:0.3 alpha:1]];
        [self.bStop addTarget:self action:@selector(aStop) forControlEvents:UIControlEventTouchUpInside]; [self addSubview:self.bStop];
        self.st=[[UILabel alloc]initWithFrame:CGRectMake(14,228,292,36)];
        self.st.text=@"抓池 → 加速掉气 → 筛 → 锁定"; self.st.textColor=[UIColor colorWithWhite:0.7 alpha:1];
        self.st.font=[UIFont systemFontOfSize:11]; self.st.numberOfLines=2; [self addSubview:self.st];
        self.out=[[UITextView alloc]initWithFrame:CGRectMake(14,268,292,120)];
        self.out.editable=NO; self.out.backgroundColor=[UIColor colorWithWhite:0.14 alpha:1];
        self.out.textColor=[UIColor colorWithWhite:0.85 alpha:1];
        self.out.font=[UIFont fontWithName:@"Menlo" size:10]; self.out.layer.cornerRadius=8;
        [self addSubview:self.out];
    }
    return self;
}
- (void)say:(NSString*)s{ dispatch_async(dispatch_get_main_queue(),^{ self.st.text=s; }); }
- (void)a1{
    [self say:@"抓浮点池中…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        uint64_t sc=0; size_t n=collect(&sc); g_locked=1; g_round=0;
        dispatch_async(dispatch_get_main_queue(),^{
            self.out.text=[NSString stringWithFormat:@"扫 %.0f MB\n候选 %zu 个\n\n现在去加速，让氮气掉下去",sc/1048576.0,n];
            self.st.text=[NSString stringWithFormat:@"池 %zu 个，去加速",n];
        });
    });
}
- (void)a2{
    if(!g_locked||!g_pool){[self say:@"先抓池"];return;}
    [self say:@"筛选中…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        size_t n=filterDown(); g_round++;
        dispatch_async(dispatch_get_main_queue(),^{
            NSMutableString*s=[NSMutableString string];
            [s appendFormat:@"筛后 %zu 个\n\n",n];
            size_t lim=n<20?n:20;
            for(size_t i=0;i<lim;i++) [s appendFormat:@"0x%llx = %.4f\n",g_pool[i].addr,g_pool[i].val];
            if(n==0) [s appendString:@"\n一个没剩：氮气没掉，或不是 float"];
            self.out.text=s;
            self.st.text=[NSString stringWithFormat:@"剩 %zu 个",n];
        });
    });
}
- (void)aFree{
    if(!g_n){[self say:@"没有候选，先抓池和筛"];return;}
    float v=g_pool[0].val>0.001f?g_pool[0].val:1.0f;
    g_freezeval=v; g_freezing=YES;
    static BOOL started=NO;
    if(!started){
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a,PTHREAD_CREATE_DETACHED);
        pthread_create(&th,&a,freezeLoop,NULL); pthread_attr_destroy(&a);
        started=YES;
    }
    self.st.text=[NSString stringWithFormat:@"锁定 %zu 个为 %.4f",g_n,g_freezeval];
}
- (void)aStop{ g_freezing=NO; self.st.text=@"已停止锁定"; }
@end

// ------------------------------------------------------------ 球
static UIWindow*gW; static UIButton*gB; static NP*gP;
static CGPoint gBP; static BOOL gBM=NO; static CGPoint gPP; static BOOL gPM=NO;
static void tog(void);
@interface TP : NSObject <UIGestureRecognizerDelegate> @end
static void clamp(UIView*v){
    UIView*s=v.superview; if(!s)return; CGRect b=s.bounds; CGPoint c=v.center;
    CGFloat hw=v.bounds.size.width/2, hh=v.bounds.size.height/2;
    if(c.x<hw)c.x=hw; if(c.y<hh+44)c.y=hh+44;
    if(c.x>b.size.width-hw)c.x=b.size.width-hw;
    if(c.y>b.size.height-hh-20)c.y=b.size.height-hh-20; v.center=c;
}
@implementation TP
- (void)tap:(id)s{ tog(); }
- (void)panB:(UIPanGestureRecognizer*)g{
    UIView*v=g.view;
    if(g.state==UIGestureRecognizerStateBegan||g.state==UIGestureRecognizerStateChanged){
        CGPoint d=[g translationInView:v.superview];
        v.center=CGPointMake(v.center.x+d.x,v.center.y+d.y);
        [g setTranslation:CGPointMake(0,0) inView:v.superview];
        clamp(v); gBP=v.center; gBM=YES;
    }
}
- (void)panP:(UIPanGestureRecognizer*)g{
    UIView*v=g.view;
    if(g.state==UIGestureRecognizerStateEnded||g.state==UIGestureRecognizerStateCancelled){ gPP=v.center; gPM=YES; return; }
    if(g.state!=UIGestureRecognizerStateBegan&&g.state!=UIGestureRecognizerStateChanged)return;
    CGPoint d=[g translationInView:v.superview];
    CGRect f=v.frame; f.origin.x+=d.x; f.origin.y+=d.y; v.frame=f;
    [g setTranslation:CGPointMake(0,0) inView:v.superview];
    clamp(v); gPP=v.center; gPM=YES;
}
- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer*)g{
    if(![g isKindOfClass:[UIPanGestureRecognizer class]])return YES;
    if(g.view==gP) return [g locationInView:g.view].y<=36;
    return YES;
}
@end
static TP*T(void){ static TP*t; if(!t)t=[TP new]; return t; }
static void buildB(void){
    if(gB)return;
    TP*t=T();
    gB=[UIButton buttonWithType:UIButtonTypeCustom];
    gB.frame=CGRectMake(0,0,52,52); gB.layer.cornerRadius=26;
    gB.layer.borderWidth=2; gB.layer.borderColor=[UIColor whiteColor].CGColor;
    gB.backgroundColor=[UIColor colorWithRed:0.9 green:0.5 blue:0.1 alpha:1];
    [gB setTitle:@"气" forState:UIControlStateNormal];
    [gB setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    gB.titleLabel.font=[UIFont boldSystemFontOfSize:20];
    [gB addTarget:t action:@selector(tap:) forControlEvents:UIControlEventTouchUpInside];
    UIPanGestureRecognizer*pn=[[UIPanGestureRecognizer alloc]initWithTarget:t action:@selector(panB:)];
    pn.delegate=t; [gB addGestureRecognizer:pn];
}
static void tog(void){ if(!gP)return; gP.hidden=!gP.hidden; if(!gP.hidden)[gP.superview bringSubviewToFront:gP]; }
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
    if(!gB)buildB();
    if(!gB.superview){ [w addSubview:gB]; if(!gBM)gB.center=CGPointMake(w.bounds.size.width-44,w.bounds.size.height*0.52); }
    if(gBM){ CGPoint c=gB.center; if(fabs(c.x-gBP.x)>0.5||fabs(c.y-gBP.y)>0.5)gB.center=gBP; } else gBP=gB.center;
    [w bringSubviewToFront:gB];
    if(!gP){
        gP=[[NP alloc]initWithFrame:CGRectMake(0,0,320,400)];
        gP.center=gPM?gPP:CGPointMake(w.bounds.size.width/2,w.bounds.size.height/2);
        gP.hidden=YES;
        TP*t=T(); UIPanGestureRecognizer*pn=[[UIPanGestureRecognizer alloc]initWithTarget:t action:@selector(panP:)];
        pn.delegate=t; [gP addGestureRecognizer:pn];
    }
    if(gPM)gP.center=gPP;
    if(!gP.superview)[w addSubview:gP];
    if(!gP.hidden)[w bringSubviewToFront:gP];
}
__attribute__((constructor))
static void a9n_init(void){
    dispatch_async(dispatch_get_main_queue(),^{
        __block int tr=0;
        NSTimer*t=[NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer*tm){
            tr++; attach(); if(gB&&gB.superview)[tm invalidate]; if(tr>240)[tm invalidate];
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
        NSTimer*hb=[NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer*tm){ attach(); }];
        [[NSRunLoop mainRunLoop] addTimer:hb forMode:NSRunLoopCommonModes];
    });
}
