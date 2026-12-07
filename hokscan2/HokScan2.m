// HokScan2.m —— 血量的自动定位器（不需要输入数值）
//
// 思路：把内存里所有「可能是血量」的 int32 全部抓进候选池，
// 然后靠「掉血时值变小」这个事件把候选池筛干净。
// 用户只需要点按钮、掉血，不用知道任何数字。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/vm_prot.h>
#import <mach-o/dyld.h>
#import <math.h>
#import <unistd.h>

#ifndef VM_REGION_BASIC_INFO_64
#define VM_REGION_BASIC_INFO_64 9
#endif
#ifndef VM_REGION_BASIC_INFO_COUNT_64
#define VM_REGION_BASIC_INFO_COUNT_64 9
#endif

extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_region(vm_map_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t,
                                    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);

// 血量可能落在的区间（英雄 1~18 级大致在这个范围）
#define HP_LO            300
#define HP_HI            30000
#define MAX_ENTRIES      1200000      // 候选池上限，约 19 MB
#define SCAN_BUDGET      (1536ULL*1024*1024)
#define CHUNK            (2ULL*1024*1024)

typedef struct { uint64_t addr; int32_t val; } Hit;
static Hit     *g_pool   = NULL;
static size_t   g_count  = 0;
static size_t   g_cap    = 0;
static int      g_locked = 0;
static int      g_round  = 0;

typedef void (^RegionBlock)(uint64_t base, uint64_t size, int prot, int shared);
static void foreachRegion(RegionBlock block) {
    mach_vm_address_t addr = 0;
    while (1) {
        mach_vm_size_t rsize = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_vm_region(mach_task_self(), &addr, &rsize,
                                          VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &cnt, &obj);
        if (kr != KERN_SUCCESS || rsize == 0) break;
        block((uint64_t)addr, (uint64_t)rsize, info.protection, (info.shared != 0));
        addr += rsize;
        if (addr < (mach_vm_address_t)rsize) break;
    }
}

static BOOL readI32(uint64_t a, int32_t *out) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)a, 4,
                                              (mach_vm_address_t)out, &got);
    return (kr == KERN_SUCCESS && got == 4);
}

// ---------------------------------------------------------------- 第一步：抓候选池
static size_t collectPool(uint64_t *scannedOut) {
    if (!g_pool) {
        g_cap = MAX_ENTRIES;
        g_pool = (Hit *)malloc(g_cap * sizeof(Hit));
        if (!g_pool) { g_cap = 0; return 0; }
    }
    g_count = 0;
    __block uint64_t scanned = 0;
    __block BOOL stop = NO;
    uint8_t *buf = malloc((size_t)CHUNK);
    if (!buf) return 0;

    foreachRegion(^(uint64_t base, uint64_t size, int prot, int shared) {
        if (stop) return;
        if (!(prot & VM_PROT_READ) || !(prot & VM_PROT_WRITE) || shared) return;
        if (size > 0x200000000ULL) return;
        for (uint64_t off = 0; off < size; off += CHUNK) {
            if (stop) return;
            uint64_t n = size - off; if (n > CHUNK) n = CHUNK;
            mach_vm_size_t got = 0;
            kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                                      (mach_vm_address_t)(base + off),
                                                      (mach_vm_size_t)n,
                                                      (mach_vm_address_t)buf, &got);
            if (kr != KERN_SUCCESS || got < 4) continue;
            scanned += got;
            for (uint64_t i = 0; i + 4 <= got; i += 4) {
                int32_t v; memcpy(&v, buf + i, 4);
                if (v >= HP_LO && v <= HP_HI) {
                    if (g_count >= g_cap) { stop = YES; return; }
                    g_pool[g_count].addr = base + off + i;
                    g_pool[g_count].val  = v;
                    g_count++;
                }
            }
            if (scanned >= SCAN_BUDGET) { stop = YES; return; }
        }
    });
    free(buf);
    if (scannedOut) *scannedOut = scanned;
    return g_count;
}

// ---------------------------------------------------------------- 第二步：掉血 → 只留变小的
static size_t filterDecreased(void) {
    size_t w = 0;
    for (size_t i = 0; i < g_count; i++) {
        int32_t now = 0;
        if (!readI32(g_pool[i].addr, &now)) continue;
        int32_t old = g_pool[i].val;
        // 变小、且变化幅度合理（1 ~ 3000），新值仍在血量区间
        if (now < old && old - now >= 1 && old - now <= 3000 &&
            now >= 0 && now <= HP_HI) {
            g_pool[w].addr = g_pool[i].addr;
            g_pool[w].val  = now;
            w++;
        }
    }
    g_count = w;
    return w;
}

// ---------------------------------------------------------------- 第三/四步：继续用同一判据收窄
static size_t keepDeclining(void) {
    return filterDecreased();
}

// ---------------------------------------------------------------- UI
@interface P2 : UIView
@property(nonatomic,strong) UIButton *b1, *b2, *b3, *bExp;
@property(nonatomic,strong) UILabel *status;
@property(nonatomic,strong) UITextView *out;
@end

@implementation P2
- (instancetype)initWithFrame:(CGRect)f {
    if ((self = [super initWithFrame:f])) {
        self.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.97];
        self.layer.cornerRadius = 16;
        self.layer.borderWidth = 1;
        self.layer.borderColor = [UIColor colorWithRed:0.35 green:0.85 blue:1 alpha:0.9].CGColor;

        UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, 240, 24)];
        t.text = @"血量自动定位";
        t.textColor = [UIColor colorWithRed:0.45 green:0.88 blue:1 alpha:1];
        t.font = [UIFont boldSystemFontOfSize:17];
        [self addSubview:t];

        self.b1 = [self btn:@"① 抓候选池" y:44 color:[UIColor colorWithRed:0.16 green:0.5 blue:0.75 alpha:1]];
        [self.b1 addTarget:self action:@selector(a1) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.b1];

        self.b2 = [self btn:@"② 掉血后筛一次" y:90 color:[UIColor colorWithRed:0.2 green:0.62 blue:0.42 alpha:1]];
        [self.b2 addTarget:self action:@selector(a2) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.b2];

        self.b3 = [self btn:@"③ 再掉一次血，再筛" y:136 color:[UIColor colorWithRed:0.55 green:0.45 blue:0.2 alpha:1]];
        [self.b3 addTarget:self action:@selector(a3) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.b3];

        self.bExp = [self btn:@"导出结果" y:182 color:[UIColor colorWithWhite:0.28 alpha:1]];
        [self.bExp addTarget:self action:@selector(aExp) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.bExp];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(14, 226, 292, 40)];
        self.status.text = @"点①抓池 → 去挨打 → 点②　（全程不用填任何数字）";
        self.status.textColor = [UIColor colorWithWhite:0.7 alpha:1];
        self.status.font = [UIFont systemFontOfSize:11];
        self.status.numberOfLines = 2;
        [self addSubview:self.status];

        self.out = [[UITextView alloc] initWithFrame:CGRectMake(14, 270, 292, 130)];
        self.out.editable = NO;
        self.out.backgroundColor = [UIColor colorWithWhite:0.14 alpha:1];
        self.out.textColor = [UIColor colorWithWhite:0.85 alpha:1];
        self.out.font = [UIFont fontWithName:@"Menlo" size:10];
        self.out.layer.cornerRadius = 8;
        [self addSubview:self.out];
    }
    return self;
}
- (UIButton *)btn:(NSString *)t y:(CGFloat)y color:(UIColor *)c {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(14, y, 292, 40);
    [b setTitle:t forState:UIControlStateNormal];
    b.backgroundColor = c;
    b.layer.cornerRadius = 9;
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    return b;
}
- (void)show:(NSString *)s { dispatch_async(dispatch_get_main_queue(), ^{ self.status.text = s; }); }

- (void)a1 {
    [self show:@"正在抓候选池…（3~8 秒）"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        uint64_t scanned = 0;
        size_t n = collectPool(&scanned);
        g_locked = 1; g_round = 0;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.out.text = [NSString stringWithFormat:@"扫 %.0f MB\n候选 %zu 个\n\n现在去挨打，血掉了再点②",
                             scanned/1048576.0, n];
            self.status.text = [NSString stringWithFormat:@"候选池 %zu 个，去挨打", n];
        });
    });
}
- (void)a2 { [self doFilter:1]; }
- (void)a3 { [self doFilter:2]; }
- (void)doFilter:(int)which {
    if (!g_locked || !g_pool) { [self show:@"先点①抓候选池"]; return; }
    [self show:@"筛选中…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        size_t n = keepDeclining();
        g_round++;
        dispatch_async(dispatch_get_main_queue(), ^{
            NSMutableString *s = [NSMutableString string];
            [s appendFormat:@"第 %d 轮筛选后：%zu 个\n\n", g_round, n];
            size_t lim = n < 25 ? n : 25;
            for (size_t i = 0; i < lim; i++)
                [s appendFormat:@"0x%llx  = %d\n", g_pool[i].addr, g_pool[i].val];
            if (n > 25) [s appendFormat:@"…还有 %zu 个\n", n - 25];
            if (n == 0) [s appendString:@"\n一个都没剩：血没掉，或者血量不是 int32"];
            self.out.text = s;
            if (n > 20) self.status.text = [NSString stringWithFormat:@"还剩 %zu 个，再掉一次血点③", n];
            else if (n > 0) self.status.text = [NSString stringWithFormat:@"剩 %zu 个，点导出", n];
            else self.status.text = @"0 个，换一轮重来";
        });
    });
}
- (void)aExp {
    if (!g_pool || !g_count) { [self show:@"还没有结果"]; return; }
    NSMutableString *s = [NSMutableString string];
    [s appendString:@"=== HokScan2 ===\n"];
    [s appendFormat:@"轮次 %d   候选 %zu 个\n\n", g_round, g_count];
    for (size_t i = 0; i < g_count; i++)
        [s appendFormat:@"0x%016llx  = %d\n", g_pool[i].addr, g_pool[i].val];
    [UIPasteboard generalPasteboard].string = s;
    NSString *path = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject
                      stringByAppendingPathComponent:@"hokscan2.txt"];
    [s writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    self.status.text = @"已复制到剪贴板 + Documents/hokscan2.txt";
}
@end

// ---------------------------------------------------------------- 球
static UIWindow *gWin;
static UIButton *gBall;
static P2 *gPanel;
static CGPoint gBallPos; static BOOL gBallMoved = NO;
static CGPoint gPanelPos; static BOOL gPanelMoved = NO;
static void togglePanel(void);

@interface T2 : NSObject <UIGestureRecognizerDelegate> @end

static void clampInto(UIView *v) {
    UIView *sup = v.superview; if (!sup) return;
    CGRect b = sup.bounds; CGPoint c = v.center;
    CGFloat hw = v.bounds.size.width/2, hh = v.bounds.size.height/2;
    if (c.x < hw) c.x = hw;
    if (c.y < hh + 44) c.y = hh + 44;
    if (c.x > b.size.width - hw) c.x = b.size.width - hw;
    if (c.y > b.size.height - hh - 20) c.y = b.size.height - hh - 20;
    v.center = c;
}

@implementation T2
- (void)tap:(id)s { togglePanel(); }
- (void)panBall:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    if (g.state == UIGestureRecognizerStateBegan || g.state == UIGestureRecognizerStateChanged) {
        CGPoint d = [g translationInView:v.superview];
        v.center = CGPointMake(v.center.x + d.x, v.center.y + d.y);
        [g setTranslation:CGPointMake(0,0) inView:v.superview];
        clampInto(v); gBallPos = v.center; gBallMoved = YES;
    }
}
- (void)panPanel:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    if (g.state == UIGestureRecognizerStateEnded || g.state == UIGestureRecognizerStateCancelled) {
        gPanelPos = v.center; gPanelMoved = YES; return;
    }
    if (g.state != UIGestureRecognizerStateBegan && g.state != UIGestureRecognizerStateChanged) return;
    CGPoint d = [g translationInView:v.superview];
    CGRect f = v.frame; f.origin.x += d.x; f.origin.y += d.y; v.frame = f;
    [g setTranslation:CGPointMake(0,0) inView:v.superview];
    clampInto(v); gPanelPos = v.center; gPanelMoved = YES;
}
- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)g {
    if (![g isKindOfClass:[UIPanGestureRecognizer class]]) return YES;
    if (g.view == gPanel) return [g locationInView:g.view].y <= 36;
    return YES;
}
@end
static T2 *tapT(void) { static T2 *t; if (!t) t = [T2 new]; return t; }

static void buildBall(void) {
    if (gBall) return;
    T2 *tap = tapT();
    gBall = [UIButton buttonWithType:UIButtonTypeCustom];
    gBall.frame = CGRectMake(0,0,52,52);
    gBall.layer.cornerRadius = 26;
    gBall.layer.borderWidth = 2;
    gBall.layer.borderColor = [UIColor whiteColor].CGColor;
    gBall.backgroundColor = [UIColor colorWithRed:0.25 green:0.6 blue:0.95 alpha:1];
    [gBall setTitle:@"血2" forState:UIControlStateNormal];
    [gBall setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    gBall.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    [gBall addTarget:tap action:@selector(tap:) forControlEvents:UIControlEventTouchUpInside];
    UIPanGestureRecognizer *pn = [[UIPanGestureRecognizer alloc] initWithTarget:tap action:@selector(panBall:)];
    pn.delegate = tap;
    [gBall addGestureRecognizer:pn];
}
static void togglePanel(void) {
    if (!gPanel) return;
    gPanel.hidden = !gPanel.hidden;
    if (!gPanel.hidden) [gPanel.superview bringSubviewToFront:gPanel];
}
static UIWindow *hostWindow(void) {
    UIWindow *w = gWin;
    if (w && w.windowScene) return w;
    for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
        if (![sc isKindOfClass:[UIWindowScene class]]) continue;
        for (UIWindow *x in ((UIWindowScene *)sc).windows) if (x.isKeyWindow) { gWin = x; return x; }
    }
    for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
        if (![sc isKindOfClass:[UIWindowScene class]]) continue;
        NSArray *ws = ((UIWindowScene *)sc).windows;
        if (ws.count) { gWin = ws.firstObject; return gWin; }
    }
    return w;
}
static void attachUI(void) {
    UIWindow *w = hostWindow(); if (!w) return;
    if (!gBall) buildBall();
    if (!gBall.superview) {
        [w addSubview:gBall];
        if (!gBallMoved) gBall.center = CGPointMake(w.bounds.size.width - 44, w.bounds.size.height * 0.40);
    }
    if (gBallMoved) { CGPoint c = gBall.center;
        if (fabs(c.x-gBallPos.x) > 0.5 || fabs(c.y-gBallPos.y) > 0.5) gBall.center = gBallPos; }
    else gBallPos = gBall.center;
    [w bringSubviewToFront:gBall];

    if (!gPanel) {
        gPanel = [[P2 alloc] initWithFrame:CGRectMake(0,0,320,410)];
        gPanel.center = gPanelMoved ? gPanelPos : CGPointMake(w.bounds.size.width/2, w.bounds.size.height/2);
        gPanel.hidden = YES;
        T2 *tap = tapT();
        UIPanGestureRecognizer *pn = [[UIPanGestureRecognizer alloc] initWithTarget:tap action:@selector(panPanel:)];
        pn.delegate = tap;
        [gPanel addGestureRecognizer:pn];
    }
    if (gPanelMoved) gPanel.center = gPanelPos;
    if (!gPanel.superview) [w addSubview:gPanel];
    if (!gPanel.hidden) [w bringSubviewToFront:gPanel];
}

__attribute__((constructor))
static void hokscan2_init(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        __block int tries = 0;
        NSTimer *t = [NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *tm) {
            tries++; attachUI();
            if (gBall && gBall.superview) [tm invalidate];
            if (tries > 240) [tm invalidate];
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
        NSTimer *hb = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *tm) { attachUI(); }];
        [[NSRunLoop mainRunLoop] addTimer:hb forMode:NSRunLoopCommonModes];
    });
}
