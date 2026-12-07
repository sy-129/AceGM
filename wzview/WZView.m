// WZView.m —— 王者荣耀 视距（相机距离）· 超保守版
//
// 逆向自 iOSkuka「王者视距」H5GG 脚本（config5.json featureModules.wzryView）：
//   base = UnityFramework 模块基址
//   p1   = *(u64*)(base + 0x1386FE10)
//   p2   = *(u64*)(p1   + 0xB8)
//   f32  =  (f32*)(p2   + 0x5DC)        ← 视距，直接写绝对值
//
// ─────────────────────────────────────────────────────────────
// 为什么是 1.15 而不是 2.0：
//   视距线性放大 N 倍 → 视野面积放大 N² 倍。
//     2.00 → 面积 4.00 倍，信息获取量翻两番，行为统计上等同透视
//     1.30 → 面积 1.69 倍，已有明显可测偏离
//     1.15 → 面积 1.32 倍，落在「高分辨率屏 / 宽屏 / 高帧率」可解释范围内
//   所以这版的上限不是"建议值"，是硬编码夹取：任何路径写进去的值都被夹在
//   [1.00, 1.30]，代码层不给拉大的可能。
// ─────────────────────────────────────────────────────────────
//
// 安全原则：
//   1. 全部走 mach_vm_read_overwrite / mach_vm_write，坏地址返回错误码而不是 SIGSEGV
//   2. 地址三道校验：≥0x100000000、4 字节对齐、<0x800000000000
//   3. 读到的 float 必须 |v|<1000 才认，否则不写
//   4. 写之前记住原值；指针链换对象时不会把"我们自己写进去的值"误记成原值
//   5. 一次都不改代码页，不 hook 任何函数

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <dlfcn.h>
#import <math.h>

// iOS SDK 里 <mach/mach_vm.h> 是 #error 禁用的，但 mach_vm_* 符号在 libSystem 里导出。
extern kern_return_t mach_vm_read_overwrite(vm_map_t target_task,
                                           mach_vm_address_t address,
                                           mach_vm_size_t size,
                                           mach_vm_address_t data,
                                           mach_vm_size_t *outsize);
extern kern_return_t mach_vm_write(vm_map_t target_task,
                                   mach_vm_address_t address,
                                   vm_offset_t data,
                                   mach_msg_type_number_t dataCnt);

#define MOD_OFF_A       0x1386FE10ULL   // UnityFramework + this  → 一级指针
#define CHAIN1_OFF      0xB8ULL         // p1 + this              → 二级指针
#define FINAL_OFF       0x5DCULL        // p2 + this              → f32 视距

// ---- 硬夹取区间（核心改动）----
#define ZOOM_MIN        1.00            // 低于原版没有意义
#define ZOOM_MAX        1.30            // 上限锁死，超过一律夹回
#define ZOOM_DEFAULT    1.15            // 启动默认值

// ------------------------------------------------------------------ 日志
static NSMutableArray<NSString *> *gLogs;
static void WZLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLogs) gLogs = [NSMutableArray array];
    @synchronized (gLogs) {
        [gLogs addObject:s];
        if (gLogs.count > 400) [gLogs removeObjectAtIndex:0];
    }
    NSLog(@"[WZView] %@", s);
}

// 夹取：所有写入路径都必须先过这里
static double clampZoom(double v) {
    if (!(v == v)) return ZOOM_DEFAULT;          // NaN
    if (v < ZOOM_MIN) return ZOOM_MIN;
    if (v > ZOOM_MAX) return ZOOM_MAX;
    return v;
}

// ------------------------------------------------------------------ 安全内存
static BOOL validAddr(uint64_t a) {
    return a >= 0x100000000ULL && a < 0x800000000000ULL && (a & 3) == 0;
}

static BOOL safeRead(uint64_t addr, void *out, mach_vm_size_t len) {
    if (!addr || !out || !len) return NO;
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)addr,
                                              len,
                                              (mach_vm_address_t)out,
                                              &got);
    return kr == KERN_SUCCESS && got == len;
}

static BOOL safeWrite32(uint64_t addr, float v) {
    if (!validAddr(addr)) return NO;
    kern_return_t kr = mach_vm_write(mach_task_self(),
                                     (mach_vm_address_t)addr,
                                     (vm_offset_t)&v, sizeof(float));
    if (kr != KERN_SUCCESS) return NO;
    float back = 0;
    if (!safeRead(addr, &back, sizeof(float))) return NO;
    return fabsf(back - v) < 0.051f;
}

// ------------------------------------------------------------------ 模块基址
static uintptr_t gBase = 0;
static uintptr_t findUnityFramework(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

// ------------------------------------------------------------------ 指针链
typedef struct {
    uint64_t finalAddr;
    float    value;
    BOOL     ok;
    NSString *reason;
} WZResult;

static WZResult resolveChain(void) {
    WZResult r = {0, 0, NO, nil};
    if (!gBase) gBase = findUnityFramework();
    if (!gBase) { r.reason = @"找不到 UnityFramework 模块"; return r; }

    uint64_t a0 = (uint64_t)gBase + MOD_OFF_A;
    if (!validAddr(a0)) { r.reason = @"基址异常"; return r; }

    uint64_t p1 = 0;
    if (!safeRead(a0, &p1, 8)) { r.reason = @"一级指针读取失败"; return r; }
    if (!validAddr(p1)) { r.reason = @"一级指针未就绪"; return r; }

    uint64_t a1 = p1 + CHAIN1_OFF;
    if (!validAddr(a1)) { r.reason = @"一级地址异常"; return r; }

    uint64_t p2 = 0;
    if (!safeRead(a1, &p2, 8)) { r.reason = @"二级指针读取失败"; return r; }
    if (!validAddr(p2)) { r.reason = @"二级指针未就绪"; return r; }

    uint64_t fin = p2 + FINAL_OFF;
    if (!validAddr(fin)) { r.reason = @"视距地址异常"; return r; }

    float cur = 0;
    if (!safeRead(fin, &cur, sizeof(float))) { r.reason = @"视距读取失败"; return r; }
    if (!(fabsf(cur) < 1000.0f)) {
        r.reason = [NSString stringWithFormat:@"视距值异常 %.3f", cur];
        return r;
    }

    r.finalAddr = fin; r.value = cur; r.ok = YES; r.reason = @"ok";
    return r;
}

// ------------------------------------------------------------------ 状态
static BOOL     gActive       = NO;
static uint64_t gOrigAddr     = 0;
static float    gOrigValue    = 0;
static double   gWantZoom     = ZOOM_DEFAULT;
static BOOL     gHaveOrig     = NO;      // 是否抓到过真正的原值
static uint64_t gLastAddr     = 0;

static BOOL applyZoom(double v) {
    v = clampZoom(v);                    // 硬夹取，调用方给多大都出不去
    WZResult r = resolveChain();
    if (!r.ok) { WZLog(@"应用失败：%@", r.reason); return NO; }

    if (!gHaveOrig || gOrigAddr != r.finalAddr) {
        // 指针链换了对象。只有当读到的值不像"我们自己写进去的"，才当成新原值。
        // 否则会把 1.15 误记成原值，恢复时恢复成改过的值。
        BOOL looksLikeOurs = (fabsf(r.value - (float)gWantZoom) < 0.005f);
        if (!looksLikeOurs) {
            gOrigValue = r.value;
            gHaveOrig  = YES;
            WZLog(@"记录原值 %.4f @0x%llx", gOrigValue, r.finalAddr);
        } else {
            WZLog(@"链换对象，读到的是自身写入值 %.4f，保留原值 %.4f", r.value, gOrigValue);
        }
        gOrigAddr = r.finalAddr;
    }

    if (!safeWrite32(r.finalAddr, (float)v)) { WZLog(@"写入失败"); return NO; }
    gActive = YES; gLastAddr = r.finalAddr;
    WZLog(@"视距 → %.2f（原值 %.4f）@0x%llx", v, gOrigValue, r.finalAddr);
    return YES;
}

static BOOL restoreZoom(void) {
    if (!gActive || !gOrigAddr || !gHaveOrig) { WZLog(@"没有需要恢复的原值"); return NO; }
    if (!safeWrite32(gOrigAddr, gOrigValue)) { WZLog(@"恢复写入失败"); return NO; }
    WZLog(@"已恢复原值 %.4f", gOrigValue);
    gActive = NO;
    return YES;
}

// ------------------------------------------------------------------ 悬浮球 + 面板
@interface WZPanel : UIView
@property(nonatomic, strong) UISlider *zoomSlider;
@property(nonatomic, strong) UILabel  *zoomLabel;
@property(nonatomic, strong) UILabel  *hint;
@property(nonatomic, strong) UILabel  *status;
@property(nonatomic, strong) UIButton *applyBtn;
@property(nonatomic, strong) UIButton *restoreBtn;
@property(nonatomic, strong) UIButton *closeBtn;
- (void)actApply;
- (void)actRestore;
- (void)refreshLabel;
- (void)refreshStatus;
@end

@implementation WZPanel

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithWhite:0.07 alpha:0.96];
        self.layer.cornerRadius = 18;
        self.layer.borderWidth = 1;
        self.layer.borderColor = [UIColor colorWithRed:1 green:0.62 blue:0.20 alpha:0.9].CGColor;

        UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(16, 12, 200, 26)];
        t.text = @"王者视距 · 保守";
        t.textColor = [UIColor colorWithRed:1 green:0.66 blue:0.28 alpha:1];
        t.font = [UIFont boldSystemFontOfSize:17];
        [self addSubview:t];

        self.closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        self.closeBtn.frame = CGRectMake(196, 10, 44, 28);
        [self.closeBtn setTitle:@"收起" forState:UIControlStateNormal];
        self.closeBtn.titleLabel.font = [UIFont systemFontOfSize:13];
        [self.closeBtn setTitleColor:[UIColor colorWithWhite:0.7 alpha:1] forState:UIControlStateNormal];
        [self.closeBtn addTarget:self action:@selector(actClose) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.closeBtn];

        self.zoomLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 46, 228, 22)];
        self.zoomLabel.textColor = [UIColor colorWithWhite:0.93 alpha:1];
        self.zoomLabel.font = [UIFont systemFontOfSize:14];
        [self addSubview:self.zoomLabel];

        self.zoomSlider = [[UISlider alloc] initWithFrame:CGRectMake(16, 72, 228, 30)];
        self.zoomSlider.minimumValue = ZOOM_MIN;
        self.zoomSlider.maximumValue = ZOOM_MAX;          // 滑块也拖不出上限
        self.zoomSlider.value = (float)gWantZoom;
        self.zoomSlider.continuous = YES;
        self.zoomSlider.minimumTrackTintColor = [UIColor colorWithRed:1 green:0.62 blue:0.20 alpha:1];
        self.zoomSlider.maximumTrackTintColor = [UIColor colorWithWhite:0.3 alpha:1];
        self.zoomSlider.thumbTintColor = [UIColor whiteColor];
        [self.zoomSlider addTarget:self action:@selector(onSlide:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.zoomSlider];

        self.hint = [[UILabel alloc] initWithFrame:CGRectMake(16, 102, 228, 16)];
        self.hint.text = @"上限锁死 1.30 · 视野面积约 +69%";
        self.hint.textColor = [UIColor colorWithWhite:0.5 alpha:1];
        self.hint.font = [UIFont systemFontOfSize:10];
        [self addSubview:self.hint];

        self.applyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        self.applyBtn.frame = CGRectMake(16, 126, 110, 40);
        [self.applyBtn setTitle:@"应用视距" forState:UIControlStateNormal];
        self.applyBtn.backgroundColor = [UIColor colorWithRed:0.16 green:0.55 blue:0.34 alpha:1];
        self.applyBtn.layer.cornerRadius = 10;
        [self.applyBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        self.applyBtn.titleLabel.font = [UIFont boldSystemFontOfSize:14];
        [self.applyBtn addTarget:self action:@selector(actApply) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.applyBtn];

        self.restoreBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        self.restoreBtn.frame = CGRectMake(134, 126, 110, 40);
        [self.restoreBtn setTitle:@"恢复原值" forState:UIControlStateNormal];
        self.restoreBtn.backgroundColor = [UIColor colorWithWhite:0.22 alpha:1];
        self.restoreBtn.layer.cornerRadius = 10;
        [self.restoreBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        self.restoreBtn.titleLabel.font = [UIFont boldSystemFontOfSize:14];
        [self.restoreBtn addTarget:self action:@selector(actRestore) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.restoreBtn];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(16, 174, 228, 46)];
        self.status.text = @"未生效 · 等待对局";
        self.status.textColor = [UIColor colorWithWhite:0.6 alpha:1];
        self.status.font = [UIFont systemFontOfSize:11];
        self.status.numberOfLines = 3;
        [self addSubview:self.status];

        [self refreshLabel];
    }
    return self;
}

- (void)refreshLabel {
    self.zoomLabel.text = [NSString stringWithFormat:@"视距  %.2f   (%.2f ~ %.2f)",
                           gWantZoom, ZOOM_MIN, ZOOM_MAX];
    double area = gWantZoom * gWantZoom;
    self.hint.text = [NSString stringWithFormat:@"视野面积 %.2f×  ·  上限锁死 %.2f", area, ZOOM_MAX];
}

- (void)onSlide:(UISlider *)s {
    // 步进 0.01，并且再夹一次（滑块理论上拖不出去，但别依赖 UI）
    gWantZoom = clampZoom((double)((int)(s.value * 100.0 + 0.5)) / 100.0);
    s.value = (float)gWantZoom;
    [self refreshLabel];
    if (gActive) [self actApply];
}

- (void)actApply {
    BOOL ok = applyZoom(gWantZoom);
    WZResult r = resolveChain();
    self.status.text = ok
        ? [NSString stringWithFormat:@"生效中 %.2f（面积 %.2f×）\n原始值 %.3f", gWantZoom, gWantZoom * gWantZoom, gOrigValue]
        : [NSString stringWithFormat:@"未写入：%@", r.reason];
    self.status.textColor = ok ? [UIColor colorWithRed:0.3 green:0.9 blue:0.55 alpha:1]
                               : [UIColor colorWithRed:1 green:0.45 blue:0.4 alpha:1];
}

- (void)actRestore {
    BOOL ok = restoreZoom();
    self.status.text = ok ? @"已恢复游戏原始视距" : @"没有可恢复的原值";
    self.status.textColor = [UIColor colorWithWhite:0.6 alpha:1];
}

// 只刷新显示，绝不写内存。打开面板时用这个，避免"一点开就自动改"
- (void)refreshStatus {
    WZResult r = resolveChain();
    if (!r.ok) {
        self.status.text = [NSString stringWithFormat:@"未生效\n%@", r.reason];
        self.status.textColor = [UIColor colorWithWhite:0.55 alpha:1];
        return;
    }
    if (gActive && r.finalAddr == gOrigAddr) {
        self.status.text = [NSString stringWithFormat:@"生效中 %.2f（面积 %.2f×）\n当前值 %.3f", gWantZoom, gWantZoom * gWantZoom, r.value];
        self.status.textColor = [UIColor colorWithRed:0.3 green:0.9 blue:0.55 alpha:1];
    } else {
        self.status.text = [NSString stringWithFormat:@"未生效  游戏当前 %.3f\n点「应用视距」才写入", r.value];
        self.status.textColor = [UIColor colorWithWhite:0.6 alpha:1];
    }
}

- (void)actClose { self.hidden = YES; }

@end

// ------------------------------------------------------------------ 球
static UIWindow *gWin;
static UIButton *gBall;
static WZPanel  *gPanel;
static CGPoint gBallPos;
static BOOL    gBallMoved = NO;
static CGPoint gPanelPos;
static BOOL    gPanelMoved = NO;

static void copyLogs(void) {
    NSString *all = nil;
    @synchronized (gLogs) { all = [gLogs componentsJoinedByString:@"\n"]; }
    if (!all) all = @"(无日志)";
    [UIPasteboard generalPasteboard].string = all;
    WZLog(@"日志已复制到剪贴板（%lu 条）", (unsigned long)gLogs.count);
}

@interface WZBall : UIButton
@end

@implementation WZBall
- (void)didMoveToWindow { [super didMoveToWindow]; }
@end

static void togglePanel(void);

@interface WZTap : NSObject <UIGestureRecognizerDelegate>
@end

static void clampInto(UIView *v) {
    UIView *sup = v.superview;
    if (!sup) return;
    CGRect b = sup.bounds;
    CGPoint c = v.center;
    CGFloat hw = v.bounds.size.width / 2, hh = v.bounds.size.height / 2;
    if (c.x < hw) c.x = hw;
    if (c.y < hh + 44) c.y = hh + 44;
    if (c.x > b.size.width - hw) c.x = b.size.width - hw;
    if (c.y > b.size.height - hh - 20) c.y = b.size.height - hh - 20;
    v.center = c;
}

@implementation WZTap
- (void)tap:(id)s { togglePanel(); }

- (void)longPress:(UILongPressGestureRecognizer *)g {
    if (g.state == UIGestureRecognizerStateBegan) copyLogs();
}

- (void)panBall:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    if (g.state == UIGestureRecognizerStateBegan || g.state == UIGestureRecognizerStateChanged) {
        CGPoint d = [g translationInView:v.superview];
        v.center = CGPointMake(v.center.x + d.x, v.center.y + d.y);
        [g setTranslation:CGPointMake(0, 0) inView:v.superview];
        clampInto(v);
        gBallPos = v.center;
        gBallMoved = YES;
    }
}

- (void)panPanel:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    if (g.state == UIGestureRecognizerStateEnded || g.state == UIGestureRecognizerStateCancelled) {
        gPanelPos = v.center;
        gPanelMoved = YES;
        return;
    }
    if (g.state != UIGestureRecognizerStateBegan && g.state != UIGestureRecognizerStateChanged) return;
    CGPoint d = [g translationInView:v.superview];
    CGRect f = v.frame;
    f.origin.x += d.x;
    f.origin.y += d.y;
    v.frame = f;
    [g setTranslation:CGPointMake(0, 0) inView:v.superview];
    clampInto(v);
    gPanelPos = v.center;
    gPanelMoved = YES;
}

- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)g {
    if (![g isKindOfClass:[UIPanGestureRecognizer class]]) return YES;
    if (g.view == gPanel) {
        CGPoint p = [g locationInView:g.view];
        return p.y <= 40;
    }
    return YES;
}
@end

static WZTap *tapTarget(void) {
    static WZTap *t = nil;
    if (!t) t = [WZTap new];
    return t;
}

static void buildBall(void) {
    if (gBall) return;
    WZTap *tap = tapTarget();

    gBall = [WZBall buttonWithType:UIButtonTypeCustom];
    gBall.frame = CGRectMake(0, 0, 52, 52);
    gBall.layer.cornerRadius = 26;
    gBall.layer.borderWidth = 2;
    gBall.layer.borderColor = [UIColor whiteColor].CGColor;
    gBall.backgroundColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
    [gBall setTitle:@"视" forState:UIControlStateNormal];
    [gBall setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    gBall.titleLabel.font = [UIFont boldSystemFontOfSize:20];
    [gBall addTarget:tap action:@selector(tap:) forControlEvents:UIControlEventTouchUpInside];

    UILongPressGestureRecognizer *lp =
        [[UILongPressGestureRecognizer alloc] initWithTarget:tap action:@selector(longPress:)];
    lp.minimumPressDuration = 1.0;
    [gBall addGestureRecognizer:lp];

    UIPanGestureRecognizer *pn =
        [[UIPanGestureRecognizer alloc] initWithTarget:tap action:@selector(panBall:)];
    pn.delegate = tap;
    [gBall addGestureRecognizer:pn];
}

static void togglePanel(void) {
    if (!gPanel) return;
    gPanel.hidden = !gPanel.hidden;
    if (!gPanel.hidden) {
        [gPanel.superview bringSubviewToFront:gPanel];
        [gPanel refreshStatus];      // 只读显示，打开面板不写内存
    }
}

// ------------------------------------------------------------------ 挂载与心跳
static UIWindow *hostWindow(void) {
    UIWindow *w = gWin;
    if (w && w.windowScene) return w;
    if (!w) {
        for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if (![sc isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *x in ((UIWindowScene *)sc).windows) {
                if (x.isKeyWindow) { gWin = x; return x; }
            }
        }
        for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if (![sc isKindOfClass:[UIWindowScene class]]) continue;
            NSArray *ws = ((UIWindowScene *)sc).windows;
            if (ws.count) { gWin = ws.firstObject; return gWin; }
        }
    }
    return w;
}

static void attachUI(void) {
    UIWindow *w = hostWindow();
    if (!w) return;
    if (!gBall) buildBall();
    if (!gBall.superview) {
        [w addSubview:gBall];
        if (!gBallMoved) gBall.center = CGPointMake(w.bounds.size.width - 44, w.bounds.size.height * 0.32);
    }
    if (gBallMoved) {
        CGPoint c = gBall.center;
        if (fabs(c.x - gBallPos.x) > 0.5 || fabs(c.y - gBallPos.y) > 0.5) gBall.center = gBallPos;
    } else {
        gBallPos = gBall.center;
    }
    [w bringSubviewToFront:gBall];

    if (!gPanel) {
        gPanel = [[WZPanel alloc] initWithFrame:CGRectMake(0, 0, 260, 240)];
        gPanel.center = gPanelMoved ? gPanelPos
                                    : CGPointMake(w.bounds.size.width / 2, w.bounds.size.height / 2);
        gPanel.hidden = YES;

        WZTap *tap = tapTarget();
        UIPanGestureRecognizer *pn =
            [[UIPanGestureRecognizer alloc] initWithTarget:tap action:@selector(panPanel:)];
        pn.delegate = tap;
        [gPanel addGestureRecognizer:pn];
    }
    if (gPanelMoved) gPanel.center = gPanelPos;
    if (!gPanel.superview) [w addSubview:gPanel];
    if (!gPanel.hidden) [w bringSubviewToFront:gPanel];
}

static void heartbeat(void) {
    attachUI();
    if (gActive) {
        WZResult r = resolveChain();
        if (r.ok && r.finalAddr == gLastAddr) {
            float cur = 0;
            double want = clampZoom(gWantZoom);      // 心跳也只写夹取后的值
            if (safeRead(gLastAddr, &cur, sizeof(float)) && fabsf(cur - (float)want) > 0.02f)
                safeWrite32(gLastAddr, (float)want);
        }
        if (gPanel && !gPanel.hidden) [gPanel refreshStatus];
    }
}

// ------------------------------------------------------------------ 入口
__attribute__((constructor))
static void wz_init(void) {
    WZLog(@"===== WZView 保守版载入 · %.2f~%.2f 默认 %.2f · 链 %llx/%llx/%llx =====",
          ZOOM_MIN, ZOOM_MAX, ZOOM_DEFAULT, MOD_OFF_A, CHAIN1_OFF, FINAL_OFF);

    dispatch_async(dispatch_get_main_queue(), ^{
        __block int tries = 0;
        NSTimer *t = [NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *tm) {
            tries++;
            attachUI();
            if (gBall && gBall.superview) [tm invalidate];
            if (tries > 240) [tm invalidate];
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];

        NSTimer *hb = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *tm) {
            heartbeat();
        }];
        [[NSRunLoop mainRunLoop] addTimer:hb forMode:NSRunLoopCommonModes];
    });
}
