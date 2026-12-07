// HokScan.m —— 王者荣耀 血量定位诊断器
//
// 目的：在不知道 il2cpp 字段偏移的情况下，靠"值搜索 + 两次交集"把英雄实体的血量地址找出来。
// 只读取内存，不写任何一个字节。所有访问走 mach_vm_read_overwrite，坏地址返回错误码而不是 SIGSEGV。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/vm_prot.h>
#import <mach-o/dyld.h>
#import <math.h>
#import <unistd.h>

// 这两个在 iOS SDK 里偶见缺失，兜一层
#ifndef VM_REGION_BASIC_INFO_64
#define VM_REGION_BASIC_INFO_64 9
#endif
#ifndef VM_REGION_BASIC_INFO_COUNT_64
#define VM_REGION_BASIC_INFO_COUNT_64 9
#endif

extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_region(vm_map_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t,
                                    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);

#define SCAN_BUDGET   (1536ULL * 1024 * 1024)   // 最多扫 1.5 GB
#define CHUNK         (2ULL * 1024 * 1024)      // 每次读 2 MB
#define MAX_HITS      800

// ---------------------------------------------------------------- 日志
static NSMutableString *gLog;
static void L(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString string];
    @synchronized (gLog) { [gLog appendFormat:@"%@\n", s]; }
}

// ---------------------------------------------------------------- 内存遍历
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
        block((uint64_t)addr, (uint64_t)rsize, info.protection,
              (info.shared != 0));
        addr += rsize;
        if (addr < (mach_vm_address_t)rsize) break;   // 溢出保护
    }
}

// ---------------------------------------------------------------- 三种编码
typedef NS_ENUM(NSInteger, EncKind) { EncInt = 0, EncFloat, EncFixed };

static BOOL encodeValue(NSString *text, EncKind kind, uint32_t *out) {
    if (!text.length) return NO;
    double d = [text doubleValue];
    switch (kind) {
        case EncInt:   *out = (uint32_t)(int64_t)d; return YES;
        case EncFloat: { float f = (float)d; memcpy(out, &f, 4); return YES; }
        case EncFixed: *out = (uint32_t)((int64_t)d << 16); return YES;
    }
    return NO;
}

// ---------------------------------------------------------------- 结果
static NSMutableArray<NSNumber *> *gHits;      // 地址
static EncKind gLastKind = EncInt;
static uint32_t gLastPat = 0;

// 全量扫描：返回命中的地址
static NSMutableArray<NSNumber *> *scanAll(uint32_t pat, uint64_t budget, uint64_t *scannedOut) {
    NSMutableArray *hits = [NSMutableArray array];
    __block uint64_t scanned = 0;
    __block BOOL stop = NO;
    uint8_t *buf = malloc((size_t)CHUNK);
    if (!buf) return hits;

    foreachRegion(^(uint64_t base, uint64_t size, int prot, int shared) {
        if (stop) return;
        if (!(prot & VM_PROT_READ)) return;
        if (!(prot & VM_PROT_WRITE)) return;      // 只扫可写区：堆、bss、栈
        if (shared) return;                        // 跳过共享缓存
        if (size > 0x200000000ULL) return;         // 跳过 >8GB 的映射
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
                uint32_t v; memcpy(&v, buf + i, 4);
                if (v == pat) {
                    [hits addObject:@(base + off + i)];
                    if (hits.count >= MAX_HITS) { stop = YES; break; }
                }
            }
            if (scanned >= budget) { stop = YES; return; }
        }
    });
    free(buf);
    if (scannedOut) *scannedOut = scanned;
    return hits;
}

// 复核：只读给定地址，看现在的值
static NSMutableArray<NSNumber *> *recheck(NSArray<NSNumber *> *addrs, uint32_t pat) {
    NSMutableArray *keep = [NSMutableArray array];
    for (NSNumber *n in addrs) {
        uint32_t v = 0;
        mach_vm_size_t got = 0;
        kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                                  (mach_vm_address_t)n.unsignedLongLongValue,
                                                  4, (mach_vm_address_t)&v, &got);
        if (kr == KERN_SUCCESS && got == 4 && v == pat) [keep addObject:n];
    }
    return keep;
}

// ---------------------------------------------------------------- 面板
@interface ScanPanel : UIView
@property(nonatomic,strong) UITextField *input;
@property(nonatomic,strong) UISegmentedControl *kind;
@property(nonatomic,strong) UIButton *firstBtn;
@property(nonatomic,strong) UIButton *secondBtn;
@property(nonatomic,strong) UIButton *exportBtn;
@property(nonatomic,strong) UILabel *status;
@property(nonatomic,strong) UITextView *result;
@end

@implementation ScanPanel
- (instancetype)initWithFrame:(CGRect)f {
    if ((self = [super initWithFrame:f])) {
        self.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.97];
        self.layer.cornerRadius = 16;
        self.layer.borderWidth = 1;
        self.layer.borderColor = [UIColor colorWithRed:0.3 green:0.8 blue:1 alpha:0.9].CGColor;

        UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, 200, 24)];
        t.text = @"血量定位";
        t.textColor = [UIColor colorWithRed:0.4 green:0.85 blue:1 alpha:1];
        t.font = [UIFont boldSystemFontOfSize:17];
        [self addSubview:t];

        self.input = [[UITextField alloc] initWithFrame:CGRectMake(14, 42, 130, 34)];
        self.input.placeholder = @"当前血量";
        self.input.borderStyle = UITextBorderStyleRoundedRect;
        self.input.keyboardType = UIKeyboardTypeNumberPad;
        self.input.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1];
        self.input.textColor = [UIColor whiteColor];
        self.input.font = [UIFont systemFontOfSize:15];
        [self addSubview:self.input];

        self.kind = [[UISegmentedControl alloc] initWithItems:@[@"int", @"float", @"f16.16"]];
        self.kind.frame = CGRectMake(152, 44, 150, 30);
        self.kind.selectedSegmentIndex = 0;
        [self addSubview:self.kind];

        self.firstBtn = [self mkBtn:@"1 首次扫描" x:14 y:84 w:140 h:38 color:[UIColor colorWithRed:0.16 green:0.5 blue:0.75 alpha:1]];
        [self.firstBtn addTarget:self action:@selector(actFirst) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.firstBtn];

        self.secondBtn = [self mkBtn:@"2 掉血后再扫" x:162 y:84 w:140 h:38 color:[UIColor colorWithRed:0.2 green:0.6 blue:0.4 alpha:1]];
        [self.secondBtn addTarget:self action:@selector(actSecond) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.secondBtn];

        self.exportBtn = [self mkBtn:@"导出结果" x:14 y:130 w:288 h:36 color:[UIColor colorWithWhite:0.28 alpha:1]];
        [self.exportBtn addTarget:self action:@selector(actExport) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:self.exportBtn];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(14, 172, 288, 34)];
        self.status.text = @"填血量 → 首次扫描 → 掉血 → 再扫";
        self.status.textColor = [UIColor colorWithWhite:0.65 alpha:1];
        self.status.font = [UIFont systemFontOfSize:11];
        self.status.numberOfLines = 2;
        [self addSubview:self.status];

        self.result = [[UITextView alloc] initWithFrame:CGRectMake(14, 210, 288, 150)];
        self.result.editable = NO;
        self.result.backgroundColor = [UIColor colorWithWhite:0.14 alpha:1];
        self.result.textColor = [UIColor colorWithWhite:0.85 alpha:1];
        self.result.font = [UIFont fontWithName:@"Menlo" size:10];
        self.result.layer.cornerRadius = 8;
        [self addSubview:self.result];
    }
    return self;
}

- (UIButton *)mkBtn:(NSString *)t x:(CGFloat)x y:(CGFloat)y w:(CGFloat)w h:(CGFloat)h color:(UIColor *)c {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(x, y, w, h);
    [b setTitle:t forState:UIControlStateNormal];
    b.backgroundColor = c;
    b.layer.cornerRadius = 8;
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    return b;
}

- (void)setStatusText:(NSString *)s { dispatch_async(dispatch_get_main_queue(), ^{ self.status.text = s; }); }

- (void)actFirst {
    [self.input resignFirstResponder];
    NSString *txt = self.input.text;
    if (!txt.length) { [self setStatusText:@"先填血量"]; return; }
    EncKind kind = (EncKind)self.kind.selectedSegmentIndex;
    uint32_t pat = 0;
    if (!encodeValue(txt, kind, &pat)) { [self setStatusText:@"数值无效"]; return; }
    gLastKind = kind; gLastPat = pat;
    [self setStatusText:@"扫描中…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        uint64_t scanned = 0;
        NSMutableArray *hits = scanAll(pat, SCAN_BUDGET, &scanned);
        gHits = hits;
        dispatch_async(dispatch_get_main_queue(), ^{
            NSMutableString *s = [NSMutableString string];
            [s appendFormat:@"扫了 %.0f MB，命中 %lu 个\n", scanned / 1048576.0, (unsigned long)hits.count];
            for (NSUInteger i = 0; i < hits.count && i < 12; i++)
                [s appendFormat:@"0x%llx\n", [(NSNumber *)hits[i] unsignedLongLongValue]];
            if (hits.count > 12) [s appendFormat:@"…还有 %lu 个\n", (unsigned long)(hits.count - 12)];
            self.result.text = s;
            self.status.text = [NSString stringWithFormat:@"首次 %lu 个候选，掉血后再扫", (unsigned long)hits.count];
        });
    });
}

- (void)actSecond {
    [self.input resignFirstResponder];
    if (!gHits.count) { [self setStatusText:@"先做首次扫描"]; return; }
    NSString *txt = self.input.text;
    uint32_t pat = 0;
    if (!encodeValue(txt, gLastKind, &pat)) { [self setStatusText:@"数值无效"]; return; }
    [self setStatusText:@"复核中…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray *keep = recheck(gHits, pat);
        gHits = keep; gLastPat = pat;
        dispatch_async(dispatch_get_main_queue(), ^{
            NSMutableString *s = [NSMutableString string];
            [s appendFormat:@"复核后剩 %lu 个\n", (unsigned long)keep.count];
            for (NSUInteger i = 0; i < keep.count && i < 20; i++)
                [s appendFormat:@"0x%llx\n", [(NSNumber *)keep[i] unsignedLongLongValue]];
            self.result.text = s;
            self.status.text = [NSString stringWithFormat:@"剩 %lu 个候选", (unsigned long)keep.count];
        });
    });
}

- (void)actExport {
    NSMutableString *s = [NSMutableString string];
    [s appendFormat:@"=== HokScan 结果 ===\n"];
    [s appendFormat:@"编码: %s  目标值: %u (0x%08x)\n",
        gLastKind == EncInt ? "int32" : (gLastKind == EncFloat ? "float32" : "f16.16"),
        gLastPat, gLastPat];
    [s appendFormat:@"候选 %lu 个\n\n", (unsigned long)gHits.count];
    for (NSNumber *n in gHits) [s appendFormat:@"0x%016llx\n", n.unsignedLongLongValue];
    [s appendFormat:@"\n--- 日志 ---\n%@", gLog ?: @""];
    [UIPasteboard generalPasteboard].string = s;
    NSString *path = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject
                      stringByAppendingPathComponent:@"hokscan.txt"];
    [s writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    self.status.text = @"已复制到剪贴板，并写入 Documents/hokscan.txt";
}
@end

// ---------------------------------------------------------------- 球
static UIWindow *gWin;
static UIButton *gBall;
static ScanPanel *gPanel;
static CGPoint gBallPos; static BOOL gBallMoved = NO;
static CGPoint gPanelPos; static BOOL gPanelMoved = NO;
static void togglePanel(void);

@interface STap : NSObject <UIGestureRecognizerDelegate> @end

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

@implementation STap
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

static STap *tapTarget(void) { static STap *t; if (!t) t = [STap new]; return t; }

static void buildBall(void) {
    if (gBall) return;
    STap *tap = tapTarget();
    gBall = [UIButton buttonWithType:UIButtonTypeCustom];
    gBall.frame = CGRectMake(0,0,52,52);
    gBall.layer.cornerRadius = 26;
    gBall.layer.borderWidth = 2;
    gBall.layer.borderColor = [UIColor whiteColor].CGColor;
    gBall.backgroundColor = [UIColor colorWithRed:0.15 green:0.55 blue:0.9 alpha:1];
    [gBall setTitle:@"血" forState:UIControlStateNormal];
    [gBall setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    gBall.titleLabel.font = [UIFont boldSystemFontOfSize:20];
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
        if (!gBallMoved) gBall.center = CGPointMake(w.bounds.size.width - 44, w.bounds.size.height * 0.28);
    }
    if (gBallMoved) { CGPoint c = gBall.center;
        if (fabs(c.x-gBallPos.x) > 0.5 || fabs(c.y-gBallPos.y) > 0.5) gBall.center = gBallPos; }
    else gBallPos = gBall.center;
    [w bringSubviewToFront:gBall];

    if (!gPanel) {
        gPanel = [[ScanPanel alloc] initWithFrame:CGRectMake(0,0,316,372)];
        gPanel.center = gPanelMoved ? gPanelPos : CGPointMake(w.bounds.size.width/2, w.bounds.size.height/2);
        gPanel.hidden = YES;
        STap *tap = tapTarget();
        UIPanGestureRecognizer *pn = [[UIPanGestureRecognizer alloc] initWithTarget:tap action:@selector(panPanel:)];
        pn.delegate = tap;
        [gPanel addGestureRecognizer:pn];
    }
    if (gPanelMoved) gPanel.center = gPanelPos;
    if (!gPanel.superview) [w addSubview:gPanel];
    if (!gPanel.hidden) [w bringSubviewToFront:gPanel];
}

__attribute__((constructor))
static void hokscan_init(void) {
    L(@"HokScan 载入 pid=%d", getpid());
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
