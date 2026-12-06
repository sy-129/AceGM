//
//  AceGM.m — 弹壳战机 1.6.0 (com.survivor.acecn, IPA sha256 8ba43f48…)
//  注入式 GM 动态库：运行时挂面板 + 原地补丁 + 错误码放行
//
//  不依赖 CydiaSubstrate / fishhook，只用 dyld + mprotect + 手写 AArch64 机器码。
//  所有偏移都对应本版本 UnityFramework（201,651,968 字节, arm64, cryptid=0）。
//

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#import <objc/runtime.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

// ---------------------------------------------------------------- 偏移表
// 全部为 UnityFramework 镜像内偏移（vmaddr==fileoff）
static const uintptr_t OFF_CALLSITE      = 0x64c59ac;  // bl CalculateDamage
static const uintptr_t OFF_CALCDAMAGE    = 0x64c5de8;  // CharacterComponentOnHit.CalculateDamage
static const uintptr_t OFF_CAVE_DMG      = 0xa8d1c48;  // 128B 全零，可执行
static const uintptr_t OFF_CAVE_HP       = 0x8ac760;   // 全零区
static const uintptr_t OFF_SETHP         = 0x67187b4;  // EntityHero.SetHp
static const uintptr_t OFF_ERR_CBZ       = 0x7c8bdf4;  // PilotMiddleController 回调 isOk 判定

static const uintptr_t OFF_IS_PILOT_UNLOCK = 0x75d2a94; // PilotManager.IsPilotUnlocked
static const uintptr_t OFF_IS_SKIN_ACTIVE  = 0x75dba30; // PlaneSkinDataModule.IsActivateSkin
static const uintptr_t OFF_SKIN_STAR       = 0x75dbad0; // PlaneSkinDataModule.GetSkinStar
static const uintptr_t OFF_IS_WEAPON       = 0x769c0d0; // WeaponItemData.get_IsUnlock
static const uintptr_t OFF_IS_EXPLODE_OFF  = 0x6462768; // BulletData.get_DisableExplosion

// ---------------------------------------------------------------- 状态
static uintptr_t gBase = 0;
static uint64_t  gDamageRaw = 8888000000ULL << 16;  // 默认 8888M
static uint64_t  gHpRaw     = 999999999ULL << 16;
static BOOL      gDamageOn = YES;
static BOOL      gHpOn     = YES;
static BOOL      gUnlockOn = NO;
static BOOL      gErrPassOn = NO;

static uint8_t gOrigCallsite[4];
static uint8_t gOrigSetHp[4];
static uint8_t gOrigErrCbz[4];
static uint8_t gOrigUnlocks[5][8];
static BOOL    gSaved = NO;

// ---------------------------------------------------------------- 日志
// 同时写 NSLog 和 Documents/AceGM.log（用户不开 syslog 也能自证加载）
static void acegm_log(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[AceGM] %@", s);
    @try {
        NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (!dir) dir = NSTemporaryDirectory();
        FILE *f = fopen([dir stringByAppendingPathComponent:@"AceGM.log"].UTF8String, "a");
        if (f) { fprintf(f, "%s\n", s.UTF8String); fclose(f); }
    } @catch (NSException *e) { }
}

// ---------------------------------------------------------------- 原语
static void patch_bytes(uintptr_t addr, const void *bytes, size_t len) {
    if (!addr) return;
    size_t ps = (size_t)getpagesize();
    uintptr_t page = addr & ~(ps - 1);
    size_t span = ((addr + len - page) + ps - 1) & ~(ps - 1);
    if (mprotect((void *)page, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        NSLog(@"[AceGM] mprotect RWX 失败 @0x%lx errno=%d", (unsigned long)addr, errno);
        return;
    }
    memcpy((void *)addr, bytes, len);
    sys_icache_invalidate((void *)addr, len);
}

static void read_bytes(uintptr_t addr, void *out, size_t len) {
    memcpy(out, (const void *)addr, len);
}

static uint32_t enc_movz(int rd, uint32_t imm16, int shift) {
    return 0xD2800000u | (((uint32_t)(shift / 16)) << 21) | ((imm16 & 0xFFFF) << 5) | (uint32_t)rd;
}
static uint32_t enc_movk(int rd, uint32_t imm16, int shift) {
    return 0xF2800000u | (((uint32_t)(shift / 16)) << 21) | ((imm16 & 0xFFFF) << 5) | (uint32_t)rd;
}
static uint32_t enc_bl(uintptr_t from, uintptr_t to) {
    int64_t off = ((int64_t)to - (int64_t)from) >> 2;
    return 0x94000000u | ((uint32_t)off & 0x3FFFFFFu);
}
static uint32_t enc_b(uintptr_t from, uintptr_t to) {
    int64_t off = ((int64_t)to - (int64_t)from) >> 2;
    return 0x14000000u | ((uint32_t)off & 0x3FFFFFFu);
}

// ---------------------------------------------------------------- 找基址
static uintptr_t find_unityframework(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "UnityFramework")) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

// ---------------------------------------------------------------- 伤害 cave
// stp/ bl CalculateDamage / movz-movk x0=raw / orr x1 |= 0x10000 / ldp / ret
static void install_damage(uint64_t raw) {
    if (!gBase) { acegm_log(@"跳过 install_damage: 基址未就绪"); return; }
    uintptr_t cave = gBase + OFF_CAVE_DMG;
    uint32_t code[12];
    int n = 0;
    code[n++] = 0xA9BF7BFDu;                                  // stp x29,x30,[sp,#-16]!
    code[n++] = enc_bl(cave + 4, gBase + OFF_CALCDAMAGE);      // bl CalculateDamage
    code[n++] = enc_movz(0, (uint32_t)(raw & 0xFFFF), 0);
    for (int sh = 16; sh <= 48; sh += 16) {
        uint32_t part = (uint32_t)((raw >> sh) & 0xFFFF);
        if (part) code[n++] = enc_movk(0, part, sh);
    }
    code[n++] = 0xD2A00029u;                                  // movz x9,#1,lsl#16
    code[n++] = 0xAA090021u;                                  // orr x1,x1,x9  (秒杀位)
    code[n++] = 0xA8C17BFDu;                                  // ldp x29,x30,[sp],#16
    code[n++] = 0xD65F03C0u;                                  // ret
    patch_bytes(cave, code, (size_t)n * 4);
    uint32_t bl = enc_bl(gBase + OFF_CALLSITE, cave);
    patch_bytes(gBase + OFF_CALLSITE, &bl, 4);
    NSLog(@"[AceGM] 伤害已装: %llu (raw 0x%llx)", raw >> 16, raw);
}

static void uninstall_damage(void) {
    patch_bytes(gBase + OFF_CALLSITE, gOrigCallsite, 4);
}

// ---------------------------------------------------------------- 免伤 cave
static void install_hp(uint64_t raw) {
    if (!gBase) { acegm_log(@"跳过 install_hp: 基址未就绪"); return; }
    uintptr_t cave = gBase + OFF_CAVE_HP;
    uint32_t code[16];
    int n = 0;
    code[n++] = enc_movz(1, (uint32_t)(raw & 0xFFFF), 0);
    for (int sh = 16; sh <= 48; sh += 16) {
        uint32_t part = (uint32_t)((raw >> sh) & 0xFFFF);
        if (part) code[n++] = enc_movk(1, part, sh);
    }
    code[n++] = 0xA9BC5FF8u;  // stp x24,x23,[sp],#-64
    code[n++] = 0xA90157F6u;  // stp x22,x21,[sp,#16]
    code[n++] = 0xA9024FF4u;  // stp x20,x19,[sp,#32]
    code[n++] = 0xA9037BFDu;  // stp x29,x30,[sp,#48]
    code[n++] = 0x9100C3FDu;  // add x29,sp,#0x30
    code[n++] = 0xAA0103F4u;  // mov x20,x1
    int bidx = n;                                     // 先定下标，避免 n++ 求值顺序问题
    code[n++] = enc_b(cave + (uintptr_t)bidx * 4, gBase + OFF_SETHP + 0x18); // b entry+0x18
    patch_bytes(cave, code, (size_t)n * 4);
    uint32_t b = enc_b(gBase + OFF_SETHP, cave);
    patch_bytes(gBase + OFF_SETHP, &b, 4);
    NSLog(@"[AceGM] 血量锁已装: %llu", raw >> 16);
}

static void uninstall_hp(void) {
    patch_bytes(gBase + OFF_SETHP, gOrigSetHp, 4);
}

// ---------------------------------------------------------------- 解锁
typedef struct { uintptr_t off; uint32_t words[2]; } UnlockPatch;

static void apply_unlocks(BOOL on) {
    if (!gBase) { acegm_log(@"跳过 apply_unlocks: 基址未就绪"); return; }
    static const UnlockPatch tbl[] = {
        { OFF_IS_PILOT_UNLOCK, { 0x52800020u, 0xD65F03C0u } },  // mov w0,#1 ; ret
        { OFF_IS_SKIN_ACTIVE,  { 0x52800020u, 0xD65F03C0u } },
        { OFF_SKIN_STAR,       { 0x528000A0u, 0xD65F03C0u } },  // mov w0,#5 ; ret
        { OFF_IS_WEAPON,       { 0x52800020u, 0xD65F03C0u } },
        { OFF_IS_EXPLODE_OFF,  { 0x52800000u, 0xD65F03C0u } },  // mov w0,#0 ; ret
    };
    for (int i = 0; i < 5; i++) {
        uintptr_t a = gBase + tbl[i].off;
        if (on) patch_bytes(a, tbl[i].words, 8);
        else    patch_bytes(a, gOrigUnlocks[i], 8);
    }
    NSLog(@"[AceGM] 解锁 %@", on ? @"开" : @"关");
}

// ---------------------------------------------------------------- 错误码放行
// 0x7c8bdf4: cbz w1, <失败分支>  ->  nop（失败也走成功路径）
static void apply_error_pass(BOOL on) {
    if (!gBase) { acegm_log(@"跳过 apply_error_pass: 基址未就绪"); return; }
    uintptr_t a = gBase + OFF_ERR_CBZ;
    if (on) {
        uint32_t nop = 0xD503201Fu;
        patch_bytes(a, &nop, 4);
    } else {
        patch_bytes(a, gOrigErrCbz, 4);
    }
    NSLog(@"[AceGM] 错误码放行 %@", on ? @"开" : @"关");
}

// ---------------------------------------------------------------- GM 面板
@class AceGMPanel;
static UIView     *gHost  = nil;   // 面板/球的宿主（独立浮窗的 root view）
static AceGMPanel *gPanel = nil;
static UIButton   *gFab   = nil;
static UIWindow   *gWin   = nil;

@interface AceGMPanel : UIView
@property(nonatomic, strong) UILabel *dmgLabel;
@property(nonatomic, strong) UILabel *status;
@end

@implementation AceGMPanel

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.94];
        self.layer.cornerRadius = 12;
        self.layer.borderWidth = 1;
        self.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.28].CGColor;

        UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(12, 8, 216, 22)];
        title.text = @"AceGM v2 · 弹壳战机 1.6.0";
        title.textColor = [UIColor colorWithRed:0.4 green:1 blue:0.6 alpha:1];
        title.font = [UIFont boldSystemFontOfSize:14];
        [self addSubview:title];

        self.dmgLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 32, 216, 18)];
        self.dmgLabel.text = [NSString stringWithFormat:@"当前伤害 %llu", gDamageRaw >> 16];
        self.dmgLabel.textColor = [UIColor colorWithWhite:0.85 alpha:1];
        self.dmgLabel.font = [UIFont systemFontOfSize:12];
        [self addSubview:self.dmgLabel];

        [self addButton:@"设置伤害"       y:56  action:@selector(actDamage)];
        [self addButton:gHpOn     ? @"免伤: 开"     : @"免伤: 关"     y:92  action:@selector(actHp)];
        [self addButton:gUnlockOn ? @"全解锁: 开"   : @"全解锁: 关"   y:128 action:@selector(actUnlock)];
        [self addButton:gErrPassOn? @"错误放行: 开" : @"错误放行: 关" y:164 action:@selector(actErr)];
        [self addButton:@"重装全部补丁"   y:200 action:@selector(actReinstall)];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(12, 238, 216, 18)];
        self.status.text = gBase ? @"就绪" : @"补丁未装（等基址）";
        self.status.textColor = [UIColor colorWithWhite:0.75 alpha:1];
        self.status.font = [UIFont systemFontOfSize:11];
        [self addSubview:self.status];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
        [self addGestureRecognizer:pan];
    }
    return self;
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    if (g.state != UIGestureRecognizerStateChanged) return;
    CGPoint d = [g translationInView:self.superview];
    CGRect f = self.frame;
    f.origin.x += d.x;
    f.origin.y += d.y;
    self.frame = f;
    [g setTranslation:CGPointMake(0, 0) inView:self.superview];
}

- (void)addButton:(NSString *)t y:(CGFloat)y action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(12, y, 216, 32);
    [b setTitle:t forState:UIControlStateNormal];
    b.backgroundColor = [UIColor colorWithWhite:0.2 alpha:1];
    b.layer.cornerRadius = 7;
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:13];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:b];
    b.tag = (NSInteger)y;
}

- (UIButton *)buttonAtY:(CGFloat)y {
    for (UIView *v in self.subviews)
        if ([v isKindOfClass:[UIButton class]] && v.tag == (NSInteger)y) return (UIButton *)v;
    return nil;
}

// 键盘问题：非 key window 里的 UITextField 弹不出键盘 → 改用系统弹窗输入
- (void)actDamage {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"伤害值"
                                message:@"直接填数字，例如 8888000000"
                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.keyboardType = UIKeyboardTypeNumberPad;
        tf.text = [NSString stringWithFormat:@"%llu", gDamageRaw >> 16];
    }];
    [ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    __weak AceGMPanel *wk = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"应用" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        uint64_t v = strtoull(ac.textFields.firstObject.text.UTF8String, NULL, 10);
        if (v < 1) { wk.status.text = @"数值无效"; return; }
        gDamageRaw = v << 16;
        install_damage(gDamageRaw);
        wk.dmgLabel.text = [NSString stringWithFormat:@"当前伤害 %llu", v];
        wk.status.text = [NSString stringWithFormat:@"伤害已应用 = %llu", v];
    }]];
    UIViewController *vc = gWin.rootViewController;
    if (vc) [vc presentViewController:ac animated:YES completion:nil];
}

- (void)actHp {
    gHpOn = !gHpOn;
    if (gHpOn) install_hp(gHpRaw); else uninstall_hp();
    [[self buttonAtY:92] setTitle:gHpOn ? @"免伤: 开" : @"免伤: 关" forState:UIControlStateNormal];
}

- (void)actUnlock {
    gUnlockOn = !gUnlockOn;
    apply_unlocks(gUnlockOn);
    [[self buttonAtY:128] setTitle:gUnlockOn ? @"全解锁: 开" : @"全解锁: 关" forState:UIControlStateNormal];
}

- (void)actErr {
    gErrPassOn = !gErrPassOn;
    apply_error_pass(gErrPassOn);
    [[self buttonAtY:164] setTitle:gErrPassOn ? @"错误放行: 开" : @"错误放行: 关" forState:UIControlStateNormal];
}

- (void)actReinstall {
    if (!gBase) gBase = find_unityframework();
    install_damage(gDamageRaw);
    if (gHpOn) install_hp(gHpRaw);
    if (gUnlockOn) apply_unlocks(YES);
    if (gErrPassOn) apply_error_pass(YES);
    self.status.text = gBase ? @"已重装" : @"基址仍为空";
}
@end

// ---------------------------------------------------------------- 浮窗
// v2 关键：不走 [UIApplication windows]（iOS15+ scene 化后常为空），
// 自己建 UIWindow 绑 UIWindowScene，windowLevel 高于游戏；空白处 hitTest 穿透。
@interface AcePassView : UIView @end
@implementation AcePassView
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    return (v == self) ? nil : v;
}
@end

static UIWindowScene *current_scene(void) {
    UIWindowScene *fb = nil;
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)s;
        if (ws.activationState == UISceneActivationStateForegroundActive) return ws;
        if (!fb) fb = ws;
    }
    return fb;
}

@interface AceHelper : NSObject
+ (instancetype)shared;
- (void)toggleGM;
- (void)onFabPan:(UIPanGestureRecognizer *)g;
@end

@implementation AceHelper
+ (instancetype)shared {
    static AceHelper *h = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ h = [AceHelper new]; });
    return h;
}

- (void)toggleGM {
    if (!gHost) return;
    if (!gPanel) {
        CGSize s = gHost.bounds.size;
        CGFloat w = 240;
        gPanel = [[AceGMPanel alloc] initWithFrame:CGRectMake(16, s.height * 0.25, w, 266)];
        [gHost addSubview:gPanel];
        gPanel.hidden = NO;
        acegm_log(@"面板已打开");
    } else if (gPanel.superview != gHost) {
        [gHost addSubview:gPanel];
        gPanel.hidden = NO;
    } else {
        gPanel.hidden = !gPanel.hidden;
    }
}

- (void)onFabPan:(UIPanGestureRecognizer *)g {
    if (g.state != UIGestureRecognizerStateChanged) return;
    CGPoint d = [g translationInView:gFab.superview];
    CGRect f = gFab.frame;
    f.origin.x += d.x;
    f.origin.y += d.y;
    gFab.frame = f;
    [g setTranslation:CGPointMake(0, 0) inView:gFab.superview];
}
@end

// 建立独立浮窗并挂上悬浮球。返回 YES 表示球已经在屏幕上。
static BOOL ensure_ui(void) {
    UIWindowScene *scene = current_scene();
    if (!scene) return NO;

    if (!gWin || gWin.windowScene != scene) {
        gWin = [[UIWindow alloc] initWithWindowScene:scene];
        gWin.frame = scene.coordinateSpace.bounds;
        gWin.windowLevel = UIWindowLevelAlert + 100;
        gWin.backgroundColor = [UIColor clearColor];
        AcePassView *root = [[AcePassView alloc] initWithFrame:gWin.bounds];
        root.backgroundColor = [UIColor clearColor];
        UIViewController *vc = [[UIViewController alloc] init];
        vc.view = root;
        gWin.rootViewController = vc;
        gWin.hidden = NO;
        gHost = root;
        acegm_log(@"浮窗已建 level=%.0f size=%.0fx%.0f",
                  gWin.windowLevel, gWin.bounds.size.width, gWin.bounds.size.height);
    } else {
        gWin.hidden = NO;
        if (!gHost) gHost = gWin.rootViewController.view;
    }
    if (!gHost) return NO;

    if (!gFab) {
        CGSize s = gHost.bounds.size;
        gFab = [UIButton buttonWithType:UIButtonTypeCustom];
        gFab.frame = CGRectMake(s.width - 68, 130, 52, 52);
        gFab.backgroundColor = [UIColor colorWithRed:0 green:0.62 blue:0.32 alpha:0.9];
        gFab.layer.cornerRadius = 26;
        gFab.layer.borderWidth = 2;
        gFab.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.5].CGColor;
        [gFab setTitle:@"GM" forState:UIControlStateNormal];
        [gFab setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        gFab.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        [gFab addTarget:[AceHelper shared] action:@selector(toggleGM) forControlEvents:UIControlEventTouchUpInside];
        [gFab addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:[AceHelper shared] action:@selector(onFabPan:)]];
        [gHost addSubview:gFab];
        acegm_log(@"悬浮球已挂 x=%.0f y=%.0f", gFab.frame.origin.x, gFab.frame.origin.y);
    } else if (gFab.superview != gHost) {
        [gHost addSubview:gFab];
    }
    return YES;
}

// ---------------------------------------------------------------- 补丁
static void save_originals_once(void) {
    if (gSaved || !gBase) return;
    read_bytes(gBase + OFF_CALLSITE, gOrigCallsite, 4);
    read_bytes(gBase + OFF_SETHP,    gOrigSetHp, 4);
    read_bytes(gBase + OFF_ERR_CBZ,  gOrigErrCbz, 4);
    uintptr_t unl[5] = { OFF_IS_PILOT_UNLOCK, OFF_IS_SKIN_ACTIVE, OFF_SKIN_STAR,
                         OFF_IS_WEAPON, OFF_IS_EXPLODE_OFF };
    for (int i = 0; i < 5; i++) read_bytes(gBase + unl[i], gOrigUnlocks[i], 8);
    gSaved = YES;
}

static BOOL gPatched = NO;

static void try_patch(void) {
    if (gPatched) return;
    if (!gBase) gBase = find_unityframework();
    if (!gBase) return;
    save_originals_once();
    if (gDamageOn) install_damage(gDamageRaw);
    if (gHpOn)     install_hp(gHpRaw);
    if (gErrPassOn) apply_error_pass(YES);
    if (gUnlockOn)  apply_unlocks(YES);
    gPatched = YES;
    acegm_log(@"补丁全部就绪 base=0x%lx dmg=%llu", (unsigned long)gBase, gDamageRaw >> 16);
}

// ---------------------------------------------------------------- 入口
__attribute__((constructor))
static void acegm_init(void) {
    acegm_log(@"================ AceGM dylib loaded v2 ================");

    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *n) {
            if (!ensure_ui()) acegm_log(@"前台恢复：scene 仍未就绪");
        }];

        __block int tries = 0;
        NSTimer *t = [NSTimer timerWithTimeInterval:0.3 repeats:YES block:^(NSTimer *tm) {
            tries++;
            try_patch();
            if (ensure_ui()) {
                acegm_log(@"引导完成 第%d次尝试 base=%s", tries, gBase ? "OK" : "未找到");
                [tm invalidate];
            } else if (tries % 10 == 0) {
                acegm_log(@"等待 UIWindowScene… 第%d次", tries);
            }
            if (tries >= 400) { acegm_log(@"轮询120秒结束，放弃等 scene"); [tm invalidate]; }
        }];
        [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
    });
}
