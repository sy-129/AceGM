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

// CI 里由 make_avatar_h.py 生成（base64 的 156x156 PNG）。
// 本地没有该文件时自动跳过，球退回 "GM" 文字。
#if __has_include("avatar_data.h")
#import "avatar_data.h"
#define HAVE_AVATAR 1
#endif

// ---------------------------------------------------------------- 偏移表
// 全部为 UnityFramework 镜像内偏移（vmaddr==fileoff）
static const uintptr_t OFF_CALLSITE      = 0x64c59ac;  // bl CalculateDamage
static const uintptr_t OFF_CALCDAMAGE    = 0x64c5de8;  // CharacterComponentOnHit.CalculateDamage
static const uintptr_t OFF_CAVE_DMG      = 0xa8d1c48;  // 128B 全零，可执行
static const uintptr_t OFF_CAVE_HP       = 0x8ac760;   // 全零区
static const uintptr_t OFF_SETHP         = 0x67187b4;  // EntityHero.SetHp
static const uintptr_t OFF_ERR_CBZ       = 0x7c8bdf4;  // PilotMiddleController 回调 isOk 判定
static const uintptr_t OFF_RATE_SITE     = 0x6a7c1c0;  // GetAttackSpeed 尾部 and x0,x0,x0,asr#63（等于 mov，可覆盖）
static const uintptr_t OFF_CAVE_RATE     = 0xa8d1c88;  // 伤害 cave 后 64 字节，实测全零
static const uintptr_t OFF_IS_INVINCIBLE = 0x6658520;  // EntityCharacter.get_IsInvincible（4 调用点）
static const uintptr_t OFF_IS_IMMUNE     = 0x663E210;  // EntityCharacter.get_IsImmuneDamage（2 调用点）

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

static uint8_t gOrigRate[4];
static uint8_t gOrigInvincible[8];
static uint8_t gOrigImmune[8];
static int     gSpeedMul = 1;
static BOOL    gInvOn    = NO;
static BOOL    gCdOn     = NO;
static BOOL    gAutoPatch = YES;  // 写数据槽是安全的，恢复自动
static BOOL    gPatched   = NO;
static void    try_patch(void);   // 前置声明
static __weak UIWindow *gHostWin = nil;

// ---------------------------------------------------------------- 日志
// 同时写 NSLog 和 Documents/AceGM.log（用户不开 syslog 也能自证加载）
static NSMutableArray *gLogs = nil;

static void acegm_log(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[AceGM] %@", s);
    if (!gLogs) gLogs = [NSMutableArray array];
    @synchronized (gLogs) {
        [gLogs addObject:s];
        while (gLogs.count > 120) [gLogs removeObjectAtIndex:0];
    }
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

// ---------------------------------------------------------------- 数值槽
// 补丁已静态写进 IPA：cave 从 __DATA 段尾 bss padding 里读数值。
// dylib 只写这块可写内存，完全不碰代码页，绕开 codesign 校验。
// 槽布局: +0x00 伤害raw(FP16.16)  +0x08 攻速倍率
static const uintptr_t OFF_SLOT = 0xbcd7000;

static void write_slot(int idx, uint64_t v) {
    if (!gBase) { acegm_log(@"槽写入跳过: 基址未就绪"); return; }
    volatile uint64_t *p = (volatile uint64_t *)(gBase + OFF_SLOT + (uintptr_t)idx * 8);
    *p = v;
    acegm_log(@"槽[%d] = %llu", idx, v);
}

static void install_damage(uint64_t raw) { write_slot(0, raw); }
static void uninstall_damage(void)       { write_slot(0, 0); }
static void install_speed(int mul)       { gSpeedMul = mul; write_slot(1, (uint64_t)(mul > 1 ? mul : 0)); }
static void uninstall_speed(void)        { gSpeedMul = 1; write_slot(1, 0); }

// 解锁 / 错误放行 / 绝对无敌 都是静态包里的固定补丁，这里只回报状态
static void apply_unlocks(BOOL on)    { acegm_log(@"全解锁: 静态永久开启 (%d)", on); }
static void apply_error_pass(BOOL on) { acegm_log(@"错误放行: 本版未静态打进 (%d)", on); }
static void apply_invincible(BOOL on) { acegm_log(@"绝对无敌: 本版未静态打进 (%d)", on); }

// ---------------------------------------------------------------- 设置记忆
static void load_prefs(void) {
    NSUserDefaults *u = [NSUserDefaults standardUserDefaults];
    // 新键名：旧版存过 1 和溢出值，直接作废，从默认值起算
    if ([u objectForKey:@"nl2_dmg"]) {
        double d = [u doubleForKey:@"nl2_dmg"];
        if (d >= 1e5 && d <= 1e12) gDamageRaw = (uint64_t)d << 16;
    }
    if ([u objectForKey:@"nl2_speed"]) gSpeedMul = (int)[u integerForKey:@"nl2_speed"];
    gInvOn = [u boolForKey:@"nl2_inv"];
    gCdOn  = [u boolForKey:@"nl2_cd"];
    if (gSpeedMul < 1 || gSpeedMul > 20) gSpeedMul = 1;
    // 伤害兜底：低于 10 万视为脏数据，回到 8888M
    if ((gDamageRaw >> 16) < 100000ULL) gDamageRaw = 8888000000ULL << 16;
    acegm_log(@"读设置: 伤害=%llu 攻速=%dx", gDamageRaw >> 16, gSpeedMul);
}

static void save_prefs(void) {
    NSUserDefaults *u = [NSUserDefaults standardUserDefaults];
    [u setDouble:(double)(gDamageRaw >> 16) forKey:@"nl2_dmg"];
    [u setInteger:gSpeedMul forKey:@"nl2_speed"];
    [u setBool:gInvOn forKey:@"nl2_inv"];
    [u setBool:gCdOn  forKey:@"nl2_cd"];
    [u synchronize];
}

// ---------------------------------------------------------------- GM 面板
@class AceGMPanel;
static __weak UIView     *gHost  = nil;   // 面板/球的宿主（独立浮窗的 root view）
static AceGMPanel *gPanel = nil;
static UIButton   *gFab   = nil;

@interface AceGMPanel : UIView
@property(nonatomic, strong) UILabel  *dmgLabel;
@property(nonatomic, strong) UILabel  *spdLabel;
@property(nonatomic, strong) UILabel  *status;
@property(nonatomic, strong) UILabel  *typeLabel;
@property(nonatomic, strong) UISlider *dmgSlider;
@property(nonatomic, strong) UISlider *spdSlider;
@property(nonatomic, strong) UISwitch *invSwitch;
@property(nonatomic, strong) UISwitch *cdSwitch;
@end

@implementation AceGMPanel

// 1.23K / 4.56M / 8.89B
static NSString *fmt_num(uint64_t v) {
    if (v >= 1000000000ULL) return [NSString stringWithFormat:@"%.2fB", (double)v / 1e9];
    if (v >= 1000000ULL)    return [NSString stringWithFormat:@"%.2fM", (double)v / 1e6];
    if (v >= 1000ULL)       return [NSString stringWithFormat:@"%.1fK", (double)v / 1e3];
    return [NSString stringWithFormat:@"%llu", v];
}

// 伤害滑块 0~1 映射到 1e6 ~ 1e10（对数，低端够用高端能拉满）
static double slider_to_dmg(double pct) { return pow(10.0, 6.0 + pct * 4.0); }
static double dmg_to_slider(double v) {
    if (v < 1e6) v = 1e6;
    if (v > 1e10) v = 1e10;
    return (log10(v) - 6.0) / 4.0;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithWhite:0.07 alpha:0.95];
        self.layer.cornerRadius = 16;
        self.layer.borderWidth = 1;
        self.layer.borderColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:0.9].CGColor;

        UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 10, 228, 26)];
        title.text = @"奶龙牛逼";
        title.textColor = [UIColor colorWithRed:1 green:0.42 blue:0.30 alpha:1];
        title.font = [UIFont boldSystemFontOfSize:18];
        [self addSubview:title];

        self.dmgLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 44, 228, 20)];
        self.dmgLabel.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        self.dmgLabel.font = [UIFont systemFontOfSize:13];
        [self addSubview:self.dmgLabel];

        self.dmgSlider = [[UISlider alloc] initWithFrame:CGRectMake(16, 66, 228, 30)];
        self.dmgSlider.minimumValue = 0.0;
        self.dmgSlider.maximumValue = 1.0;
        self.dmgSlider.minimumTrackTintColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
        self.dmgSlider.maximumTrackTintColor = [UIColor colorWithWhite:0.3 alpha:1];
        self.dmgSlider.thumbTintColor = [UIColor whiteColor];
        [self.dmgSlider addTarget:self action:@selector(onDmgSlide:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.dmgSlider];

        self.spdLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 104, 228, 20)];
        self.spdLabel.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        self.spdLabel.font = [UIFont systemFontOfSize:13];
        [self addSubview:self.spdLabel];

        self.spdSlider = [[UISlider alloc] initWithFrame:CGRectMake(16, 126, 228, 30)];
        self.spdSlider.minimumValue = 1.0;
        self.spdSlider.maximumValue = 20.0;
        self.spdSlider.minimumTrackTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.spdSlider.maximumTrackTintColor = [UIColor colorWithWhite:0.3 alpha:1];
        self.spdSlider.thumbTintColor = [UIColor whiteColor];
        [self.spdSlider addTarget:self action:@selector(onSpdSlide:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.spdSlider];

        UILabel *invL = [[UILabel alloc] initWithFrame:CGRectMake(16, 162, 150, 30)];
        invL.text = @"无敌（仅自己）";
        invL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        invL.font = [UIFont systemFontOfSize:13];
        [self addSubview:invL];

        self.invSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 162, 51, 31)];
        self.invSwitch.onTintColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
        self.invSwitch.on = gInvOn;
        [self.invSwitch addTarget:self action:@selector(onInv:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.invSwitch];

        UILabel *cdL = [[UILabel alloc] initWithFrame:CGRectMake(16, 200, 150, 30)];
        cdL.text = @"无 CD（全局）";
        cdL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        cdL.font = [UIFont systemFontOfSize:13];
        [self addSubview:cdL];

        self.cdSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 200, 51, 31)];
        self.cdSwitch.onTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.cdSwitch.on = gCdOn;
        [self.cdSwitch addTarget:self action:@selector(onCd:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.cdSwitch];

        self.typeLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 236, 228, 18)];
        self.typeLabel.text = @"攻击者类型: -";
        self.typeLabel.textColor = [UIColor colorWithRed:1 green:0.8 blue:0.3 alpha:1];
        self.typeLabel.font = [UIFont systemFontOfSize:11];
        [self addSubview:self.typeLabel];

        UIButton *apply = [UIButton buttonWithType:UIButtonTypeSystem];
        apply.frame = CGRectMake(16, 262, 228, 38);
        [apply setTitle:@"重新写入数值" forState:UIControlStateNormal];
        apply.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1];
        apply.layer.cornerRadius = 10;
        [apply setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        apply.titleLabel.font = [UIFont boldSystemFontOfSize:14];
        [apply addTarget:self action:@selector(actReinstall) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:apply];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(16, 306, 228, 18)];
        self.status.text = gBase ? @"就绪" : @"等基址";
        self.status.textColor = [UIColor colorWithWhite:0.6 alpha:1];
        self.status.font = [UIFont systemFontOfSize:11];
        [self addSubview:self.status];

        [self refreshUI];
        [self startTypeWatch];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
        pan.minimumNumberOfTouches = 1;
        [self addGestureRecognizer:pan];
    }
    return self;
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    // 只在标题/空白区拖动，避免抢滑块的触摸
    CGPoint p = [g locationInView:self];
    if (g.state == UIGestureRecognizerStateBegan && p.y > 36) return;
    if (g.state != UIGestureRecognizerStateChanged) return;
    CGPoint d = [g translationInView:self.superview];
    CGRect f = self.frame;
    f.origin.x += d.x; f.origin.y += d.y;
    self.frame = f;
    [g setTranslation:CGPointMake(0, 0) inView:self.superview];
}

- (void)refreshUI {
    uint64_t v = gDamageRaw >> 16;
    self.dmgLabel.text = [NSString stringWithFormat:@"伤害  %@   (%llu)", fmt_num(v), v];
    self.spdLabel.text = [NSString stringWithFormat:@"攻速  %dx", gSpeedMul];
    self.dmgSlider.value = (float)dmg_to_slider((double)v);
    self.spdSlider.value = (float)gSpeedMul;
}

- (void)onDmgSlide:(UISlider *)sl {
    uint64_t v = (uint64_t)slider_to_dmg(sl.value);
    gDamageRaw = v << 16;
    install_damage(gDamageRaw);
    self.dmgLabel.text = [NSString stringWithFormat:@"伤害  %@   (%llu)", fmt_num(v), v];
    self.status.text = @"已写入";
    save_prefs();
}

- (void)onSpdSlide:(UISlider *)sl {
    int mul = (int)roundf(sl.value);
    if (mul < 1) mul = 1;
    if (mul > 20) mul = 20;
    install_speed(mul);
    self.spdLabel.text = [NSString stringWithFormat:@"攻速  %dx", mul];
    self.status.text = @"已写入";
    save_prefs();
}

- (void)startTypeWatch {
    NSTimer *t = [NSTimer timerWithTimeInterval:0.4 repeats:YES block:^(NSTimer *tm) {
        uint32_t v = 0;
        if (gBase) v = *(volatile uint32_t *)(gBase + OFF_SLOT + 0x20);
        NSString *s = @"-";
        switch (v) {
            case 0:  s = @"None(0)"; break;
            case 1:  s = @"Hero(1)"; break;
            case 2:  s = @"Monster(2)"; break;
            case 3:  s = @"Boss(3)"; break;
            case 4:  s = @"Npc(4)"; break;
            case 9:  s = @"WorldBoss(9)"; break;
            case 10: s = @"Elite(10)"; break;
            case 11: s = @"Bullet(11)"; break;
            default: break;
        }
        self.typeLabel.text = [NSString stringWithFormat:@"攻击者类型: %@ [%u]", s, v];
    }];
    [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
}

- (void)onInv:(UISwitch *)sw {
    gInvOn = sw.isOn;
    write_slot(3, gInvOn ? 1 : 0);
    self.status.text = gInvOn ? @"无敌已开（仅玩家）" : @"无敌已关";
    save_prefs();
}

- (void)onCd:(UISwitch *)sw {
    gCdOn = sw.isOn;
    write_slot(2, gCdOn ? 1 : 0);
    self.status.text = gCdOn ? @"无CD已开（含敌方）" : @"无CD已关";
    save_prefs();
}

- (void)actReinstall {
    if (!gBase) gBase = find_unityframework();
    install_damage(gDamageRaw);
    if (gSpeedMul > 1) install_speed(gSpeedMul);
    write_slot(2, gCdOn ? 1 : 0);
    write_slot(3, gInvOn ? 1 : 0);
    self.status.text = gBase ? @"已重装" : @"基址仍为空";
}
@end

// ---------------------------------------------------------------- 球图标
// 把 PNG 画进圆形、再把接近纯白的像素抠成透明，避免白底方块糊在游戏画面上
static UIImage *make_avatar_icon(CGFloat px) {
#ifdef HAVE_AVATAR
    NSData *d = [[NSData alloc] initWithBase64EncodedString:kAvatarB64 options:0];
    UIImage *src = d ? [UIImage imageWithData:d] : nil;
    if (!src || !src.CGImage) return nil;

    int w = (int)px, h = (int)px;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(NULL, w, h, 8, (size_t)w * 4, cs, kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(cs);
    if (!ctx) return nil;

    CGContextAddEllipseInRect(ctx, CGRectMake(0, 0, w, h));
    CGContextClip(ctx);
    CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
    CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), src.CGImage);

    uint8_t *px8 = (uint8_t *)CGBitmapContextGetData(ctx);
    if (px8) {
        for (int i = 0; i < w * h; i++) {
            uint8_t *q = px8 + (size_t)i * 4;
            if (q[0] > 236 && q[1] > 236 && q[2] > 236) q[3] = 0;
        }
    }

    CGImageRef cg = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    if (!cg) return nil;
    UIImage *out = [UIImage imageWithCGImage:cg scale:3.0 orientation:UIImageOrientationUp];
    CGImageRelease(cg);
    acegm_log(@"球图标已生成 %.0fx%.0f", out.size.width, out.size.height);
    return out;
#else
    return nil;
#endif
}

// ---------------------------------------------------------------- 浮窗
// v3：v2 自建的全屏高 level UIWindow 会挡住游戏自己的弹窗（用户协议「同意」点不动）。
// 改成把球和面板直接 addSubview 到游戏自己的 UIWindow 上，不建第二个窗口，零遮挡。
static BOOL      gMaintainStarted = NO;

static UIWindow *find_game_window(void) {
    NSMutableArray<UIWindow *> *cand = [NSMutableArray array];
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if (!w || w.hidden) continue;
            [cand addObject:w];
        }
    }
    for (UIWindow *w in cand) if (w.isKeyWindow) return w;
    return cand.count ? cand.firstObject : nil;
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
        gPanel = [[AceGMPanel alloc] initWithFrame:CGRectMake(16, s.height * 0.11, 260, 332)];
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

- (void)onFabLong:(UILongPressGestureRecognizer *)g {
    if (g.state != UIGestureRecognizerStateBegan) return;
    NSString *txt = gLogs ? [gLogs componentsJoinedByString:@"\n"] : @"(无日志)";
    UIPasteboard.generalPasteboard.string = txt;
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"日志已复制"
                                message:[NSString stringWithFormat:@"共 %lu 条，粘贴发给我\n\n%@",
                                         (unsigned long)gLogs.count,
                                         txt.length > 600 ? [txt substringFromIndex:txt.length - 600] : txt]
                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
    UIViewController *vc = gHostWin.rootViewController;
    if (vc) [vc presentViewController:ac animated:YES completion:nil];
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

static BOOL ensure_ui(void);   // 前置声明

// 每秒兜一次：游戏切场景/重建 window 后球会丢，重新挂回去并提到最上层
static void start_maintain(void) {
    if (gMaintainStarted) return;
    gMaintainStarted = YES;
    NSTimer *t = [NSTimer timerWithTimeInterval:1.5 repeats:YES block:^(NSTimer *tm) {
        if (!gFab || !gFab.superview || gFab.superview != gHostWin) {
            if (!ensure_ui()) return;
        }
        if (gHostWin) [gHostWin bringSubviewToFront:gFab];
        if (gPanel && !gPanel.hidden && gPanel.superview != gHostWin && gHostWin)
            [gHostWin addSubview:gPanel];
    }];
    [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
}

// 把球挂到游戏 window 上。返回 YES 表示球已经在屏幕上。
static BOOL ensure_ui(void) {
    UIWindow *host = find_game_window();
    if (!host) return NO;
    gHostWin = host;
    gHost = host;                      // 球和面板的父视图就是游戏 window 本身
    CGSize sz = host.bounds.size;
    if (gFab == nil) {
        gFab = [UIButton buttonWithType:UIButtonTypeCustom];
        gFab.frame = CGRectMake(sz.width - 68, 130, 52, 52);
        gFab.backgroundColor = [UIColor colorWithRed:0 green:0.62 blue:0.32 alpha:0.9];
        gFab.layer.cornerRadius = 26;
        gFab.layer.borderWidth = 2;
        gFab.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.5].CGColor;
        UIImage *icon = make_avatar_icon(156);
        if (icon) {
            [gFab setImage:icon forState:UIControlStateNormal];
            gFab.backgroundColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1.0];
            gFab.clipsToBounds = YES;
            gFab.layer.borderWidth = 2;
            gFab.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.65].CGColor;
            gFab.layer.cornerRadius = 26;
        } else {
            [gFab setTitle:@"龙" forState:UIControlStateNormal];
            [gFab setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
            gFab.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        }
        [gFab addTarget:[AceHelper shared] action:@selector(toggleGM) forControlEvents:UIControlEventTouchUpInside];
        [gFab addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:[AceHelper shared] action:@selector(onFabPan:)]];
        UILongPressGestureRecognizer *lp = [[UILongPressGestureRecognizer alloc] initWithTarget:[AceHelper shared] action:@selector(onFabLong:)];
        lp.minimumPressDuration = 1.0;
        [gFab addGestureRecognizer:lp];
        [host addSubview:gFab];
        acegm_log(@"悬浮球已挂到游戏 window x=%.0f y=%.0f", gFab.frame.origin.x, gFab.frame.origin.y);
    } else if (gFab.superview != host) {
        [host addSubview:gFab];
    } else {
        [host bringSubviewToFront:gFab];
    }
    start_maintain();
    return YES;
}

// ---------------------------------------------------------------- 补丁
static void save_originals_once(void) {
    if (gSaved || !gBase) return;
    read_bytes(gBase + OFF_CALLSITE, gOrigCallsite, 4);
    read_bytes(gBase + OFF_SETHP,    gOrigSetHp, 4);
    read_bytes(gBase + OFF_ERR_CBZ,  gOrigErrCbz, 4);
    read_bytes(gBase + OFF_RATE_SITE, gOrigRate, 4);
    read_bytes(gBase + OFF_IS_INVINCIBLE, gOrigInvincible, 8);
    read_bytes(gBase + OFF_IS_IMMUNE, gOrigImmune, 8);
    uintptr_t unl[5] = { OFF_IS_PILOT_UNLOCK, OFF_IS_SKIN_ACTIVE, OFF_SKIN_STAR,
                         OFF_IS_WEAPON, OFF_IS_EXPLODE_OFF };
    for (int i = 0; i < 5; i++) read_bytes(gBase + unl[i], gOrigUnlocks[i], 8);
    gSaved = YES;
}

static void try_patch(void) {
    if (gPatched) return;
    if (!gAutoPatch) return;
    if (!gBase) gBase = find_unityframework();
    if (!gBase) return;
    save_originals_once();
    if (gDamageOn) install_damage(gDamageRaw);
    if (gSpeedMul > 1) install_speed(gSpeedMul);
    if (gInvOn)    apply_invincible(YES);
    if (gErrPassOn) apply_error_pass(YES);
    if (gUnlockOn)  apply_unlocks(YES);
    gPatched = YES;
    acegm_log(@"补丁全部就绪 base=0x%lx dmg=%llu", (unsigned long)gBase, gDamageRaw >> 16);
}

// ---------------------------------------------------------------- 入口
__attribute__((constructor))
static void acegm_init(void) {
    acegm_log(@"================ AceGM dylib loaded v13 ================");

    dispatch_async(dispatch_get_main_queue(), ^{
        load_prefs();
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
