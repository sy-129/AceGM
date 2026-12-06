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
static BOOL    gAutoPatch = NO;   // 诊断版：默认不自动打补丁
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

// ---------------------------------------------------------------- 攻速倍率
// GetAttackSpeed 尾部 0x6a7c1c0 是 and x0,x0,x0,asr#63（自赋值，等价 mov），
// 覆盖成 b cave，cave 里先乘倍率再把原函数剩下的恢复指令原样跑完。
// 返回值是 FP16.16 定点，乘整数倍率不改变标度。
static void install_speed(int mul) {
    if (!gBase) { acegm_log(@"跳过 install_speed: 基址未就绪"); return; }
    if (mul < 1) mul = 1;
    uintptr_t cave = gBase + OFF_CAVE_RATE;
    uint32_t code[9];
    code[0] = enc_movz(9, (uint32_t)mul, 0);   // movz x9,#mul
    code[1] = 0x9B097C00u;                     // mul  x0,x0,x9
    code[2] = 0x8AA0FC00u;                     // bic  x0,x0,x0,asr#63  ← 原指令 max(x0,0)，必须保留
    code[3] = 0xA9447BFDu;                     // ldp  x29,x30,[sp,#64]
    code[4] = 0xA9434FF4u;                     // ldp  x20,x19,[sp,#48]
    code[5] = 0xA94257F6u;                     // ldp  x22,x21,[sp,#32]
    code[6] = 0xA9415FF8u;                     // ldp  x24,x23,[sp,#16]
    code[7] = 0x910143FFu;                     // add  sp,sp,#0x50
    code[8] = 0xD65F03C0u;                     // ret
    patch_bytes(cave, code, 36);
    uint32_t b = enc_b(gBase + OFF_RATE_SITE, cave);
    patch_bytes(gBase + OFF_RATE_SITE, &b, 4);
    gSpeedMul = mul;
    acegm_log(@"攻速倍率 = %dx", mul);
}

static void uninstall_speed(void) {
    if (!gBase) return;
    patch_bytes(gBase + OFF_RATE_SITE, gOrigRate, 4);
    acegm_log(@"攻速倍率已还原");
}

// ---------------------------------------------------------------- 绝对无敌
// get_IsInvincible / get_IsImmuneDamage 直接返回 true，连伤害判定都跳过
static void apply_invincible(BOOL on) {
    if (!gBase) { acegm_log(@"跳过 apply_invincible: 基址未就绪"); return; }
    static const uint32_t yes[2] = { 0x52800020u, 0xD65F03C0u };  // mov w0,#1 ; ret
    patch_bytes(gBase + OFF_IS_INVINCIBLE, on ? yes : gOrigInvincible, 8);
    patch_bytes(gBase + OFF_IS_IMMUNE,     on ? yes : gOrigImmune,     8);
    gInvOn = on;
    acegm_log(@"绝对无敌 %@", on ? @"开" : @"关");
}

// ---------------------------------------------------------------- 设置记忆
static void load_prefs(void) {
    NSUserDefaults *u = [NSUserDefaults standardUserDefaults];
    if ([u objectForKey:@"nl_dmg"])    gDamageRaw = (uint64_t)[u integerForKey:@"nl_dmg"] << 16;
    if ([u objectForKey:@"nl_speed"])  gSpeedMul  = (int)[u integerForKey:@"nl_speed"];
    if ([u objectForKey:@"nl_hp"])     gHpOn      = [u boolForKey:@"nl_hp"];
    if ([u objectForKey:@"nl_inv"])    gInvOn     = [u boolForKey:@"nl_inv"];
    if ([u objectForKey:@"nl_unlock"]) gUnlockOn  = [u boolForKey:@"nl_unlock"];
    if ([u objectForKey:@"nl_err"])    gErrPassOn = [u boolForKey:@"nl_err"];
    if (gSpeedMul < 1) gSpeedMul = 1;
    acegm_log(@"读设置: 伤害=%llu 攻速=%dx 免伤=%d 无敌=%d 解锁=%d 放行=%d",
              gDamageRaw >> 16, gSpeedMul, gHpOn, gInvOn, gUnlockOn, gErrPassOn);
}

static void save_prefs(void) {
    NSUserDefaults *u = [NSUserDefaults standardUserDefaults];
    [u setInteger:(NSInteger)(gDamageRaw >> 16) forKey:@"nl_dmg"];
    [u setInteger:gSpeedMul  forKey:@"nl_speed"];
    [u setBool:gHpOn         forKey:@"nl_hp"];
    [u setBool:gInvOn        forKey:@"nl_inv"];
    [u setBool:gUnlockOn     forKey:@"nl_unlock"];
    [u setBool:gErrPassOn    forKey:@"nl_err"];
    [u synchronize];
}

// ---------------------------------------------------------------- GM 面板
@class AceGMPanel;
static __weak UIView     *gHost  = nil;   // 面板/球的宿主（独立浮窗的 root view）
static AceGMPanel *gPanel = nil;
static UIButton   *gFab   = nil;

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
        title.text = @"奶龙牛逼";
        title.textColor = [UIColor colorWithRed:0.4 green:1 blue:0.6 alpha:1];
        title.font = [UIFont boldSystemFontOfSize:17];
        [self addSubview:title];

        self.dmgLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 32, 216, 18)];
        self.dmgLabel.text = [NSString stringWithFormat:@"当前伤害 %llu", gDamageRaw >> 16];
        self.dmgLabel.textColor = [UIColor colorWithWhite:0.85 alpha:1];
        self.dmgLabel.font = [UIFont systemFontOfSize:12];
        [self addSubview:self.dmgLabel];

        [self addButton:@"安装补丁（手动）" y:56  action:@selector(actPatch)];
        [self addButton:@"设置伤害"       y:92  action:@selector(actDamage)];
        [self addButton:[self speedTitle]  y:128 action:@selector(actSpeed)];
        [self addButton:gHpOn     ? @"免伤: 开"     : @"免伤: 关"     y:164 action:@selector(actHp)];
        [self addButton:gInvOn    ? @"绝对无敌: 开" : @"绝对无敌: 关" y:200 action:@selector(actInv)];
        [self addButton:gUnlockOn ? @"全解锁: 开"   : @"全解锁: 关"   y:236 action:@selector(actUnlock)];
        [self addButton:gErrPassOn? @"错误放行: 开" : @"错误放行: 关" y:272 action:@selector(actErr)];
        [self addButton:@"重装全部补丁"   y:308 action:@selector(actReinstall)];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(12, 346, 216, 18)];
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
        save_prefs();
    }]];
    UIViewController *vc = gHostWin.rootViewController;
    if (vc) [vc presentViewController:ac animated:YES completion:nil];
}

- (void)actPatch {
    gAutoPatch = YES;
    gPatched = NO;
    try_patch();
    self.status.text = gBase ? @"补丁已装" : @"基址未就绪";
}

- (NSString *)speedTitle {
    return [NSString stringWithFormat:@"攻速: %dx", gSpeedMul];
}

- (void)actSpeed {
    int next = 1;
    if (gSpeedMul == 1) next = 2;
    else if (gSpeedMul == 2) next = 5;
    else if (gSpeedMul == 5) next = 10;
    else next = 1;
    if (next == 1) uninstall_speed(); else install_speed(next);
    [[self buttonAtY:128] setTitle:[self speedTitle] forState:UIControlStateNormal];
    save_prefs();
}

- (void)actInv {
    apply_invincible(!gInvOn);
    [[self buttonAtY:200] setTitle:gInvOn ? @"绝对无敌: 开" : @"绝对无敌: 关" forState:UIControlStateNormal];
    save_prefs();
}

- (void)actHp {
    gHpOn = !gHpOn;
    if (gHpOn) install_hp(gHpRaw); else uninstall_hp();
    [[self buttonAtY:164] setTitle:gHpOn ? @"免伤: 开" : @"免伤: 关" forState:UIControlStateNormal];
    save_prefs();
}

- (void)actUnlock {
    gUnlockOn = !gUnlockOn;
    apply_unlocks(gUnlockOn);
    [[self buttonAtY:236] setTitle:gUnlockOn ? @"全解锁: 开" : @"全解锁: 关" forState:UIControlStateNormal];
    save_prefs();
}

- (void)actErr {
    gErrPassOn = !gErrPassOn;
    apply_error_pass(gErrPassOn);
    [[self buttonAtY:272] setTitle:gErrPassOn ? @"错误放行: 开" : @"错误放行: 关" forState:UIControlStateNormal];
    save_prefs();
}

- (void)actReinstall {
    if (!gBase) gBase = find_unityframework();
    install_damage(gDamageRaw);
    if (gHpOn) install_hp(gHpRaw);
    if (gUnlockOn) apply_unlocks(YES);
    if (gErrPassOn) apply_error_pass(YES);
    if (gInvOn) apply_invincible(YES);
    if (gSpeedMul > 1) install_speed(gSpeedMul);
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
        gPanel = [[AceGMPanel alloc] initWithFrame:CGRectMake(16, s.height * 0.14, 240, 372)];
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
    if (gHpOn)     install_hp(gHpRaw);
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
    acegm_log(@"================ AceGM dylib loaded v6 ================");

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
