//
//  AceGM.m — 弹壳战机 1.6.0 (com.survivor.acecn) 注入式 GM 动态库
//  目标包 SHA-256: 8ba43f4862f2a1c5c99005b97bca8f7d98aa9c471cf5363209fd483f5f3c503a
//  不依赖 CydiaSubstrate / fishhook：dyld 找基址 + mprotect + 手写 AArch64
//

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

// ---------------- 偏移（UnityFramework 镜像内，vmaddr==fileoff）----------------
static const uintptr_t OFF_CALLSITE   = 0x64c59ac;  // bl CalculateDamage
static const uintptr_t OFF_CALCDAMAGE = 0x64c5de8;
static const uintptr_t OFF_CAVE_DMG   = 0xa8d1c48;  // 128B 全零可执行
static const uintptr_t OFF_CAVE_HP    = 0x8ac760;   // 全零区
static const uintptr_t OFF_SETHP      = 0x67187b4;  // EntityHero.SetHp
static const uintptr_t OFF_ERR_CBZ    = 0x7c8bdf4;  // Pilot 回调 isOk 判定
static const uintptr_t OFF_PILOT_UNLOCK = 0x75d2a94;
static const uintptr_t OFF_SKIN_ACTIVE  = 0x75dba30;
static const uintptr_t OFF_SKIN_STAR    = 0x75dbad0;
static const uintptr_t OFF_WEAPON       = 0x769c0d0;
static const uintptr_t OFF_EXPLODE_OFF  = 0x6462768;

// ---------------- 状态 ----------------
static uintptr_t gBase = 0;
static unsigned long long gDamageRaw = 8888000000ULL << 16;
static unsigned long long gHpRaw     = 999999999ULL << 16;
static int gDmgOn = 1, gHpOn = 1, gUnlockOn = 0, gErrOn = 0;

static unsigned char gOrigCall[4], gOrigSetHp[4], gOrigErr[4];
static unsigned char gOrigUnlock[5][8];

static const uintptr_t gUnlockOff[5] = { OFF_PILOT_UNLOCK, OFF_SKIN_ACTIVE, OFF_SKIN_STAR, OFF_WEAPON, OFF_EXPLODE_OFF };
static const unsigned int gUnlockWord[5][2] = {
    {0x52800020u, 0xD65F03C0u},  // mov w0,#1 ; ret
    {0x52800020u, 0xD65F03C0u},
    {0x528000A0u, 0xD65F03C0u},  // mov w0,#5 ; ret
    {0x52800020u, 0xD65F03C0u},
    {0x52800000u, 0xD65F03C0u}   // mov w0,#0 ; ret
};

// ---------------- 原语 ----------------
static void patch_bytes(uintptr_t addr, const void *bytes, size_t len) {
    if (!addr) return;
    size_t ps = (size_t)getpagesize();
    uintptr_t page = addr & ~(ps - 1);
    size_t span = ((addr + len - page) + ps - 1) & ~(ps - 1);
    if (mprotect((void *)page, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        NSLog(@"[AceGM] mprotect failed @0x%lx errno=%d", (unsigned long)addr, errno);
        return;
    }
    memcpy((void *)addr, bytes, len);
    sys_icache_invalidate((void *)addr, len);
}

static unsigned int enc_movz(int rd, unsigned int imm16, int shift) {
    return 0xD2800000u | (((unsigned int)(shift / 16)) << 21) | ((imm16 & 0xFFFF) << 5) | (unsigned int)rd;
}
static unsigned int enc_movk(int rd, unsigned int imm16, int shift) {
    return 0xF2800000u | (((unsigned int)(shift / 16)) << 21) | ((imm16 & 0xFFFF) << 5) | (unsigned int)rd;
}
static unsigned int enc_bl(uintptr_t from, uintptr_t to) {
    long long off = ((long long)to - (long long)from) >> 2;
    return 0x94000000u | ((unsigned int)off & 0x3FFFFFFu);
}
static unsigned int enc_b(uintptr_t from, uintptr_t to) {
    long long off = ((long long)to - (long long)from) >> 2;
    return 0x14000000u | ((unsigned int)off & 0x3FFFFFFu);
}

static uintptr_t find_uf(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "UnityFramework")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

// ---------------- 伤害 cave ----------------
static void install_damage(unsigned long long raw) {
    uintptr_t cave = gBase + OFF_CAVE_DMG;
    unsigned int code[12];
    int n = 0;
    code[n++] = 0xA9BF7BFDu;                              // stp x29,x30,[sp,#-16]!
    code[n++] = enc_bl(cave + 4, gBase + OFF_CALCDAMAGE);  // bl CalculateDamage
    code[n++] = enc_movz(0, (unsigned int)(raw & 0xFFFF), 0);
    for (int sh = 16; sh <= 48; sh += 16) {
        unsigned int p = (unsigned int)((raw >> sh) & 0xFFFF);
        if (p) code[n++] = enc_movk(0, p, sh);
    }
    code[n++] = 0xD2A00029u;  // movz x9,#1,lsl#16
    code[n++] = 0xAA090021u;  // orr x1,x1,x9 (秒杀位)
    code[n++] = 0xA8C17BFDu;  // ldp x29,x30,[sp],#16
    code[n++] = 0xD65F03C0u;  // ret
    patch_bytes(cave, code, (size_t)n * 4);
    unsigned int bl = enc_bl(gBase + OFF_CALLSITE, cave);
    patch_bytes(gBase + OFF_CALLSITE, &bl, 4);
    gDmgOn = 1;
    NSLog(@"[AceGM] damage=%llu", raw >> 16);
}

static void uninstall_damage(void) {
    patch_bytes(gBase + OFF_CALLSITE, gOrigCall, 4);
    gDmgOn = 0;
}

// ---------------- 血量 cave ----------------
static void install_hp(unsigned long long raw) {
    uintptr_t cave = gBase + OFF_CAVE_HP;
    unsigned int code[16];
    int n = 0;
    code[n++] = enc_movz(1, (unsigned int)(raw & 0xFFFF), 0);
    for (int sh = 16; sh <= 48; sh += 16) {
        unsigned int p = (unsigned int)((raw >> sh) & 0xFFFF);
        if (p) code[n++] = enc_movk(1, p, sh);
    }
    code[n++] = 0xA9BC5FF8u;  // stp x24,x23,[sp],#-64
    code[n++] = 0xA90157F6u;  // stp x22,x21,[sp,#16]
    code[n++] = 0xA9024FF4u;  // stp x20,x19,[sp,#32]
    code[n++] = 0xA9037BFDu;  // stp x29,x30,[sp,#48]
    code[n++] = 0x9100C3FDu;  // add x29,sp,#0x30
    code[n++] = 0xAA0103F4u;  // mov x20,x1
    int bidx = n;
    code[n++] = enc_b(cave + (uintptr_t)bidx * 4, gBase + OFF_SETHP + 0x18);
    patch_bytes(cave, code, (size_t)n * 4);
    unsigned int b = enc_b(gBase + OFF_SETHP, cave);
    patch_bytes(gBase + OFF_SETHP, &b, 4);
    gHpOn = 1;
    NSLog(@"[AceGM] hp=%llu", raw >> 16);
}

static void uninstall_hp(void) {
    patch_bytes(gBase + OFF_SETHP, gOrigSetHp, 4);
    gHpOn = 0;
}

// ---------------- 解锁 / 错误放行 ----------------
static void apply_unlocks(int on) {
    for (int i = 0; i < 5; i++) {
        uintptr_t a = gBase + gUnlockOff[i];
        patch_bytes(a, on ? &gUnlockWord[i][0] : &gOrigUnlock[i][0], 8);
    }
    gUnlockOn = on;
}

static void apply_err(int on) {
    if (on) { unsigned int nop = 0xD503201Fu; patch_bytes(gBase + OFF_ERR_CBZ, &nop, 4); }
    else    { patch_bytes(gBase + OFF_ERR_CBZ, gOrigErr, 4); }
    gErrOn = on;
}

// ---------------- 面板 ----------------
@interface AceGMPanel : UIView
@property (nonatomic, strong) UITextField *dmgField;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) NSMutableArray *btns;
@end

static AceGMPanel *gPanel = nil;
static UIButton *gFab = nil;

@implementation AceGMPanel

- (UIButton *)mkBtn:(NSString *)t y:(CGFloat)y sel:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(12, y, 196, 32);
    [b setTitle:t forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.backgroundColor = [UIColor colorWithWhite:0.22 alpha:1];
    b.layer.cornerRadius = 7;
    b.titleLabel.font = [UIFont systemFontOfSize:13];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:b];
    return b;
}

- (instancetype)initWithFrame:(CGRect)f {
    self = [super initWithFrame:f];
    if (!self) return nil;
    self.backgroundColor = [UIColor colorWithWhite:0.09 alpha:0.94];
    self.layer.cornerRadius = 12;

    UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(12, 8, 200, 22)];
    t.text = @"AceGM 1.6.0";
    t.textColor = [UIColor colorWithRed:0.4 green:1 blue:0.6 alpha:1];
    t.font = [UIFont boldSystemFontOfSize:14];
    [self addSubview:t];

    _dmgField = [[UITextField alloc] initWithFrame:CGRectMake(12, 36, 196, 30)];
    _dmgField.text = @"8888000000";
    _dmgField.keyboardType = UIKeyboardTypeNumberPad;
    _dmgField.textColor = [UIColor whiteColor];
    _dmgField.borderStyle = UITextBorderStyleRoundedRect;
    _dmgField.font = [UIFont systemFontOfSize:13];
    [self addSubview:_dmgField];

    _btns = [NSMutableArray array];
    [_btns addObject:[self mkBtn:@"应用伤害" y:72 sel:@selector(actDmg)]];
    [_btns addObject:[self mkBtn:(gHpOn ? @"免伤: 开" : @"免伤: 关") y:110 sel:@selector(actHp)]];
    [_btns addObject:[self mkBtn:(gUnlockOn ? @"全解锁: 开" : @"全解锁: 关") y:148 sel:@selector(actUnlock)]];
    [_btns addObject:[self mkBtn:(gErrOn ? @"错误放行: 开" : @"错误放行: 关") y:186 sel:@selector(actErr)]];
    [_btns addObject:[self mkBtn:@"重装补丁" y:224 sel:@selector(actReinstall)]];

    _status = [[UILabel alloc] initWithFrame:CGRectMake(12, 262, 196, 18)];
    _status.text = @"就绪";
    _status.textColor = [UIColor colorWithWhite:0.75 alpha:1];
    _status.font = [UIFont systemFontOfSize:11];
    [self addSubview:_status];
    return self;
}

- (void)actDmg {
    unsigned long long v = strtoull(_dmgField.text.UTF8String, NULL, 10);
    if (v < 1) { _status.text = @"数值无效"; return; }
    gDamageRaw = v << 16;
    install_damage(gDamageRaw);
    _status.text = [NSString stringWithFormat:@"伤害=%llu", v];
}
- (void)actHp {
    if (gHpOn) { uninstall_hp(); [[_btns objectAtIndex:1] setTitle:@"免伤: 关" forState:UIControlStateNormal]; }
    else       { install_hp(gHpRaw); [[_btns objectAtIndex:1] setTitle:@"免伤: 开" forState:UIControlStateNormal]; }
}
- (void)actUnlock {
    apply_unlocks(!gUnlockOn);
    [[_btns objectAtIndex:2] setTitle:(gUnlockOn ? @"全解锁: 开" : @"全解锁: 关") forState:UIControlStateNormal];
}
- (void)actErr {
    apply_err(!gErrOn);
    [[_btns objectAtIndex:3] setTitle:(gErrOn ? @"错误放行: 开" : @"错误放行: 关") forState:UIControlStateNormal];
}
- (void)actReinstall {
    install_damage(gDamageRaw);
    if (gHpOn) install_hp(gHpRaw);
    apply_unlocks(gUnlockOn);
    apply_err(gErrOn);
    _status.text = @"已重装";
}
- (void)touchesMoved:(NSSet *)touches withEvent:(UIEvent *)e {
    UITouch *t = [touches anyObject];
    CGPoint p = [t locationInView:self.superview];
    CGPoint q = [t previousLocationInView:self.superview];
    CGRect r = self.frame;
    r.origin.x += p.x - q.x;
    r.origin.y += p.y - q.y;
    self.frame = r;
}
@end

@interface AceFab : UIButton
@end
@implementation AceFab
- (void)onTap {
    UIWindow *w = self.window;
    if (!gPanel) {
        gPanel = [[AceGMPanel alloc] initWithFrame:CGRectMake(20, 160, 220, 290)];
        [w addSubview:gPanel];
    } else {
        gPanel.hidden = !gPanel.hidden;
    }
}
@end

static void show_fab(void) {
    UIWindow *win = nil;
    NSArray *ws = [UIApplication sharedApplication].windows;
    for (UIWindow *w in ws) { if (w.isKeyWindow) { win = w; break; } }
    if (!win && ws.count) win = [ws objectAtIndex:0];
    if (!win || gFab) return;
    gFab = [AceFab buttonWithType:UIButtonTypeCustom];
    gFab.frame = CGRectMake(win.bounds.size.width - 64, 130, 48, 48);
    gFab.backgroundColor = [UIColor colorWithRed:0 green:0.6 blue:0.3 alpha:0.85];
    gFab.layer.cornerRadius = 24;
    [gFab setTitle:@"GM" forState:UIControlStateNormal];
    [gFab setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [gFab addTarget:gFab action:@selector(onTap) forControlEvents:UIControlEventTouchUpInside];
    [win addSubview:gFab];
}

// ---------------- 入口 ----------------
__attribute__((constructor))
static void acegm_init(void) {
    gBase = find_uf();
    if (!gBase) { NSLog(@"[AceGM] UnityFramework not found"); return; }
    NSLog(@"[AceGM] base=0x%lx", (unsigned long)gBase);

    memcpy(gOrigCall,  (const void *)(gBase + OFF_CALLSITE), 4);
    memcpy(gOrigSetHp, (const void *)(gBase + OFF_SETHP), 4);
    memcpy(gOrigErr,   (const void *)(gBase + OFF_ERR_CBZ), 4);
    for (int i = 0; i < 5; i++) memcpy(gOrigUnlock[i], (const void *)(gBase + gUnlockOff[i]), 8);

    install_damage(gDamageRaw);
    install_hp(gHpRaw);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ show_fab(); });
}
