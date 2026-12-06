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
#include <dlfcn.h>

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

// ---- v15 新增：飞机尺寸（视觉缩放）
static const uintptr_t OFF_HERO_IS         = 0x6690720; // EntityCharacter.get_IsHero
static const uintptr_t OFF_SCALE_ADR       = 0x662d7c8; // GetCurrentRenderScale 内 adrp x19,0xba55000
static const uintptr_t OFF_SCALE_ENTRY     = 0x662d7b8; // GetCurrentRenderScale 入口（仅供日志）
static const uintptr_t OFF_CAVE_SCALE      = 0xa8d1cb4; // 紧接伤害 cave 后，实测连续 9036B 全零

// ---- v15 新增：解锁补全（PlaneSkinManager 的四个资格判定）
static const uintptr_t OFF_ALLOW_SKIN_UNLOCK  = 0x75e1f7c; // AllowAirplaneSkinUnlock
static const uintptr_t OFF_ALLOW_SKIN_UPGRADE = 0x75e2154; // AllowAirplaneSkinUpgrade
static const uintptr_t OFF_SKIN_ACT_OK        = 0x75de9a4; // IsSkinActiveAvailable
static const uintptr_t OFF_SKIN_UP_OK         = 0x75dec74; // IsSkinUpStarAvailable

// ---- v15 新增：错误静默（全协议栈兜底）
static const uintptr_t OFF_RESCODE_GET     = 0x702079c; // CommonResponse.get_ResCode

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
static BOOL    gImmuneOn = NO;   // 绝对免伤四合一（控制/debuff/选中/穿透）
static BOOL    gAutoPatch = YES;  // 写数据槽是安全的，恢复自动
static BOOL    gPatched   = NO;
static void    try_patch(void);   // 前置声明
static __weak UIWindow *gHostWin = nil;

// ---- v15 新增状态
static uint8_t  gOrigScaleAdr[4];      // GetCurrentRenderScale 里被换掉的 adrp
static uint8_t  gOrigUnlocks4[4][8];   // 四个资格判定原位
static uint8_t  gOrigResCode[8];       // get_ResCode 原位
static BOOL     gScalePatched = NO;
static BOOL     gUnlocksPatched = NO;
static BOOL     gErrPatched = NO;
static double   gScaleVal = 0.30;      // 0.05 ~ 1.00，0 = 关闭

// ---- 静态 cave 驱动的新开关（只写数据槽，不改代码页）
static BOOL     gWingOn   = NO;        // 翅膀能量常满   → 槽 +0x50
static BOOL     gBatterOn = NO;        // 连击/充能满     → 槽 +0x58 / +0x60
static uint64_t gBatterVal = 999;      // 连击返回值
static double   gTimeScale = 1.0;      // 游戏加速（UnityEngine.Time.timeScale，官方 API 写入）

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

// ---------------------------------------------------------------- 绝对免伤（四合一）
// 静态补丁把四个 getter 的入口换成了 cave：cave 读 this->klass，
// 在 OFF_SLOT+0x80 的白名单里查到就 return 1，查不到走原逻辑。
// 白名单和数量由 dylib 在这里填，未填时数量为 0 → 四个 getter 全走原逻辑（等于原版）。
// 槽位: +0x40 白名单数量(u64)  +0x80 起的 klass 指针数组
typedef void IL2Domain;
typedef void IL2Assembly;
typedef void IL2Image;
typedef void IL2Class;

static void *(*p_il2cpp_domain_get)(void);
static void *(*p_il2cpp_domain_get_assemblies)(void *, size_t *);
static void *(*p_il2cpp_assembly_get_image)(void *);
static void *(*p_il2cpp_class_from_name)(void *, const char *, const char *);
static const char *(*p_il2cpp_image_get_name)(void *);

static void load_il2cpp(void) {
    if (p_il2cpp_class_from_name) return;
    p_il2cpp_domain_get           = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    p_il2cpp_domain_get_assemblies= dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    p_il2cpp_assembly_get_image   = dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    p_il2cpp_class_from_name      = dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
    p_il2cpp_image_get_name       = dlsym(RTLD_DEFAULT, "il2cpp_image_get_name");
}

static void *il2_find_image(const char *prefix) {
    if (!p_il2cpp_domain_get || !p_il2cpp_domain_get_assemblies || !p_il2cpp_assembly_get_image) return NULL;
    void *dom = p_il2cpp_domain_get();
    if (!dom) return NULL;
    size_t n = 0;
    void **asms = (void **)p_il2cpp_domain_get_assemblies(dom, &n);
    if (!asms) return NULL;
    size_t plen = strlen(prefix);
    for (size_t i = 0; i < n; i++) {
        void *img = p_il2cpp_assembly_get_image(asms[i]);
        if (!img) continue;
        const char *nm = p_il2cpp_image_get_name ? p_il2cpp_image_get_name(img) : NULL;
        if (nm && strncmp(nm, prefix, plen) == 0) return img;
    }
    return NULL;
}

// ---------------------------------------------------------------- klass 白名单
// 静态补丁里 6 段 cave 全部走这一份白名单，靠两个计数分别门控：
//   OFF_SLOT+0x40 → 四个免疫 getter（绝对免伤四合一）
//   OFF_SLOT+0x48 → get_IsInvincible / get_IsImmuneDamage（无敌，仅自己）
//   OFF_SLOT+0x80 → klass 指针数组（共用，两种开关写的内容相同）
// 计数为 0 时 cave 直接走原逻辑 → 关闭状态等于原版，零风险。
static void write_whitelist(int *outN) {
    *outN = 0;
    if (!gBase) return;
    load_il2cpp();
    if (!p_il2cpp_class_from_name) { acegm_log(@"白名单: 拿不到 il2cpp API"); return; }
    void *img = il2_find_image("HotFixBattle");
    if (!img) { acegm_log(@"白名单: 找不到 HotFixBattle 程序集"); return; }

    // 只收录玩家操控的实体类；EntityHeroAI 可能是敌方 AI，故意不放进来
    static const char *kNames[] = { "EntityHero", "EntityHeroNormal" };
    volatile uint64_t *wl = (volatile uint64_t *)(gBase + OFF_SLOT + 0x80);
    int n = 0;
    for (int i = 0; i < 2; i++) {
        void *k = p_il2cpp_class_from_name(img, "HotFix.BattleLogic", kNames[i]);
        if (k) { wl[n++] = (uint64_t)k; }
        acegm_log(@"白名单: %s -> %p", kNames[i], k);
    }
    __sync_synchronize();
    *outN = n;
}

static void refresh_switches(void) {
    if (!gBase) { acegm_log(@"白名单: 基址未就绪"); return; }
    volatile uint64_t *cImm = (volatile uint64_t *)(gBase + OFF_SLOT + 0x40);
    volatile uint64_t *cInv = (volatile uint64_t *)(gBase + OFF_SLOT + 0x48);
    if (!gImmuneOn && !gInvOn) {
        *cImm = 0; *cInv = 0;
        acegm_log(@"白名单: 两组都关，走原版逻辑");
        return;
    }
    int n = 0;
    write_whitelist(&n);
    __sync_synchronize();
    *cImm = gImmuneOn ? (uint64_t)n : 0;
    *cInv = gInvOn    ? (uint64_t)n : 0;
    acegm_log(@"白名单就绪 n=%d 免疫=%d 无敌=%d", n, gImmuneOn ? 1 : 0, gInvOn ? 1 : 0);
}

static void apply_immune(BOOL on)     { gImmuneOn = on; refresh_switches(); }

// ---- v15: 飞机尺寸（视觉缩放）写槽 idx 6 = OFF_SLOT+0x30
static void set_scale(double val) {
    if (val < 0.05) val = 0.0;          // 0 = 关闭
    if (val > 1.00) val = 1.00;
    gScaleVal = val;
    uint32_t raw = (uint32_t)(val * 65536.0 + 0.5);   // Photon FP = Q16.16
    write_slot(6, raw);
    acegm_log(@"飞机尺寸 = %.2f (FP raw %u)", val, raw);
}

static void build_scale_cave(void) {
    uintptr_t cave = gBase + OFF_CAVE_SCALE;
    uintptr_t back = gBase + OFF_SCALE_ADR + 4;       // ldrb w8,[x19,#1184]
    uint32_t code[19];
    int n = 0;
    code[n++] = 0xA9BF7BFD;                               // stp x29,x30,[sp,#-16]!
    code[n++] = enc_movz(19, 0x5000, 0);                  // movz x19,#0x5000
    code[n++] = enc_movk(19, 0x0BA5, 16);                 // movk x19,#0x0ba5,lsl#16 → 0xba55000
    code[n++] = 0xF90007E0;                               // str x0,[sp,#8]
    code[n++] = enc_bl(cave + 16, gBase + OFF_HERO_IS);   // bl EntityCharacter.get_IsHero
    code[n++] = 0x350000C0;                               // cbnz w0, cave+44
    code[n++] = 0xF94007E0;                               // ldr x0,[sp,#8]
    code[n++] = 0xA9424FF4;                               // ldp x20,x19,[sp,#32]
    code[n++] = 0xA9437BFD;                               // ldp x29,x30,[sp,#48]
    code[n++] = 0xA8C357F6;                               // ldp x22,x21,[sp],#48
    code[n++] = enc_b(cave + 40, back);                   // b 原函数 +20
    code[n++] = enc_movz(9, 0x7030, 0);                   // movz x9,#0x7030
    code[n++] = enc_movk(9, 0x0BCD, 16);                  // movk x9,#0x0bcd,lsl#16 → 0xbcd7030
    code[n++] = 0xB9400120;                               // ldr w0,[x9]
    code[n++] = 0x34FFFF00;                               // cbz w0, cave+24（槽 0 = 不生效）
    code[n++] = 0xA9424FF4;
    code[n++] = 0xA9437BFD;
    code[n++] = 0xA8C357F6;
    code[n++] = 0xD65F03C0;                               // ret
    patch_bytes(cave, code, sizeof(code));
}

static void install_scale_hook(void) {
    // 已停用：这里原本要 mprotect(__TEXT)+memcpy 写入机器码，
    // 未越狱设备上会让代码段签名失效、进程被系统直接终止（已实测）。
    // 本版所有功能都改成「静态 cave + 只写 __DATA 数据槽」，绝不碰代码页。
    static BOOL warned = NO;
    if (!warned) { warned = YES; acegm_log(@"尺寸 hook 已永久停用（运行时改代码页会闪退）"); }
}

static void uninstall_scale_hook(void) {
    if (!gBase || !gScalePatched) return;
    patch_bytes(gBase + OFF_SCALE_ADR, gOrigScaleAdr, 4);
    gScalePatched = NO;
    acegm_log(@"尺寸 hook 已还原");
}

// ---- v15: 全解锁：9 个 getter 打桩
static const uintptr_t kUnlockSites[9] = {
    OFF_IS_PILOT_UNLOCK, OFF_IS_SKIN_ACTIVE, OFF_SKIN_STAR, OFF_IS_WEAPON,
    OFF_ALLOW_SKIN_UNLOCK, OFF_ALLOW_SKIN_UPGRADE, OFF_SKIN_ACT_OK, OFF_SKIN_UP_OK,
    OFF_IS_EXPLODE_OFF
};

static void apply_unlocks(BOOL on) {
    // 已停用：运行时改代码页 = 签名校验闪退；而且解锁请求服务器会拒，
    // 只能让界面显示通过，留着只会误导。本版不提供。
    gUnlockOn = on;
    acegm_log(@"全解锁已停用（运行时改代码页会闪退，且服务器会拒）");
}

// ---- v15: 错误静默：回包一律成功 + 详情回调放行
static void apply_error_pass(BOOL on) {
    // 已停用：同样是运行时改代码页（cbz→nop、ResCode→0），会闪退。本版不提供。
    gErrPassOn = on;
    acegm_log(@"错误静默已停用（运行时改代码页会闪退）");
}

// 无敌不再是 InitBase 里调 AddAbsoluteInvincibility（那里状态管理器还没建好，会闪退），
// 改成静态 cave 覆盖 get_IsInvincible / get_IsImmuneDamage，命中白名单就 return 1。
// dylib 这边只写计数槽，完全不碰代码页。
static void apply_invincible(BOOL on) { gInvOn = on; refresh_switches(); }

// ---------------------------------------------------------------- 全程序集找类
static void *il2_find_class(const char *ns, const char *name) {
    if (!p_il2cpp_class_from_name) return NULL;
    void *dom = p_il2cpp_domain_get ? p_il2cpp_domain_get() : NULL;
    if (!dom) return NULL;
    size_t n = 0;
    void **asms = p_il2cpp_domain_get_assemblies ? p_il2cpp_domain_get_assemblies(dom, &n) : NULL;
    for (size_t i = 0; asms && i < n; i++) {
        void *img = p_il2cpp_assembly_get_image(asms[i]);
        if (!img) continue;
        void *k = p_il2cpp_class_from_name(img, ns, name);
        if (k) return k;
    }
    return NULL;
}

// ---------------------------------------------------------------- 游戏加速
// 走 IL2CPP 官方导出 API 写 UnityEngine.Time.timeScale 的静态字段。
// 这是托管静态字段写入，不碰代码页、不需要 WorldBattle 实例，拿不到就什么都不做。
static void apply_timescale(double v) {
    gTimeScale = v;
    if (!gBase) return;
    load_il2cpp();
    static void *(*f_field)(void *, const char *) = NULL;
    static void (*f_set)(void *, void *) = NULL;
    if (!f_field) f_field = dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
    if (!f_set)   f_set   = dlsym(RTLD_DEFAULT, "il2cpp_field_static_set_value");
    if (!f_field || !f_set) { acegm_log(@"时间缩放: 拿不到 il2cpp 字段 API"); return; }
    static void *klass = NULL, *field = NULL;
    if (!klass) klass = il2_find_class("UnityEngine", "Time");
    if (!klass) { acegm_log(@"时间缩放: 找不到 UnityEngine.Time"); return; }
    if (!field) field = f_field(klass, "timeScale");
    if (!field) { acegm_log(@"时间缩放: 找不到 timeScale 字段"); return; }
    float f = (float)v;
    f_set(field, &f);
    acegm_log(@"时间缩放 = %.2f", v);
}

// ---------------------------------------------------------------- 两个静态 cave 开关
static void apply_wing(BOOL on)   { gWingOn = on;   write_slot(10, on ? 1 : 0);
                                    acegm_log(@"翅膀能量常满 = %d", on); }
static void apply_batter(BOOL on) { gBatterOn = on; write_slot(11, on ? 1 : 0);
                                    write_slot(12, gBatterVal);
                                    acegm_log(@"连击/充能满 = %d (值 %llu)", on, gBatterVal); }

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
    gImmuneOn = [u boolForKey:@"nl2_imm"];
    gWingOn   = [u boolForKey:@"nl2_wing"];
    gBatterOn = [u boolForKey:@"nl2_batter"];
    double bt = [u doubleForKey:@"nl2_batval"];
    if (bt >= 1 && bt <= 999999) gBatterVal = (uint64_t)bt;
    double ts = [u doubleForKey:@"nl2_ts"];
    if (ts >= 1.0 && ts <= 5.0) gTimeScale = ts; else gTimeScale = 1.0;
    gUnlockOn  = [u boolForKey:@"nl2_unlock"];
    gErrPassOn = [u boolForKey:@"nl2_err"];
    double sc = [u doubleForKey:@"nl2_scale"];
    if (sc > 0.0 && sc <= 1.0) gScaleVal = sc;
    if (gSpeedMul < 1 || gSpeedMul > 20) gSpeedMul = 1;
    // 伤害兜底：低于 10 万视为脏数据，回到 8888M
    if ((gDamageRaw >> 16) < 100000ULL) gDamageRaw = 8888000000ULL << 16;
    acegm_log(@"读设置: 伤害=%llu 攻速=%dx 尺寸=%.2f 解锁=%d 静默=%d",
              gDamageRaw >> 16, gSpeedMul, gScaleVal, gUnlockOn, gErrPassOn);
}

static void save_prefs(void) {
    NSUserDefaults *u = [NSUserDefaults standardUserDefaults];
    [u setDouble:(double)(gDamageRaw >> 16) forKey:@"nl2_dmg"];
    [u setInteger:gSpeedMul forKey:@"nl2_speed"];
    [u setBool:gInvOn forKey:@"nl2_inv"];
    [u setBool:gCdOn  forKey:@"nl2_cd"];
    [u setBool:gImmuneOn forKey:@"nl2_imm"];
    [u setBool:gUnlockOn  forKey:@"nl2_unlock"];
    [u setBool:gErrPassOn forKey:@"nl2_err"];
    [u setDouble:gScaleVal forKey:@"nl2_scale"];
    [u setBool:gWingOn   forKey:@"nl2_wing"];
    [u setBool:gBatterOn forKey:@"nl2_batter"];
    [u setDouble:(double)gBatterVal forKey:@"nl2_batval"];
    [u setDouble:gTimeScale forKey:@"nl2_ts"];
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
@property(nonatomic, strong) UILabel  *scaleLabel;
@property(nonatomic, strong) UISlider *dmgSlider;
@property(nonatomic, strong) UISlider *spdSlider;
@property(nonatomic, strong) UISlider *scaleSlider;
@property(nonatomic, strong) UISwitch *invSwitch;
@property(nonatomic, strong) UISwitch *cdSwitch;
@property(nonatomic, strong) UISwitch *immSwitch;
@property(nonatomic, strong) UISwitch *unlockSwitch;
@property(nonatomic, strong) UISwitch *errSwitch;
@property(nonatomic, strong) UISwitch *wingSwitch;
@property(nonatomic, strong) UISwitch *batterSwitch;
@property(nonatomic, strong) UISlider *tsSlider;
@property(nonatomic, strong) UILabel  *tsLabel;
@end

// ---------------------------------------------------------------- 能力清单（写进浮空窗）
static NSString *acegm_caps_text(void) {
    NSArray *lines = @[
        @"奶龙浮空窗 · 能力清单（稳定版）",
        @"",
        @"【已装载 · 打开开关即可用】",
        @"1. 伤害：静态 cave 接管 CharacterComponentOnHit.CalculateDamage 返回值",
        @"   1e6~1e10 可调，只对「攻击者类型 = 12」生效，敌机伤害保持原版",
        @"2. 攻速 1~20x：IntervalTrigger cave，interval = interval / 倍率，最小 1",
        @"3. 无敌（仅自己）：cave 覆盖 EntityCharacter.get_IsInvincible / get_IsImmuneDamage",
        @"   判 this->klass，白名单只认 EntityHero / EntityHeroNormal，怪物进不去",
        @"4. 绝对免伤四合一：IsImmuneSelect / IsImmuneControl / IsImmuneDeBuff",
        @"   / IsPhysicalDetectionImmune，同一份 klass 白名单",
        @"5. 翅膀能量常满：EntityHero.get_IsWingEnergyFull → 1",
        @"6. 连击/充能满：EntityHero.get_BatterCount → 999",
        @"7. 游戏加速 1~5x：IL2CPP 官方 API 写 UnityEngine.Time.timeScale 静态字段",
        @"",
        @"【为什么这一版不会闪退】",
        @"· 全程序零 patch_bytes / mprotect，一次都不改代码页",
        @"  （未越狱机上 mprotect __TEXT 会让签名失效，系统直接终止进程）",
        @"· dylib 只写 __DATA 段尾 bss：伤害+0x00 攻速+0x08 翅膀+0x50",
        @"  连击+0x58/+0x60 免疫计数+0x40 无敌计数+0x48 klass数组+0x80",
        @"· 每段 cave 未命中开关时原样复刻原指令再跳回原流程",
        @"  命中时只 return 常量，不碰栈、不调用任何引擎函数",
        @"· 开关全关 = 原版行为",
        @"",
        @"【已验证这条路走不通，别再问我要】",
        @"· 暴击/暴伤 GetRandomDamageFactorPairs 返回集合对象，硬改返回值必崩",
        @"· 移速 SetMove 存的是字节枚举 strb w20,[x19,#1912]，不是速度",
        @"· 时间暂停 PauseFrame / 跳波 SetBattleWave / 结算成功 IsBattleEndSuccess",
        @"  都要 WorldBattle 实例或非静态调用，没有静态单例锚点，盲调必崩",
        @"· 全解锁 / 错误静默 / 飞机尺寸：都得运行时改代码页，已永久停用",
        @"",
        @"所有偏移只对 1.6.0（UnityFramework 201,651,968 字节）有效。",
    ];
    return [lines componentsJoinedByString:@"\n"];
}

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
        cdL.text = @"无 CD（已并入攻速）";
        cdL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        cdL.font = [UIFont systemFontOfSize:13];
        [self addSubview:cdL];

        self.cdSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 200, 51, 31)];
        self.cdSwitch.onTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.cdSwitch.on = NO;
        self.cdSwitch.enabled = NO;
        self.cdSwitch.alpha = 0.35;
        [self addSubview:self.cdSwitch];

        // ---- v15: 飞机尺寸（cave 里先判 get_IsHero，只动玩家本体）
        self.scaleLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 238, 228, 20)];
        self.scaleLabel.text = @"飞机尺寸  已停用（防闪退）";
        self.scaleLabel.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        self.scaleLabel.font = [UIFont systemFontOfSize:13];
        [self addSubview:self.scaleLabel];

        self.scaleSlider = [[UISlider alloc] initWithFrame:CGRectMake(16, 258, 228, 30)];
        self.scaleSlider.minimumValue = 0.05f;
        self.scaleSlider.maximumValue = 1.00f;
        self.scaleSlider.minimumTrackTintColor = [UIColor colorWithRed:1 green:0.62 blue:0.20 alpha:1];
        self.scaleSlider.maximumTrackTintColor = [UIColor colorWithWhite:0.3 alpha:1];
        self.scaleSlider.thumbTintColor = [UIColor whiteColor];
        self.scaleSlider.enabled = NO;
        self.scaleSlider.alpha = 0.35;
        [self addSubview:self.scaleSlider];

        UILabel *ulL = [[UILabel alloc] initWithFrame:CGRectMake(16, 294, 170, 30)];
        ulL.text = @"全解锁  已停用（防闪退）";
        ulL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        ulL.font = [UIFont systemFontOfSize:13];
        [self addSubview:ulL];

        self.unlockSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 294, 51, 31)];
        self.unlockSwitch.onTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.unlockSwitch.on = NO;
        self.unlockSwitch.enabled = NO;
        self.unlockSwitch.alpha = 0.35;
        [self addSubview:self.unlockSwitch];

        UILabel *erL = [[UILabel alloc] initWithFrame:CGRectMake(16, 332, 170, 30)];
        erL.text = @"错误静默  已停用（防闪退）";
        erL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        erL.font = [UIFont systemFontOfSize:13];
        [self addSubview:erL];

        self.errSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 332, 51, 31)];
        self.errSwitch.onTintColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
        self.errSwitch.on = NO;
        self.errSwitch.enabled = NO;
        self.errSwitch.alpha = 0.35;
        [self addSubview:self.errSwitch];

        self.typeLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 372, 228, 32)];
        self.typeLabel.text = @"攻击者: -   目标isHero: -";
        self.typeLabel.textColor = [UIColor colorWithRed:1 green:0.8 blue:0.3 alpha:1];
        self.typeLabel.font = [UIFont systemFontOfSize:11];
        self.typeLabel.numberOfLines = 2;
        [self addSubview:self.typeLabel];

        UIButton *apply = [UIButton buttonWithType:UIButtonTypeSystem];
        apply.frame = CGRectMake(16, 410, 228, 38);
        [apply setTitle:@"重新写入数值" forState:UIControlStateNormal];
        apply.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1];
        apply.layer.cornerRadius = 10;
        [apply setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        apply.titleLabel.font = [UIFont boldSystemFontOfSize:14];
        [apply addTarget:self action:@selector(actReinstall) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:apply];

        UIButton *caps = [UIButton buttonWithType:UIButtonTypeSystem];
        caps.frame = CGRectMake(16, 456, 228, 34);
        [caps setTitle:@"奶龙浮空窗 · 能力清单" forState:UIControlStateNormal];
        caps.backgroundColor = [UIColor colorWithRed:0.16 green:0.36 blue:0.62 alpha:1];
        caps.layer.cornerRadius = 10;
        [caps setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        caps.titleLabel.font = [UIFont boldSystemFontOfSize:13];
        [caps addTarget:self action:@selector(actCaps) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:caps];

        // ---- 绝对免伤：控制/debuff/选中/穿透 四个 getter 一起接管
        UILabel *immL = [[UILabel alloc] initWithFrame:CGRectMake(16, 490, 200, 26)];
        immL.text = @"绝对免伤（四合一）";
        immL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        immL.font = [UIFont systemFontOfSize:13];
        [self addSubview:immL];

        self.immSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 490, 51, 31)];
        self.immSwitch.onTintColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
        self.immSwitch.on = gImmuneOn;
        [self.immSwitch addTarget:self action:@selector(onImm:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.immSwitch];

        UILabel *immSub = [[UILabel alloc] initWithFrame:CGRectMake(16, 518, 228, 14)];
        immSub.text = @"不被选中 · 不触发碰撞 · 免控 · 免debuff";
        immSub.textColor = [UIColor colorWithWhite:0.55 alpha:1];
        immSub.font = [UIFont systemFontOfSize:10];
        [self addSubview:immSub];

        // ---- 翅膀能量常满（静态 cave 覆盖 EntityHero.get_IsWingEnergyFull）
        UILabel *wgL = [[UILabel alloc] initWithFrame:CGRectMake(16, 566, 180, 30)];
        wgL.text = @"翅膀能量常满（大招）";
        wgL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        wgL.font = [UIFont systemFontOfSize:13];
        [self addSubview:wgL];

        self.wingSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 566, 51, 31)];
        self.wingSwitch.onTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.wingSwitch.on = gWingOn;
        [self.wingSwitch addTarget:self action:@selector(onWing:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.wingSwitch];

        // ---- 连击/充能满（静态 cave 覆盖 EntityHero.get_BatterCount）
        UILabel *btL = [[UILabel alloc] initWithFrame:CGRectMake(16, 604, 180, 30)];
        btL.text = @"连击/充能满";
        btL.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        btL.font = [UIFont systemFontOfSize:13];
        [self addSubview:btL];

        self.batterSwitch = [[UISwitch alloc] initWithFrame:CGRectMake(180, 604, 51, 31)];
        self.batterSwitch.onTintColor = [UIColor colorWithRed:0.2 green:0.75 blue:0.45 alpha:1];
        self.batterSwitch.on = gBatterOn;
        [self.batterSwitch addTarget:self action:@selector(onBatter:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.batterSwitch];

        // ---- 游戏加速（UnityEngine.Time.timeScale，IL2CPP 静态字段写入）
        self.tsLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 642, 228, 20)];
        self.tsLabel.textColor = [UIColor colorWithWhite:0.92 alpha:1];
        self.tsLabel.font = [UIFont systemFontOfSize:13];
        [self addSubview:self.tsLabel];

        self.tsSlider = [[UISlider alloc] initWithFrame:CGRectMake(16, 662, 228, 30)];
        self.tsSlider.minimumValue = 1.0f;
        self.tsSlider.maximumValue = 5.0f;
        self.tsSlider.minimumTrackTintColor = [UIColor colorWithRed:0.35 green:0.6 blue:1 alpha:1];
        self.tsSlider.maximumTrackTintColor = [UIColor colorWithWhite:0.3 alpha:1];
        self.tsSlider.thumbTintColor = [UIColor whiteColor];
        [self.tsSlider addTarget:self action:@selector(onTsSlide:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:self.tsSlider];

        self.status = [[UILabel alloc] initWithFrame:CGRectMake(16, 706, 228, 18)];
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
    self.scaleLabel.text = @"飞机尺寸  已停用（防闪退）";
    self.scaleSlider.value = 1.0;
    self.unlockSwitch.on = NO;
    self.errSwitch.on = NO;
    self.cdSwitch.on = NO;
    self.immSwitch.on = gImmuneOn;
    self.invSwitch.on = gInvOn;
    self.wingSwitch.on = gWingOn;
    self.batterSwitch.on = gBatterOn;
    [self refreshTS];
}

- (void)onScaleSlide:(UISlider *)sl {
    double v = sl.value;
    set_scale(v);
    if (!gBase) gBase = find_unityframework();
    install_scale_hook();
    if (v <= 0.049) {
        self.scaleLabel.text = @"飞机尺寸  关闭（原始大小）";
    } else {
        self.scaleLabel.text = [NSString stringWithFormat:@"飞机尺寸  %.2fx  (FP %u)",
                                v, (uint32_t)(v * 65536.0 + 0.5)];
    }
    self.status.text = @"尺寸已写入";
    save_prefs();
}

- (void)onUnlock:(UISwitch *)sw {
    gUnlockOn = sw.isOn;
    if (!gBase) gBase = find_unityframework();
    apply_unlocks(sw.isOn);
    self.status.text = sw.isOn ? @"全解锁已开（本地生效）" : @"全解锁已关";
    save_prefs();
}

- (void)onErr:(UISwitch *)sw {
    gErrPassOn = sw.isOn;
    if (!gBase) gBase = find_unityframework();
    apply_error_pass(sw.isOn);
    self.status.text = sw.isOn ? @"错误静默已开（ResCode→0）" : @"错误静默已关";
    save_prefs();
}

- (void)actCaps {
    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor colorWithWhite:0.08 alpha:1];

    UITextView *tv = [[UITextView alloc] initWithFrame:CGRectZero];
    tv.backgroundColor = [UIColor clearColor];
    tv.textColor = [UIColor colorWithWhite:0.94 alpha:1];
    tv.font = [UIFont systemFontOfSize:12];
    tv.editable = NO;
    tv.text = acegm_caps_text();
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    [vc.view addSubview:tv];

    UIButton *close = [UIButton buttonWithType:UIButtonTypeSystem];
    close.frame = CGRectZero;
    [close setTitle:@"关闭" forState:UIControlStateNormal];
    close.backgroundColor = [UIColor colorWithRed:0.92 green:0.16 blue:0.16 alpha:1];
    close.layer.cornerRadius = 10;
    [close setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    close.translatesAutoresizingMaskIntoConstraints = NO;
    [close addTarget:self action:@selector(closeCaps) forControlEvents:UIControlEventTouchUpInside];
    [vc.view addSubview:close];

    [vc.view addConstraints:@[
        [NSLayoutConstraint constraintWithItem:tv attribute:NSLayoutAttributeTop relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeTop multiplier:1 constant:44],
        [NSLayoutConstraint constraintWithItem:tv attribute:NSLayoutAttributeLeft relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeLeft multiplier:1 constant:16],
        [NSLayoutConstraint constraintWithItem:tv attribute:NSLayoutAttributeRight relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeRight multiplier:1 constant:-16],
        [NSLayoutConstraint constraintWithItem:tv attribute:NSLayoutAttributeBottom relatedBy:NSLayoutRelationEqual
                                        toItem:close attribute:NSLayoutAttributeTop multiplier:1 constant:-12],
        [NSLayoutConstraint constraintWithItem:close attribute:NSLayoutAttributeLeft relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeLeft multiplier:1 constant:16],
        [NSLayoutConstraint constraintWithItem:close attribute:NSLayoutAttributeRight relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeRight multiplier:1 constant:-16],
        [NSLayoutConstraint constraintWithItem:close attribute:NSLayoutAttributeBottom relatedBy:NSLayoutRelationEqual
                                        toItem:vc.view attribute:NSLayoutAttributeBottom multiplier:1 constant:-24],
        [NSLayoutConstraint constraintWithItem:close attribute:NSLayoutAttributeHeight relatedBy:NSLayoutRelationEqual
                                        toItem:nil attribute:NSLayoutAttributeNotAnAttribute multiplier:1 constant:44],
    ]];

    vc.modalPresentationStyle = UIModalPresentationFormSheet;
    UIViewController *root = gHostWin.rootViewController;
    UIViewController *top = root;
    while (top.presentedViewController) top = top.presentedViewController;
    [top presentViewController:vc animated:YES completion:nil];
}

- (void)closeCaps {
    UIViewController *root = gHostWin.rootViewController;
    UIViewController *top = root;
    while (top.presentedViewController) top = top.presentedViewController;
    [top dismissViewControllerAnimated:YES completion:nil];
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
    NSTimer *t = [NSTimer timerWithTimeInterval:0.35 repeats:YES block:^(NSTimer *tm) {
        uint32_t atk = 0, hero = 0;
        if (gBase) {
            atk  = *(volatile uint32_t *)(gBase + OFF_SLOT + 0x20);
            hero = *(volatile uint32_t *)(gBase + OFF_SLOT + 0x24);
        }
        self.typeLabel.text = [NSString stringWithFormat:@"攻击者类型 %u   目标isHero %u", atk, hero];
    }];
    [[NSRunLoop mainRunLoop] addTimer:t forMode:NSRunLoopCommonModes];
}

- (void)onInv:(UISwitch *)sw {
    gInvOn = sw.isOn;
    if (!gBase) gBase = find_unityframework();
    apply_invincible(gInvOn);
    self.status.text = gInvOn ? @"无敌已开（只认自己，敌机原版）" : @"无敌已关";
    save_prefs();
}

- (void)refreshTS {
    self.tsLabel.text = [NSString stringWithFormat:@"游戏加速  %.1fx", gTimeScale];
    self.tsSlider.value = (float)gTimeScale;
}

- (void)onWing:(UISwitch *)sw {
    if (!gBase) gBase = find_unityframework();
    apply_wing(sw.isOn);
    self.status.text = sw.isOn ? @"翅膀能量常满已开" : @"翅膀能量已关";
    save_prefs();
}

- (void)onBatter:(UISwitch *)sw {
    if (!gBase) gBase = find_unityframework();
    apply_batter(sw.isOn);
    self.status.text = sw.isOn ? @"连击/充能已满" : @"连击已关";
    save_prefs();
}

- (void)onTsSlide:(UISlider *)sl {
    if (!gBase) gBase = find_unityframework();
    double v = (double)((int)(sl.value * 2.0 + 0.5)) / 2.0;   // 0.5 步进
    if (v < 1.0) v = 1.0;
    apply_timescale(v);
    [self refreshTS];
    self.status.text = @"时间缩放已写入";
    save_prefs();
}

- (void)onCd:(UISwitch *)sw {
    gCdOn = sw.isOn;
    write_slot(2, gCdOn ? 1 : 0);
    self.status.text = gCdOn ? @"无CD已开（含敌方）" : @"无CD已关";
    save_prefs();
}

- (void)onImm:(UISwitch *)sw {
    gImmuneOn = sw.isOn;
    apply_immune(gImmuneOn);
    self.status.text = gImmuneOn ? @"绝对免伤已开（只认自己的实体）" : @"绝对免伤已关";
    save_prefs();
}

- (void)actReinstall {
    if (!gBase) gBase = find_unityframework();
    install_damage(gDamageRaw);
    if (gSpeedMul > 1) install_speed(gSpeedMul);
    refresh_switches();
    apply_wing(gWingOn);
    apply_batter(gBatterOn);
    apply_timescale(gTimeScale);
    self.status.text = gBase ? @"已重装（只写数据槽）" : @"基址仍为空";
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
        gPanel = [[AceGMPanel alloc] initWithFrame:CGRectMake(16, s.height * 0.05, 260, 730)];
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
    uintptr_t unl4[4] = { OFF_ALLOW_SKIN_UNLOCK, OFF_ALLOW_SKIN_UPGRADE,
                          OFF_SKIN_ACT_OK, OFF_SKIN_UP_OK };
    for (int i = 0; i < 4; i++) read_bytes(gBase + unl4[i], gOrigUnlocks4[i], 8);
    read_bytes(gBase + OFF_SCALE_ADR,  gOrigScaleAdr, 4);
    read_bytes(gBase + OFF_RESCODE_GET, gOrigResCode, 8);
    gSaved = YES;
}

static void try_patch(void) {
    if (gPatched) return;
    if (!gAutoPatch) return;
    if (!gBase) gBase = find_unityframework();
    if (!gBase) return;
    save_originals_once();
    // 只写 __DATA 数据槽，绝不改代码页
    if (gDamageOn) install_damage(gDamageRaw);
    if (gSpeedMul > 1) install_speed(gSpeedMul);
    refresh_switches();          // 无敌 + 绝对免伤的白名单计数
    apply_wing(gWingOn);
    apply_batter(gBatterOn);
    apply_timescale(gTimeScale);
    gPatched = YES;
    acegm_log(@"补丁全部就绪 base=0x%lx dmg=%llu", (unsigned long)gBase, gDamageRaw >> 16);
}

// ---------------------------------------------------------------- 入口
__attribute__((constructor))
static void acegm_init(void) {
    acegm_log(@"================ AceGM dylib loaded v15 ================");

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
            if (gTimeScale != 1.0) apply_timescale(gTimeScale);   // Time 静态类可能晚就绪，重试无害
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
