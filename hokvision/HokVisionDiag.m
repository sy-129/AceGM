// HokVision.m —— 王者荣耀 静默视距（绝对锁 1.65）+ 可见位强制
//
// 本版相比上一版的修订：
//   1) 相机不再 "当前值 × 倍率"，改为绝对目标 1.65f；乘法在加载画面/切场景
//      抓到坏基准会算出离谱值（上一版相机钻进地形就是这个原因）
//   2) 目标对象变化 → 回观察态；值连续 3 个 tick 不变才写；超出合理区间不写
//   3) 可见位与相机完全独立，SetVisible 方法调用默认关闭（只写字段，最稳）
//   4) 全部敏感字符串 XOR 0x5A 运行时解码：UnityFramework / ActorLinker /
//      _logicVisible / _meshVisible / il2cpp_* 在二进制里无明文
// 约束：不 mprotect、不改任何 __TEXT 字节，只写可写内存。

#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <math.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#import <UIKit/UIKit.h>

static void *g_ui_label = NULL;
static void ui_show(const char *txt);

// ---------------------------------------------------------------- 相机
#define OFF_CHAIN1      0x1386FE10ULL
#define OFF_P1          0xB8ULL
#define OFF_VAL         0x5DCULL

#define ZOOM_ABS        1.65f
#define ZOOM_TICK_MS    200L
#define SANE_MIN        0.05f
#define SANE_MAX        30.0f
#define STABLE_TICKS    3
#define EQ_EPS          0.02f

// ---------------------------------------------------------------- 可见位
#define ENABLE_VIS       1
#define USE_SETVISIBLE   0
#define VIS_TICK_MS      40L
#define VIS_REFRESH      50L
#define VIS_MAX          96
#define IL2CPP_ARR_LEN   0x18UL
#define IL2CPP_ARR_DATA  0x20UL

// ---------------------------------------------------------------- 编码串
static volatile const unsigned char k_ufpath[67] = {0x1a,0x3f,0x22,0x3f,0x39,0x2f,0x2e,0x3b,0x38,0x36,0x3f,0x05,0x2a,0x3b,0x2e,0x32,0x75,0x1c,0x28,0x3b,0x37,0x3f,0x2d,0x35,0x28,0x31,0x29,0x75,0x0f,0x34,0x33,0x2e,0x23,0x1c,0x28,0x3b,0x37,0x3f,0x2d,0x35,0x28,0x31,0x74,0x3c,0x28,0x3b,0x37,0x3f,0x2d,0x35,0x28,0x31,0x75,0x0f,0x34,0x33,0x2e,0x23,0x1c,0x28,0x3b,0x37,0x3f,0x2d,0x35,0x28,0x31};
static volatile const unsigned char k_modname[14] = {0x0f,0x34,0x33,0x2e,0x23,0x1c,0x28,0x3b,0x37,0x3f,0x2d,0x35,0x28,0x31};
static volatile const unsigned char k_ns[24] = {0x1b,0x29,0x29,0x3f,0x2e,0x29,0x74,0x09,0x39,0x28,0x33,0x2a,0x2e,0x29,0x74,0x1d,0x3b,0x37,0x3f,0x16,0x35,0x3d,0x33,0x39};
static volatile const unsigned char k_actor[11] = {0x1b,0x39,0x2e,0x35,0x28,0x16,0x33,0x34,0x31,0x3f,0x28};
static volatile const unsigned char k_flogic[13] = {0x05,0x36,0x35,0x3d,0x33,0x39,0x0c,0x33,0x29,0x33,0x38,0x36,0x3f};
static volatile const unsigned char k_fmesh[12] = {0x05,0x37,0x3f,0x29,0x32,0x0c,0x33,0x29,0x33,0x38,0x36,0x3f};
static volatile const unsigned char k_uobjns[11] = {0x0f,0x34,0x33,0x2e,0x23,0x1f,0x34,0x3d,0x33,0x34,0x3f};
static volatile const unsigned char k_uobj[6] = {0x15,0x38,0x30,0x3f,0x39,0x2e};
static volatile const unsigned char k_setvis[10] = {0x09,0x3f,0x2e,0x0c,0x33,0x29,0x33,0x38,0x36,0x3f};
static volatile const unsigned char k_find1[17] = {0x1c,0x33,0x34,0x3e,0x15,0x38,0x30,0x3f,0x39,0x2e,0x29,0x15,0x3c,0x0e,0x23,0x2a,0x3f};
static volatile const unsigned char k_find2[17] = {0x1c,0x33,0x34,0x3e,0x15,0x38,0x30,0x3f,0x39,0x2e,0x29,0x18,0x23,0x0e,0x23,0x2a,0x3f};
static volatile const unsigned char k_s_dom[17] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x3e,0x35,0x37,0x3b,0x33,0x34,0x05,0x3d,0x3f,0x2e};
static volatile const unsigned char k_s_doma[28] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x3e,0x35,0x37,0x3b,0x33,0x34,0x05,0x3d,0x3f,0x2e,0x05,0x3b,0x29,0x29,0x3f,0x37,0x38,0x36,0x33,0x3f,0x29};
static volatile const unsigned char k_s_aimg[25] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x3b,0x29,0x29,0x3f,0x37,0x38,0x36,0x23,0x05,0x3d,0x3f,0x2e,0x05,0x33,0x37,0x3b,0x3d,0x3f};
static volatile const unsigned char k_s_cfn[22] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x39,0x36,0x3b,0x29,0x29,0x05,0x3c,0x28,0x35,0x37,0x05,0x34,0x3b,0x37,0x3f};
static volatile const unsigned char k_s_cgfn[32] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x39,0x36,0x3b,0x29,0x29,0x05,0x3d,0x3f,0x2e,0x05,0x3c,0x33,0x3f,0x36,0x3e,0x05,0x3c,0x28,0x35,0x37,0x05,0x34,0x3b,0x37,0x3f};
static volatile const unsigned char k_s_fgo[23] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x3c,0x33,0x3f,0x36,0x3e,0x05,0x3d,0x3f,0x2e,0x05,0x35,0x3c,0x3c,0x29,0x3f,0x2e};
static volatile const unsigned char k_s_cgmfn[33] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x39,0x36,0x3b,0x29,0x29,0x05,0x3d,0x3f,0x2e,0x05,0x37,0x3f,0x2e,0x32,0x35,0x3e,0x05,0x3c,0x28,0x35,0x37,0x05,0x34,0x3b,0x37,0x3f};
static volatile const unsigned char k_s_rinv[21] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x28,0x2f,0x34,0x2e,0x33,0x37,0x3f,0x05,0x33,0x34,0x2c,0x35,0x31,0x3f};
static volatile const unsigned char k_s_tgo[22] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x2e,0x23,0x2a,0x3f,0x05,0x3d,0x3f,0x2e,0x05,0x35,0x38,0x30,0x3f,0x39,0x2e};
static volatile const unsigned char k_s_cgt[21] = {0x33,0x36,0x68,0x39,0x2a,0x2a,0x05,0x39,0x36,0x3b,0x29,0x29,0x05,0x3d,0x3f,0x2e,0x05,0x2e,0x23,0x2a,0x3f};
static volatile const unsigned char k_logpath[17] = {0x75,0x1e,0x35,0x39,0x2f,0x37,0x3f,0x34,0x2e,0x29,0x75,0x32,0x31,0x74,0x36,0x35,0x3d};
static char S_ufpath[68];
static char S_modname[15];
static char S_ns[25];
static char S_actor[12];
static char S_flogic[14];
static char S_fmesh[13];
static char S_uobjns[12];
static char S_uobj[7];
static char S_setvis[11];
static char S_find1[18];
static char S_find2[18];
static char S_s_dom[18];
static char S_s_doma[29];
static char S_s_aimg[26];
static char S_s_cfn[23];
static char S_s_cgfn[33];
static char S_s_fgo[24];
static char S_s_cgmfn[34];
static char S_s_rinv[22];
static char S_s_tgo[23];
static char S_s_cgt[22];
static char S_logpath[18];

__attribute__((noinline))
static void dec1(volatile const unsigned char *p, int n, char *o) {
    for (int i = 0; i < n; i++) o[i] = (char)(p[i] ^ 0x5A);
    o[n] = 0;
}
static int g_decoded = 0;
static void decode_names(void) {
    if (g_decoded) return;
    g_decoded = 1;
    dec1(k_ufpath, 67, S_ufpath);
    dec1(k_modname, 14, S_modname);
    dec1(k_ns, 24, S_ns);
    dec1(k_actor, 11, S_actor);
    dec1(k_flogic, 13, S_flogic);
    dec1(k_fmesh, 12, S_fmesh);
    dec1(k_uobjns, 11, S_uobjns);
    dec1(k_uobj, 6, S_uobj);
    dec1(k_setvis, 10, S_setvis);
    dec1(k_find1, 17, S_find1);
    dec1(k_find2, 17, S_find2);
    dec1(k_s_dom, 17, S_s_dom);
    dec1(k_s_doma, 28, S_s_doma);
    dec1(k_s_aimg, 25, S_s_aimg);
    dec1(k_s_cfn, 22, S_s_cfn);
    dec1(k_s_cgfn, 32, S_s_cgfn);
    dec1(k_s_fgo, 23, S_s_fgo);
    dec1(k_s_cgmfn, 33, S_s_cgmfn);
    dec1(k_s_rinv, 21, S_s_rinv);
    dec1(k_s_tgo, 22, S_s_tgo);
    dec1(k_s_cgt, 21, S_s_cgt);
    dec1(k_logpath, 17, S_logpath);
}

// ---------------------------------------------------------------- 日志
static int g_loglines = 0;
static void dlog(const char *fmt, ...) {
    if (g_loglines > 400) return;
    g_loglines++;
    const char *home = getenv("HOME");
    if (!home) return;
    char path[512];
    snprintf(path, sizeof(path), "%s%s", home, S_logpath);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    char buf[288];
    va_list ap; va_start(ap, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len > 0) (void)!write(fd, buf, (size_t)len);
    close(fd);
}

// ---------------------------------------------------------------- 模块
static uintptr_t find_module(void) {
    uintptr_t found = 0;
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm == NULL) continue;
        if (strstr(nm, S_modname) != NULL) { found = (uintptr_t)_dyld_get_image_header(i); break; }
    }
    return found;
}

// ---------------------------------------------------------------- il2cpp
typedef void *(*fn0)(void);
typedef const void **(*fn_asm)(const void *, size_t *);
typedef void *(*fn_img)(const void *);
typedef void *(*fn_cls)(const void *, const char *, const char *);
typedef void *(*fn_fld)(void *, const char *);
typedef size_t (*fn_foff)(void *);
typedef const void *(*fn_mth)(void *, const char *, int);
typedef void *(*fn_inv)(const void *, void *, void **, void **);
typedef void *(*fn_tobj)(const void *);
typedef const void *(*fn_ctype)(void *);

static fn0    p_domain_get;
static fn_asm p_domain_get_assemblies;
static fn_img p_assembly_get_image;
static fn_cls p_class_from_name;
static fn_fld p_class_get_field_from_name;
static fn_foff p_field_get_offset;
static fn_mth p_class_get_method_from_name;
static fn_inv p_runtime_invoke;
static fn_tobj p_type_get_object;
static fn_ctype p_class_get_type;

static void *g_lib = NULL;
static int g_ok = 0;

static void *sym(const char *n) {
    void *p = NULL;
    if (g_lib) p = dlsym(g_lib, n);
    if (!p) p = dlsym(RTLD_DEFAULT, n);
    if (!p) p = dlsym(RTLD_NEXT, n);
    return p;
}

static int il2cpp_resolve(void) {
    if (g_ok) return 1;
    g_lib = dlopen(S_ufpath, RTLD_LAZY);
    if (!g_lib) g_lib = dlopen(S_modname, RTLD_LAZY);
    if (!g_lib) g_lib = dlopen(NULL, RTLD_LAZY);
    p_domain_get = (fn0)sym(S_s_dom);
    p_domain_get_assemblies = (fn_asm)sym(S_s_doma);
    p_assembly_get_image = (fn_img)sym(S_s_aimg);
    p_class_from_name = (fn_cls)sym(S_s_cfn);
    p_class_get_field_from_name = (fn_fld)sym(S_s_cgfn);
    p_field_get_offset = (fn_foff)sym(S_s_fgo);
    p_class_get_method_from_name = (fn_mth)sym(S_s_cgmfn);
    p_runtime_invoke = (fn_inv)sym(S_s_rinv);
    p_type_get_object = (fn_tobj)sym(S_s_tgo);
    p_class_get_type = (fn_ctype)sym(S_s_cgt);
    dlog("[i] lib=%p dom=%p cls=%p\n", g_lib, (void*)p_domain_get, (void*)p_class_from_name);
    if (!p_domain_get || !p_domain_get_assemblies || !p_assembly_get_image || !p_class_from_name) return 0;
    g_ok = 1;
    return 1;
}

static void *g_actor = NULL;
static size_t g_off_logic = 0;
static size_t g_off_mesh = 0;
static const void *g_setvis = NULL;
static void *g_objcls = NULL;
static const void *g_find = NULL;
static int g_vis_ready = 0;

static void resolve_vis(void) {
    if (g_vis_ready) return;
    if (!il2cpp_resolve()) return;
    size_t n = 0;
    const void **as = p_domain_get_assemblies(p_domain_get(), &n);
    if (!as || n == 0) { dlog("[v] no asm\n"); g_vis_ready = 1; return; }
    for (size_t i = 0; i < n && !g_actor; i++) {
        void *img = p_assembly_get_image(as[i]);
        if (!img) continue;
        void *k = p_class_from_name(img, S_ns, S_actor);
        if (!k) k = p_class_from_name(img, "", S_actor);
        if (k) g_actor = k;
    }
    dlog("[v] cls=%p asm=%zu\n", g_actor, n);
    if (!g_actor) { g_vis_ready = 1; return; }
    if (p_class_get_field_from_name && p_field_get_offset) {
        void *fl = p_class_get_field_from_name(g_actor, S_flogic);
        void *fm = p_class_get_field_from_name(g_actor, S_fmesh);
        if (fl) g_off_logic = p_field_get_offset(fl);
        if (fm) g_off_mesh = p_field_get_offset(fm);
        dlog("[v] off L=%zu M=%zu\n", g_off_logic, g_off_mesh);
    }
    if (p_class_get_method_from_name) {
        g_setvis = p_class_get_method_from_name(g_actor, S_setvis, 1);
        dlog("[v] sv=%p\n", (void*)g_setvis);
    }
    if (p_class_get_type && p_type_get_object && p_runtime_invoke) {
        for (size_t i = 0; i < n && !g_objcls; i++) {
            void *img = p_assembly_get_image(as[i]);
            if (!img) continue;
            void *k = p_class_from_name(img, S_uobjns, S_uobj);
            if (k) g_objcls = k;
        }
        if (g_objcls) {
            g_find = p_class_get_method_from_name(g_objcls, S_find1, 1);
            if (!g_find) g_find = p_class_get_method_from_name(g_objcls, S_find2, 2);
        }
        dlog("[v] obj=%p find=%p\n", g_objcls, (void*)g_find);
    }
    g_vis_ready = 1;
}

// ---------------------------------------------------------------- 相机读写
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t,
                                            mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);

static uintptr_t g_base = 0;
static volatile uint64_t g_p1_dbg = 0;
static volatile float g_cur_dbg = 0.0f;
static uint64_t  g_p2 = 0;
static float     g_prev = 0.0f;
static int       g_stable = 0;
static volatile int g_zoom_ok = 0;

static int rd_q(uint64_t a, uint64_t *o) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(), a, 8, (mach_vm_address_t)o, &got);
    return (kr == KERN_SUCCESS && got == 8) ? 0 : -1;
}
static int rd_f(uint64_t a, float *o) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(), a, 4, (mach_vm_address_t)o, &got);
    return (kr == KERN_SUCCESS && got == 4) ? 0 : -1;
}

static void zoom_tick(void) {
    g_zoom_ok = 0;
    if (g_base == 0) {
        g_base = find_module();
        if (g_base == 0) return;
    }
    uint64_t p1 = 0, p2 = 0;
    if (rd_q((uint64_t)g_base + OFF_CHAIN1, &p1) != 0 || p1 == 0) { g_p2 = 0; g_stable = 0; return; }
    g_p1_dbg = p1;
    if (rd_q(p1 + OFF_P1, &p2) != 0 || p2 == 0) { g_p2 = 0; g_stable = 0; return; }
    float cur = 0.0f;
    if (rd_f(p2 + OFF_VAL, &cur) != 0) { g_p2 = 0; g_stable = 0; return; }
    g_cur_dbg = cur;

    if (p2 != g_p2) { g_p2 = p2; g_prev = cur; g_stable = 0; return; }
    if (fabsf(cur - g_prev) > 0.001f) { g_prev = cur; g_stable = 0; return; }
    if (g_stable < STABLE_TICKS) { g_stable++; return; }

    if (!(cur >= SANE_MIN && cur < SANE_MAX)) { dlog("[z] oor %.3f\n", cur); return; }
    g_zoom_ok = 1;
    if (fabsf(cur - ZOOM_ABS) <= EQ_EPS) return;

    dlog("[z] cur=%.4f -> %.4f\n", cur, (double)ZOOM_ABS);
    float v = ZOOM_ABS;
    kern_return_t kr = mach_vm_write(mach_task_self(), (mach_vm_address_t)(p2 + OFF_VAL),
                                     (vm_offset_t)&v, (mach_msg_type_number_t)sizeof(float));
    if (kr == KERN_SUCCESS) { g_prev = v; g_stable = 0; }
}

// ---------------------------------------------------------------- 可见位
static int  g_vis_count = 0;
static long g_vis_tickn = 0;

static void poke_visible(void *obj) {
    if (!obj) return;
    if (g_off_logic) *(volatile uint8_t *)((char *)obj + g_off_logic) = 1;
    if (g_off_mesh)  *(volatile uint8_t *)((char *)obj + g_off_mesh)  = 1;
}

static void vis_tick(void) {
#if ENABLE_VIS
    if (!g_zoom_ok) return;
    resolve_vis();
    if (!g_vis_ready || !g_actor) return;
    static void *arr = NULL;
    static long last_refresh = -100000;
    if (!arr || g_vis_tickn - last_refresh >= VIS_REFRESH) {
        last_refresh = g_vis_tickn;
        arr = NULL;
        if (g_find && g_objcls && p_type_get_object && p_class_get_type) {
            const void *tp = p_class_get_type(g_actor);
            void *tobj = tp ? p_type_get_object(tp) : NULL;
            if (tobj) {
                void *params[2]; int sortmode = 0;
                params[0] = tobj; params[1] = &sortmode;
                arr = p_runtime_invoke(g_find, NULL, params, NULL);
            }
        }
        if (arr) {
            g_vis_count = (int)*(uintptr_t *)((char *)arr + IL2CPP_ARR_LEN);
            dlog("[v] n=%ld len=%d\n", g_vis_tickn, g_vis_count);
        } else {
            g_vis_count = 0;
            dlog("[v] n=%ld fail\n", g_vis_tickn);
        }
    }
    if (!arr || g_vis_count <= 0) return;
    int limit = g_vis_count > VIS_MAX ? VIS_MAX : g_vis_count;
    void **data = (void **)((char *)arr + IL2CPP_ARR_DATA);
    for (int i = 0; i < limit; i++) {
        void *o = data[i];
        if (!o) continue;
        poke_visible(o);
#if USE_SETVISIBLE
        if (g_setvis && p_runtime_invoke) {
            uint8_t one = 1; void *p[1]; p[0] = &one;
            (void)p_runtime_invoke(g_setvis, o, p, NULL);
        }
#endif
    }
#else
    (void)g_vis_tickn;
#endif
}


// ---------------------------------------------------------------- 角标
static void *g_win = NULL;
static void ui_show(const char *txt) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = (__bridge UIWindow *)g_win;
        if (!win || win.hidden) {
            UIWindowScene *sc = nil;
            for (UIScene *cs in UIApplication.sharedApplication.connectedScenes) {
                if ([cs isKindOfClass:[UIWindowScene class]]) { sc = (UIWindowScene *)cs; break; }
            }
            if (sc) {
                win = [[UIWindow alloc] initWithWindowScene:sc];
            } else if (UIApplication.sharedApplication.keyWindow) {
                win = UIApplication.sharedApplication.keyWindow;
            }
            if (!win) return;
            win.windowLevel = UIWindowLevelAlert + 100.0;
            win.backgroundColor = [UIColor clearColor];
            win.rootViewController = [[UIViewController alloc] init];
            win.userInteractionEnabled = NO;
            win.hidden = NO;
            g_win = (__bridge void *)win;
        }
        UILabel *lb = nil;
        for (UIView *v in win.rootViewController.view.subviews) {
            if ([v isKindOfClass:[UILabel class]]) { lb = (UILabel *)v; break; }
        }
        if (!lb) {
            CGFloat w = win.bounds.size.width > 100 ? win.bounds.size.width - 20 : 480;
            lb = [[UILabel alloc] initWithFrame:CGRectMake(10, 70, w, 60)];
            lb.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
            lb.textColor = [UIColor colorWithRed:0.2 green:1.0 blue:0.35 alpha:1.0];
            lb.backgroundColor = [UIColor colorWithWhite:0 alpha:0.55];
            lb.numberOfLines = 4;
            lb.userInteractionEnabled = NO;
            [win.rootViewController.view addSubview:lb];
        }
        lb.text = [NSString stringWithUTF8String:txt];
    });
}

static void ui_tick(void) {
    char b[400];
    snprintf(b, sizeof(b), "LOAD ok=%d\nmod=%p p1=%llx\np2=%llx cur=%.2f ok=%d\ncls=%p L=%zu n=%d",
             g_ok, (void *)g_base, (unsigned long long)g_p1_dbg,
             (unsigned long long)g_p2, (double)g_cur_dbg, (int)g_zoom_ok,
             g_actor, g_off_logic, g_vis_count);
    ui_show(b);
}

// ---------------------------------------------------------------- 线程
static void *zoom_worker(void *a) {
    (void)a;
    struct timespec ts; ts.tv_sec = ZOOM_TICK_MS / 1000; ts.tv_nsec = (ZOOM_TICK_MS % 1000) * 1000000L;
    for (;;) { zoom_tick(); nanosleep(&ts, NULL); }
    return NULL;
}
static void *vis_worker(void *a) {
    (void)a;
    struct timespec ts; ts.tv_sec = VIS_TICK_MS / 1000; ts.tv_nsec = (VIS_TICK_MS % 1000) * 1000000L;
    for (;;) { g_vis_tickn++; vis_tick(); if ((g_vis_tickn % 6) == 0) ui_tick(); nanosleep(&ts, NULL); }
    return NULL;
}

__attribute__((constructor))
static void start_worker(void) {
    decode_names();
    dlog("=== start pid=%d abs=%.2f ===\n", (int)getpid(), (double)ZOOM_ABS);
    ui_show("HokVisionDiag 已加载");
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return;
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    (void)pthread_create(&th, &attr, zoom_worker, NULL);
    (void)pthread_create(&th, &attr, vis_worker, NULL);
    pthread_attr_destroy(&attr);
}
