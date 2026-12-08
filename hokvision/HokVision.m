// HokVision.m —— 王者荣耀 静默视距 1.65 + 运行时可见位强制（透视尝试）
//
// 设计约束（用户设备已实测）：
//   * 零代码页修改：不 mprotect、不 patch 任何 __TEXT 字节，只写可写内存
//   * 无 UI、无 ObjC 类、无明文模块名（"UnityFramework" 走 XOR）
//   * 视距：OFF_CHAIN1 -> +0xB8 -> +0x5DC 的 float，基准取自引擎当前值，不做累乘
//   * 透视：il2cpp API 找 Assets.Scripts.GameLogic.ActorLinker 实例，
//           把 _logicVisible / _meshVisible 强制置 1，并尝试调用 SetVisible(true)
//   * 只在战斗内动可见位（相机链通了才算进战斗），避免大厅被改坏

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

// ---------------------------------------------------------------- 相机常量
#define OFF_CHAIN1      0x1386FE10ULL
#define OFF_P1          0xB8ULL
#define OFF_VAL         0x5DCULL

#define RATE            1.65f
#define ZOOM_TICK_MS    400L
#define VAL_MIN         0.05f
#define VAL_HARD_CAP    3000.0f
#define EQ_EPS          0.02f
#define DRIFT_EPS       0.02f
#define FLOOR_FACTOR    1.05f

// ---------------------------------------------------------------- 透视常量
#define VIS_TICK_MS      40L
#define VIS_REFRESH      50L
#define VIS_MAX          96
#define VIS_CALL_EVERY   2
#define IL2CPP_ARR_LEN   0x18UL
#define IL2CPP_ARR_DATA  0x20UL

// ---------------------------------------------------------------- 日志
static int g_loglines = 0;
static void dlog(const char *fmt, ...) {
    if (g_loglines > 400) return;
    g_loglines++;
    const char *home = getenv("HOME");
    if (!home) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/hokvision.txt", home);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    char buf[320];
    va_list ap; va_start(ap, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len > 0) (void)!write(fd, buf, (size_t)len);
    close(fd);
}

// ---------------------------------------------------------------- 模块查找
// "UnityFramework" 每字节 XOR 0x5A
static const unsigned char kEncName[15] = {
    0x0F, 0x34, 0x33, 0x2E, 0x23, 0x1C, 0x28, 0x3B,
    0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31, 0x5A
};
static uintptr_t find_module(void) {
    char name[24];
    memset(name, 0, sizeof(name));
    for (int i = 0; i < 15; i++) name[i] = (char)(kEncName[i] ^ 0x5A);
    uintptr_t found = 0;
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm == NULL) continue;
        if (strstr(nm, name) != NULL) { found = (uintptr_t)_dyld_get_image_header(i); break; }
    }
    memset(name, 0, sizeof(name));
    return found;
}

// ---------------------------------------------------------------- il2cpp 接口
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

static void *g_uf = NULL;
static int g_il2cpp_ok = 0;

static void *sym(const char *n) {
    void *p = NULL;
    if (g_uf) p = dlsym(g_uf, n);
    if (!p) p = dlsym(RTLD_DEFAULT, n);
    if (!p) p = dlsym(RTLD_NEXT, n);
    return p;
}

static int il2cpp_resolve(void) {
    if (g_il2cpp_ok) return 1;
    g_uf = dlopen("@executable_path/Frameworks/UnityFramework.framework/UnityFramework", RTLD_LAZY);
    if (!g_uf) g_uf = dlopen("UnityFramework", RTLD_LAZY);
    if (!g_uf) g_uf = dlopen(NULL, RTLD_LAZY);
    p_domain_get          = (fn0)sym("il2cpp_domain_get");
    p_domain_get_assemblies = (fn_asm)sym("il2cpp_domain_get_assemblies");
    p_assembly_get_image  = (fn_img)sym("il2cpp_assembly_get_image");
    p_class_from_name     = (fn_cls)sym("il2cpp_class_from_name");
    p_class_get_field_from_name = (fn_fld)sym("il2cpp_class_get_field_from_name");
    p_field_get_offset    = (fn_foff)sym("il2cpp_field_get_offset");
    p_class_get_method_from_name = (fn_mth)sym("il2cpp_class_get_method_from_name");
    p_runtime_invoke      = (fn_inv)sym("il2cpp_runtime_invoke");
    p_type_get_object     = (fn_tobj)sym("il2cpp_type_get_object");
    p_class_get_type      = (fn_ctype)sym("il2cpp_class_get_type");
    dlog("[il] uf=%p dom=%p asm=%p img=%p cls=%p fld=%p off=%p mth=%p inv=%p tobj=%p ctype=%p\n",
         g_uf, (void*)p_domain_get, (void*)p_domain_get_assemblies, (void*)p_assembly_get_image,
         (void*)p_class_from_name, (void*)p_class_get_field_from_name, (void*)p_field_get_offset,
         (void*)p_class_get_method_from_name, (void*)p_runtime_invoke,
         (void*)p_type_get_object, (void*)p_class_get_type);
    if (!p_domain_get || !p_domain_get_assemblies || !p_assembly_get_image || !p_class_from_name) return 0;
    g_il2cpp_ok = 1;
    return 1;
}

static void *g_actor = NULL;
static size_t g_off_logic = 0;
static size_t g_off_mesh = 0;
static const void *g_set_visible = NULL;
static void *g_objcls = NULL;
static const void *g_find = NULL;
static int g_find_argc = 0;
static int g_vis_ready = 0;

static void resolve_vis(void) {
    if (g_vis_ready) return;
    if (!il2cpp_resolve()) return;
    size_t n = 0;
    const void **as = p_domain_get_assemblies(p_domain_get(), &n);
    if (!as || n == 0) { dlog("[vis] no assemblies\n"); return; }

    for (size_t i = 0; i < n && !g_actor; i++) {
        void *img = p_assembly_get_image(as[i]);
        if (!img) continue;
        void *k = p_class_from_name(img, "Assets.Scripts.GameLogic", "ActorLinker");
        if (!k) k = p_class_from_name(img, "", "ActorLinker");
        if (k) g_actor = k;
    }
    dlog("[vis] ActorLinker=%p (asm %zu)\n", g_actor, n);
    if (!g_actor) return;

    if (p_class_get_field_from_name && p_field_get_offset) {
        void *fl = p_class_get_field_from_name(g_actor, "_logicVisible");
        void *fm = p_class_get_field_from_name(g_actor, "_meshVisible");
        if (fl) g_off_logic = p_field_get_offset(fl);
        if (fm) g_off_mesh  = p_field_get_offset(fm);
        dlog("[vis] off logic=%zu(%p) mesh=%zu(%p)\n", g_off_logic, fl, g_off_mesh, fm);
    }
    if (p_class_get_method_from_name) {
        g_set_visible = p_class_get_method_from_name(g_actor, "SetVisible", 1);
        dlog("[vis] SetVisible=%p\n", (void*)g_set_visible);
    }
    if (p_class_get_type && p_type_get_object && p_runtime_invoke) {
        for (size_t i = 0; i < n && !g_objcls; i++) {
            void *img = p_assembly_get_image(as[i]);
            if (!img) continue;
            void *k = p_class_from_name(img, "UnityEngine", "Object");
            if (k) g_objcls = k;
        }
        if (g_objcls) {
            g_find = p_class_get_method_from_name(g_objcls, "FindObjectsOfType", 1);
            g_find_argc = 1;
            if (!g_find) { g_find = p_class_get_method_from_name(g_objcls, "FindObjectsByType", 2); g_find_argc = 2; }
        }
        dlog("[vis] Obj=%p find=%p argc=%d\n", g_objcls, (void*)g_find, g_find_argc);
    }
    g_vis_ready = 1;
}

// ---------------------------------------------------------------- 相机读写
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t,
                                            mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);

static uintptr_t g_base = 0;
static uint64_t g_p2 = 0;
static float g_ref = 0.0f, g_last = 0.0f;
static int g_hasref = 0;
static volatile int g_in_battle = 0;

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
    if (g_base == 0) {
        g_base = find_module();
        if (g_base == 0) return;
    }
    uint64_t p1 = 0, p2 = 0;
    if (rd_q((uint64_t)g_base + OFF_CHAIN1, &p1) != 0 || p1 == 0) { g_in_battle = 0; g_p2 = 0; g_hasref = 0; return; }
    if (rd_q(p1 + OFF_P1, &p2) != 0 || p2 == 0) { g_in_battle = 0; g_p2 = 0; g_hasref = 0; return; }
    float cur = 0.0f;
    if (rd_f(p2 + OFF_VAL, &cur) != 0) { g_in_battle = 0; g_p2 = 0; g_hasref = 0; return; }
    if (!(cur >= VAL_MIN && cur < VAL_HARD_CAP)) { g_in_battle = 0; g_p2 = 0; g_hasref = 0; return; }
    g_in_battle = 1;

    if (p2 != g_p2) { g_p2 = p2; g_hasref = 0; }
    if (!g_hasref || fabsf(cur - g_last) > DRIFT_EPS) { g_ref = cur; g_last = cur; g_hasref = 1; }

    float target = g_ref * RATE;
    float floorv = g_ref * FLOOR_FACTOR;
    if (target < floorv) target = floorv;
    if (target > VAL_HARD_CAP) target = VAL_HARD_CAP;
    if (fabsf(cur - target) <= EQ_EPS) return;
    kern_return_t kr = mach_vm_write(mach_task_self(), (mach_vm_address_t)(p2 + OFF_VAL),
                                     (vm_offset_t)&target, (mach_msg_type_number_t)sizeof(float));
    if (kr == KERN_SUCCESS) g_last = target;
}

// ---------------------------------------------------------------- 透视执行
static int  g_vis_count = 0;
static long g_vis_tickn = 0;

static void poke_visible(void *obj) {
    if (!obj) return;
    if (g_off_logic) *(volatile uint8_t *)((char *)obj + g_off_logic) = 1;
    if (g_off_mesh)  *(volatile uint8_t *)((char *)obj + g_off_mesh)  = 1;
}

static void vis_tick(void) {
    if (!g_in_battle) return;
    resolve_vis();
    if (!g_vis_ready) return;

    static void *arr = NULL;
    static long last_refresh = -100000;
    if (!arr || g_vis_tickn - last_refresh >= VIS_REFRESH) {
        last_refresh = g_vis_tickn;
        arr = NULL;
        if (g_find && g_objcls && p_type_get_object && p_class_get_type) {
            const void *tp = p_class_get_type(g_actor);
            void *tobj = tp ? p_type_get_object(tp) : NULL;
            if (tobj) {
                void *params[2];
                int sortmode = 0;
                params[0] = tobj;
                params[1] = &sortmode;
                arr = p_runtime_invoke(g_find, NULL, params, NULL);
            }
        }
        if (arr) {
            uintptr_t len = *(uintptr_t *)((char *)arr + IL2CPP_ARR_LEN);
            g_vis_count = (int)len;
            dlog("[vis] tick=%ld arr=%p len=%lu logic=%zu mesh=%zu setvis=%p\n",
                 g_vis_tickn, arr, (unsigned long)len, g_off_logic, g_off_mesh, (void*)g_set_visible);
        } else {
            g_vis_count = 0;
            dlog("[vis] tick=%ld FindObjects failed find=%p\n", g_vis_tickn, (void*)g_find);
        }
    }
    if (!arr || g_vis_count <= 0) return;

    int limit = g_vis_count > VIS_MAX ? VIS_MAX : g_vis_count;
    void **data = (void **)((char *)arr + IL2CPP_ARR_DATA);
    for (int i = 0; i < limit; i++) {
        void *o = data[i];
        if (!o) continue;
        poke_visible(o);
        if (g_set_visible && p_runtime_invoke && (g_vis_tickn % VIS_CALL_EVERY) == 0) {
            uint8_t one = 1;
            void *p[1]; p[0] = &one;
            (void)p_runtime_invoke(g_set_visible, o, p, NULL);
        }
    }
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
    for (;;) { g_vis_tickn++; vis_tick(); nanosleep(&ts, NULL); }
    return NULL;
}

__attribute__((constructor))
static void hokvision_start(void) {
    dlog("=== HokVision start pid=%d RATE=%.2f ===\n", (int)getpid(), (double)RATE);
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return;
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    (void)pthread_create(&th, &attr, zoom_worker, NULL);
    (void)pthread_create(&th, &attr, vis_worker, NULL);
    pthread_attr_destroy(&attr);
}
