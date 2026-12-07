// wzv2.c —— 静默版相机距离调节器（纯 C，无 ObjC，无 UI，无日志）
//
// 按「WZView 静默版 v2 实现规格」实现，两处调整：
//   1) VAL_MIN 校验改为 >=，避免引擎基础值恰为 1.0 时全盘判失败
//   2) RATE 取 1.65
//
// 写值策略的核心：基准永远取自引擎当前值（g_ref = cur），不做累乘。
// 否则每 tick 会 1.65 × 1.65 无限增长。同一场景内靠幂等判定只写一次。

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

// ---------------------------------------------------------------- 常量表
#define OFF_CHAIN1      0x1386FE10ULL
#define OFF_P1          0xB8ULL
#define OFF_VAL         0x5DCULL

#define RATE            1.65f
#define TICK_MS         450L

#define VAL_MIN         0.05f
#define VAL_HARD_CAP    3000.0f
#define EQ_EPS          0.02f
#define DRIFT_EPS       0.02f

#define FLOOR_FACTOR    1.05f

// ---------------------------------------------------------------- 错误码（仅内部状态，不输出）
enum {
    E_OK = 0,
    E_NO_MODULE,
    E_P1_NULL,
    E_P2_NULL,
    E_READ,
    E_RANGE,
    E_WRITE
};

// iOS SDK 禁用 <mach/mach_vm.h>，原型自己声明
extern kern_return_t mach_vm_read_overwrite(vm_map_t target_task,
                                           mach_vm_address_t address,
                                           mach_vm_size_t size,
                                           mach_vm_address_t data,
                                           mach_vm_size_t *outsize);
extern kern_return_t mach_vm_write(vm_map_t target_task,
                                   mach_vm_address_t address,
                                   vm_offset_t data,
                                   mach_msg_type_number_t dataCnt);

// ---------------------------------------------------------------- 状态
static __attribute__((visibility("hidden"))) uintptr_t g_base   = 0;
static __attribute__((visibility("hidden"))) uint64_t  g_p2     = 0;
static __attribute__((visibility("hidden"))) float     g_ref    = 0.0f;
static __attribute__((visibility("hidden"))) float     g_last   = 0.0f;
static __attribute__((visibility("hidden"))) int       g_hasref = 0;

// 诊断日志：只写沙盒 Documents，最多 120 行。定位完可以整段删掉。
static __attribute__((visibility("hidden"))) int g_loglines = 0;
static __attribute__((visibility("hidden"))) void dlog(const char *fmt, ...) {
    if (g_loglines > 120) return;
    g_loglines++;
    const char *home = getenv("HOME");
    if (!home) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/wzv2log.txt", home);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    char buf[256];
    va_list ap; va_start(ap, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len > 0) (void)!write(fd, buf, (size_t)len);
    close(fd);
}

// ---------------------------------------------------------------- 模块查找
// "UnityFramework" 每字节 XOR 0x5A
static __attribute__((visibility("hidden"))) const unsigned char kEncName[15] = {
    0x0F, 0x34, 0x33, 0x2E, 0x23, 0x1C, 0x28, 0x3B,
    0x37, 0x3F, 0x2D, 0x35, 0x28, 0x31, 0x5A
};

static __attribute__((visibility("hidden")))
uintptr_t find_module(void) {
    char name[24];
    memset(name, 0, sizeof(name));
    for (int i = 0; i < 15; i++) name[i] = (char)(kEncName[i] ^ 0x5A);

    uintptr_t found = 0;
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm == NULL) continue;
        if (strstr(nm, name) != NULL) {
            found = (uintptr_t)_dyld_get_image_header(i);
            break;
        }
    }
    memset(name, 0, sizeof(name));
    return found;
}

// ---------------------------------------------------------------- 安全读
static __attribute__((visibility("hidden")))
int read_qword(uint64_t addr, uint64_t *out) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)addr,
                                              (mach_vm_size_t)8,
                                              (mach_vm_address_t)out,
                                              &got);
    return (kr == KERN_SUCCESS && got == 8) ? E_OK : E_READ;
}

static __attribute__((visibility("hidden")))
int read_float(uint64_t addr, float *out) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)addr,
                                              (mach_vm_size_t)4,
                                              (mach_vm_address_t)out,
                                              &got);
    return (kr == KERN_SUCCESS && got == 4) ? E_OK : E_READ;
}

// ---------------------------------------------------------------- 一次 tick
static __attribute__((visibility("hidden")))
int tick(void) {
    if (g_base == 0) {
        g_base = find_module();
        if (g_base == 0) return E_NO_MODULE;
    }

    uint64_t p1 = 0, p2 = 0;
    if (read_qword((uint64_t)g_base + OFF_CHAIN1, &p1) != E_OK) {
        dlog("[read p1 fail] base=%p\n", (void*)g_base);
        g_hasref = 0; g_p2 = 0; return E_READ;
    }
    if (p1 == 0) { g_hasref = 0; g_p2 = 0; return E_P1_NULL; }

    if (read_qword(p1 + OFF_P1, &p2) != E_OK) {
        g_hasref = 0; g_p2 = 0; return E_READ;
    }
    if (p2 == 0) { g_hasref = 0; g_p2 = 0; return E_P2_NULL; }

    float cur = 0.0f;
    if (read_float(p2 + OFF_VAL, &cur) != E_OK) {
        g_hasref = 0; g_p2 = 0; return E_READ;
    }
    // 规格写的是 cur > VAL_MIN；基础值恰为 1.0 时会被判死，这里用 >=
    if (!(cur >= VAL_MIN && cur < VAL_HARD_CAP)) {
        g_hasref = 0; g_p2 = 0; return E_RANGE;
    }

    // 对象变更：切场景 / 重建
    if (p2 != g_p2) { g_p2 = p2; g_hasref = 0; }

    // 引擎自己重设了值（首帧、切场景、按帧重算）→ 重新取基准
    if (!g_hasref || fabsf(cur - g_last) > DRIFT_EPS) {
        g_ref = cur;
        g_last = cur;
        g_hasref = 1;
    }

    float target = g_ref * RATE;

    // 下限：不低于基准的 105%
    float floorv = g_ref * FLOOR_FACTOR;
    if (target < floorv) target = floorv;
    if (target > VAL_HARD_CAP) target = VAL_HARD_CAP;

    dlog("[tick] base=%p p1=%p p2=%p cur=%.4f ref=%.4f target=%.4f hasref=%d\n",
         (void*)g_base, (void*)p1, (void*)p2, cur, g_ref, target, g_hasref);

    // 幂等：已经生效就不重复写
    if (fabsf(cur - target) <= EQ_EPS) { dlog("[skip] already eq\n"); return E_OK; }

    kern_return_t kr = mach_vm_write(mach_task_self(),
                                     (mach_vm_address_t)(p2 + OFF_VAL),
                                     (vm_offset_t)&target,
                                     (mach_msg_type_number_t)sizeof(float));
    dlog("[write] kr=%d val=%.4f\n", (int)kr, target);
    if (kr != KERN_SUCCESS) return E_WRITE;
    g_last = target;
    return E_OK;
}

// ---------------------------------------------------------------- 线程
static __attribute__((visibility("hidden")))
void *worker_entry(void *arg) {
    (void)arg;
    struct timespec ts;
    ts.tv_sec  = TICK_MS / 1000;
    ts.tv_nsec = (TICK_MS % 1000) * 1000000L;
    for (;;) {
        (void)tick();
        nanosleep(&ts, NULL);
    }
    return NULL;
}

__attribute__((constructor))
static void wzv2_start(void) {
    dlog("=== wzv2 start pid=%d RATE=%.2f ===\n", (int)getpid(), (double)RATE);
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return;
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    (void)pthread_create(&th, &attr, worker_entry, NULL);
    pthread_attr_destroy(&attr);
}
