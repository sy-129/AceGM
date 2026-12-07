// WZQuiet.c —— 王者荣耀视距（静默版）
//
// 设计目标：把可被检测的特征压到最低。
//   1. 没有 ObjC 类（不注册任何 class，objc_getClassList 里查不到我们）
//   2. 没有 UI（不建 UIView / UIWindow / 悬浮球）
//   3. 没有可读字符串（日志全砍，只剩一个 "UnityFramework" 模块名，游戏自己也有）
//   4. 没有 hook（不替换任何函数指针，不打断点，不 mprotect，代码页零改动）
//   5. 只有一次 mach_vm_write：把相机缩放的那个 float 改成目标值
//
// 指针链逆自 iOSkuka 的 H5GG 脚本（config5.json featureModules.wzryView）：
//   p1 = *(u64*)(UnityFramework + 0x1386FE10)
//   p2 = *(u64*)(p1 + 0xB8)
//   f  =  (f32*)(p2 + 0x5DC)
//
// 唯一残留的可见面：这个 dylib 本身会出现在 dyld 的 image 列表里。
// 所以文件请改成一个像系统库的名字再注入。

#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <math.h>
#include <string.h>

// iOS SDK 禁用了 <mach/mach_vm.h>，但符号在 libSystem 里导出。
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t,
                                            mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t,
                                   mach_msg_type_number_t);

#define OFF_GLOBAL 0x1386FE10ULL
#define OFF_CHAIN1 0xB8ULL
#define OFF_FINAL  0x5DCULL

#define TARGET_ZOOM 2.0f     // 想改视距就改这一个数：0.5 = 拉远一半，3.0 = 拉远三倍

static int ok_addr(uint64_t a) {
    return a >= 0x100000000ULL && a < 0x800000000000ULL && (a & 3) == 0;
}

static int rd(void *dst, uint64_t addr, mach_vm_size_t len) {
    if (!addr) return 0;
    mach_vm_size_t got = 0;
    return mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)addr, len,
                                  (mach_vm_address_t)dst, &got) == KERN_SUCCESS && got == len;
}

static uintptr_t base(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (p && strstr(p, "UnityFramework")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

// 返回 1 = 已写入（或本来就是这个值）
static int apply(void) {
    static uintptr_t b = 0;
    if (!b) { b = base(); if (!b) return 0; }

    uint64_t p1 = 0, p2 = 0;
    if (!rd(&p1, b + OFF_GLOBAL, 8) || !ok_addr(p1)) return 0;
    if (!rd(&p2, p1 + OFF_CHAIN1, 8) || !ok_addr(p2)) return 0;

    uint64_t fin = p2 + OFF_FINAL;
    if (!ok_addr(fin)) return 0;

    float cur = 0;
    if (!rd(&cur, fin, 4)) return 0;
    if (!(fabsf(cur) < 1000.0f)) return 0;      // 值不合理就不碰

    if (fabsf(cur - TARGET_ZOOM) < 0.001f) return 1;   // 已经是目标值

    float v = TARGET_ZOOM;
    return mach_vm_write(mach_task_self(), (mach_vm_address_t)fin,
                         (vm_offset_t)&v, sizeof(v)) == KERN_SUCCESS;
}

static void *worker(void *arg) {
    (void)arg;
    for (;;) {
        apply();
        usleep(500000);      // 500ms 一次，链没就绪时是空转
    }
    return 0;
}

__attribute__((constructor))
static void start(void) {
    pthread_t t;
    pthread_attr_t a;
    if (pthread_attr_init(&a) == 0) {
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_create(&t, &a, worker, 0);
        pthread_attr_destroy(&a);
    }
}
