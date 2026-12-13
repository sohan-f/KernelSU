// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * Manual hook adapters based on the xxKSU downstream manual/BL
 * hook design by \xx (backslashxx), ported to the upstream
 * tiann/KernelSU base (upstream code by tiann and the KernelSU
 * contributors). This file is a downstream extension and NOT
 * affiliated with, endorsed by, or maintained by the official
 * KernelSU developers.
 */

#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/ptrace.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/thread_info.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "util.h"
#include "feature/adb_root.h"
#include "feature/manual_hooks.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_event_bridge.h"
#include "hook/syscall_hook.h"
#include "hook/tp_marker.h"
#include "infra/symbol_resolver.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "preinit/preinit.h"
#include "runtime/ksud.h"
#include "selinux/selinux.h"
#include "sulog/event.h"
#include "supercall/supercall.h"

// Manual hook adapters (CONFIG_KSU_MANUAL_HOOKS).
//
// These replace the kprobe/tracepoint syscall hook manager and the
// LSM-hook registrations with direct calls from kernel source patches
// in fs/exec.c, fs/open.c, fs/stat.c, security/security.c and
// kernel/reboot.c. The handlers intentionally operate on the kernel
// arguments available at those points (struct filename in
// do_execveat_common(), user filename pointer in the syscall
// wrappers) instead of the pt_regs/syscall-table dance used by the
// automatic hooks, mirroring the flow in hook/syscall_event_bridge.c.

// Layout must match struct user_arg_ptr in fs/exec.c and in
// runtime/ksud_integration.c (ksu_handle_execveat_ksud).
struct user_arg_ptr {
#ifdef CONFIG_COMPAT
    bool is_compat;
#endif
    union {
        const char __user *const __user *native;
#ifdef CONFIG_COMPAT
        const compat_uptr_t __user *compat;
#endif
    } ptr;
};

void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv);

extern struct static_key_true ksud_execve_key;

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"
#define KSUD_FD_PATH_MAX 32

#if defined(__aarch64__)
#define KSU_MANUAL_EXECVEAT_SYM "__arm64_sys_execveat"
#elif defined(__x86_64__)
#define KSU_MANUAL_EXECVEAT_SYM "__x64_sys_execveat"
#elif defined(__riscv)
#define KSU_MANUAL_EXECVEAT_SYM "__riscv_sys_execveat"
#else
#define KSU_MANUAL_EXECVEAT_SYM "sys_execveat"
#endif

static long (*ksu_manual_execveat_fn)(const struct pt_regs *);

static long ksu_manual_execveat(const struct pt_regs *regs)
{
    if (unlikely(!ksu_manual_execveat_fn)) {
        ksu_manual_execveat_fn =
            (void *)find_kernel_symbol_exact(KSU_MANUAL_EXECVEAT_SYM);
        if (!ksu_manual_execveat_fn) {
            pr_err("manual_hooks: %s not found\n", KSU_MANUAL_EXECVEAT_SYM);
            return -ENOSYS;
        }
    }
    return ksu_manual_execveat_fn(regs);
}

static inline bool ksu_task_tp_marked(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
    return test_task_syscall_work(current, SYSCALL_TRACEPOINT);
#else
    return test_tsk_thread_flag(current, TIF_SYSCALL_TRACEPOINT);
#endif
}

// Automatic hooks only see tp-marked tasks; manual hooks run for
// everyone, so gate on the same grant state plus the escape hatches
// the automatic path relies on (ksu domain, seccomp-free shell/root).
static bool ksu_manual_su_allowed(void)
{
    if (!ksu_su_compat_enabled)
        return false;

    if (!ksu_is_allow_uid_for_current(current_uid().val))
        return false;

    if (ksu_task_tp_marked() || is_ksu_domain())
        return true;

    if (current->seccomp.mode == SECCOMP_MODE_DISABLED)
        return true;

    // adbd shell (uid 2000), normally seccomp-free; allowlist check
    // above already applied the shell_su_adb_only restriction.
    return current_uid().val == 2000;
}

static bool ksu_manual_is_ksud_exists(void)
{
    struct path path;

    return !kern_path(KSUD_PATH, 0, &path) ? (path_put(&path), true) : false;
}

static char __user *ksu_manual_ksud_user_path(void)
{
    static const char ksud_path[] = KSUD_PATH;

    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}

static char __user *ksu_manual_sh_user_path(void)
{
    static const char sh_path[] = SH_PATH;

    return userspace_stack_buffer(sh_path, sizeof(sh_path));
}

static bool ksu_manual_user_filename_is_su(const char __user *filename_user)
{
    char path[sizeof(SU_PATH) + 1];

    if (!filename_user)
        return false;

    memset(path, 0, sizeof(path));
    if (strncpy_from_user(path, (const char __user *)untagged_addr((unsigned long)filename_user),
                          sizeof(path) - 1) < 0)
        return false;

    return !memcmp(path, SU_PATH, sizeof(SU_PATH));
}

static int ksu_manual_redirect_user_filename(const char __user **filename_user)
{
    char __user *target;

    if (!filename_user || !*filename_user)
        return 0;

    if (!ksu_manual_su_allowed())
        return 0;

    if (!ksu_manual_user_filename_is_su(*filename_user))
        return 0;

    target = ksu_manual_is_ksud_exists() ? ksu_manual_ksud_user_path() : ksu_manual_sh_user_path();
    if (target)
        *filename_user = target;

    return 0;
}

int ksu_handle_faccessat(int *dfd, const char __user **filename, int *mode, int *flags)
{
    (void)dfd;
    (void)mode;
    (void)flags;
    return ksu_manual_redirect_user_filename(filename);
}

int ksu_handle_stat(int *dfd, const char __user **filename, int *flags)
{
    (void)dfd;
    (void)flags;
    return ksu_manual_redirect_user_filename(filename);
}

static bool ksu_manual_kernel_filename_is_su(const char *name)
{
    static const char su[16] = SU_PATH;
    const u64 *su_p = (const u64 *)su;
    const u64 *fn_p = (const u64 *)name;

    if (!name)
        return false;

    if ((fn_p[1] & 0x00FFFFFFFFFFFFFFULL) != (su_p[1] & 0x00FFFFFFFFFFFFFFULL))
        return false;

    return fn_p[0] == su_p[0];
}

static int ksu_manual_exec_ksud(struct user_arg_ptr *argv, struct user_arg_ptr *envp)
{
    struct file *ksud_file;
    const struct cred *old_cred;
    struct pt_regs regs = { 0 };
    char fd_path[KSUD_FD_PATH_MAX];
    const char __user *empty_path;
    int tmp_fd;
    long ret;

    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0)
        return tmp_fd;

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        put_unused_fd(tmp_fd);
        return PTR_ERR(ksud_file);
    }

    fd_install(tmp_fd, ksud_file);
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", tmp_fd);

    empty_path = userspace_stack_buffer("", sizeof(""));
    if (!empty_path) {
        ksu_close_fd(tmp_fd);
        return -ENOMEM;
    }

    PT_REGS_SYSCALL_PARM1(&regs) = tmp_fd;
    PT_REGS_PARM2(&regs) = (unsigned long)empty_path;
    PT_REGS_PARM3(&regs) = (unsigned long)argv->ptr.native;
    PT_REGS_SYSCALL_PARM4(&regs) = (unsigned long)envp->ptr.native;
    PT_REGS_PARM5(&regs) = AT_EMPTY_PATH;

    ret = ksu_manual_execveat(&regs);
    if (ret < 0)
        ksu_close_fd(tmp_fd);

    return ret;
}

int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags)
{
    struct user_arg_ptr *uargv = (struct user_arg_ptr *)argv;
    struct user_arg_ptr *uenvp = (struct user_arg_ptr *)envp;
    struct filename *filename;
    const char *kname;
    const char __user *const __user *argv_native = NULL;
    const char __user *const __user *envp_native = NULL;
    struct ksu_sulog_pending_event *pending_root = NULL;
    bool is_compat = false;
    long ret = 0;

    if (!filename_ptr || !*filename_ptr)
        return 0;

    filename = *filename_ptr;
    if (IS_ERR(filename))
        return 0;

    // struct filename starts with char *name (see getname_flags()).
    _Static_assert(offsetof(struct filename, name) == 0, "struct filename name must be first");
    kname = *(char **)filename_ptr;

#ifdef CONFIG_COMPAT
    is_compat = uargv ? uargv->is_compat : false;
#endif
    if (!is_compat) {
        argv_native = uargv ? uargv->ptr.native : NULL;
        envp_native = uenvp ? uenvp->ptr.native : NULL;
    }

    // ksud second-stage / first-zygote detection, as in
    // ksu_hook_execve_common() in the automatic path.
    if (uargv && static_branch_unlikely(&ksud_execve_key)) {
        ksu_handle_execveat_ksud(kname, uargv);
    }

    // PID 1 preinit swap; on success the runner replaces init and
    // this never returns.
    if (current->pid == 1 && !is_compat &&
        ksu_preinit_handle_execve_manual(kname, argv_native, envp_native)) {
        return 0;
    }

    // Root execve sulog capture (bridge parity). The capture helper
    // returns NULL quickly when sulog is disabled.
    if (current_euid().val == 0 && !is_compat) {
        const char __user *fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);

        if (fn_buf)
            pending_root = ksu_sulog_capture_root_execve(fn_buf, argv_native, GFP_KERNEL);
    }

    if (current->pid != 1 && is_init(current_cred())) {
        if (!strcmp(kname, KSUD_PATH)) {
            escape_to_root_for_init();
        } else if (!strstr(kname, "/app_process") && !strstr(kname, "/adbd") &&
                   !strstr(kname, "/stub_zygote")) {
            ksu_clear_task_tracepoint_flag_if_needed(current);
        }

        if (!is_compat) {
            struct pt_regs regs = { 0 };
            const char __user *fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);

            if (fn_buf) {
                PT_REGS_PARM2(&regs) = (unsigned long)fn_buf;
                PT_REGS_SYSCALL_PARM4(&regs) = (unsigned long)envp_native;
                ret = ksu_adb_root_handle_execveat(&regs);
                if (!ret && uenvp)
                    uenvp->ptr.native =
                        (const char __user *const __user *)PT_REGS_SYSCALL_PARM4(&regs);
                if (ret)
                    pr_err("manual_hooks: adb root failed: %ld\n", ret);
                ret = 0;
            }
        }
        ksu_sulog_emit_pending(pending_root, ret, GFP_KERNEL);
        return 0;
    }

    if (ksu_su_compat_enabled && ksu_manual_su_allowed() && fd && *fd == AT_FDCWD &&
        (!flags || !*flags) && ksu_manual_kernel_filename_is_su(kname)) {
        struct ksu_sulog_pending_event *pending_su = NULL;
        const char __user *fn_buf = NULL;

        if (!is_compat)
            fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);
        if (fn_buf)
            pending_su = ksu_sulog_capture_sucompat(fn_buf, argv_native, GFP_KERNEL);

        ret = escape_with_root_profile();
        ksu_sulog_emit_pending(pending_su, ret, GFP_KERNEL);
        if (ret) {
            pr_err("manual_hooks: escape_with_root_profile failed: %ld\n", ret);
        } else if (!is_compat && !ksu_manual_exec_ksud(uargv, uenvp)) {
            // Success never returns here; exec replaced the image.
            ksu_install_su_fd();
        } else {
            // ksud exec failed (or compat task): fall back to sh
            // with the escaped creds, as in the BL hook path.
            static const char sh[16] = SH_PATH;

            memcpy(*(char **)filename_ptr, sh, sizeof(sh));
            ret = 0;
        }
    }

    ksu_sulog_emit_pending(pending_root, ret, GFP_KERNEL);
    return 0;
}

int ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
    if (!new || !old)
        return 0;

    if (flags == LSM_SETID_RES)
        ksu_handle_setresuid(old->uid.val, new->uid.val);

    return 0;
}

int ksu_file_permission(struct file *file, int mask)
{
    (void)mask;
    ksu_handle_file_permission(file);
    return 0;
}
