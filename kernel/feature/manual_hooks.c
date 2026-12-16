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
#include <linux/jump_label.h>
#include <linux/ptrace.h>
#include <linux/sched/task_stack.h>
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
#include "feature/sulog.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_event_bridge.h"
#include "hook/syscall_hook.h"
#include "hook/tp_marker.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "preinit/preinit.h"
#include "runtime/ksud.h"
#include "selinux/selinux.h"
#include "sulog/event.h"
#include "supercall/supercall.h"

// Manual adapters: KSU flows run from kernel-tree patch points, not syscall hooks.
// Layout must match struct user_arg_ptr in fs/exec.c and ksud_integration.c.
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

// Manual mode does not link the bridge; the ksud execve key lives here.
DEFINE_STATIC_KEY_TRUE(ksud_execve_key);

void ksu_stop_ksud_execve_hook(void)
{
    static_branch_disable(&ksud_execve_key);
}

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"
static long ksu_manual_execveat(const struct pt_regs *regs)
{
    if (unlikely(!ksu_syscall_table))
        return -ENOSYS;
    return ksu_syscall_table[__NR_execveat](regs);
}

static inline bool ksu_task_tp_marked(void)
{
    return ksu_task_marked(current);
}

// Automatic hooks only saw tp-marked tasks; manual hooks run for everyone.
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

    // shell (2000) is normally seccomp-free.
    return current_uid().val == 2000;
}

static char __user *ksu_manual_sh_user_path(void)
{
    static const char sh_path[] = SH_PATH;

    return userspace_stack_buffer(sh_path, sizeof(sh_path));
}

static bool ksu_manual_user_filename_is_su(const char __user *filename_user)
{
    char path[sizeof(SU_PATH)];
    const char __user *name = (const char __user *)untagged_addr((unsigned long)filename_user);
    u64 word;
    long len;

    if (!filename_user)
        return false;

    // stat/access are hot and almost never name su; reject on the first
    // word instead of paying for a user copy.
    if (get_user(word, (const u64 __user *)name))
        return false;
    if (memcmp(&word, "/system/", sizeof(word)))
        return false;

    len = strncpy_from_user(path, name, sizeof(path));
    return len == sizeof(SU_PATH) - 1 && !memcmp(path, SU_PATH, sizeof(SU_PATH) - 1);
}

static int ksu_manual_redirect_user_filename(const char __user **filename_user)
{
    char __user *target;

    if (!filename_user || !*filename_user)
        return 0;

    // Filename first: faccessat/stat are hot and rarely name su; skip the allowlist walk.
    if (!ksu_su_compat_enabled || !ksu_manual_user_filename_is_su(*filename_user))
        return 0;

    if (!ksu_manual_su_allowed())
        return 0;

    // sh, not ksud: the orig syscall runs with caller creds after we return and cannot
    // enter /data/adb; execve still enters ksud via filp_open under ksu_cred.
    target = ksu_manual_sh_user_path();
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

    _Static_assert(offsetof(struct filename, name) == 0, "struct filename name must be first");
    kname = filename->name;

    // Nested re-entries (empty path, /proc/self/fd/N): no path to match, no sulog.
    if (kname[0] == '\0' || (!memcmp(kname, "/proc/se", 8) && !memcmp(kname + 8, "lf/fd/", 6)))
        return 0;

#ifdef CONFIG_COMPAT
    is_compat = uargv ? uargv->is_compat : false;
#endif
    if (!is_compat) {
        argv_native = uargv ? uargv->ptr.native : NULL;
        envp_native = uenvp ? uenvp->ptr.native : NULL;
    }

    if (uargv && static_branch_unlikely(&ksud_execve_key)) {
        ksu_handle_execveat_ksud(kname, uargv);
    }

    // Nested exec returns with the runner installed; blank the outer path and reset
    // dfd/flags so it fails instead of re-execing init from the runner's mm.
    if (current->pid == 1 && !is_compat &&
        ksu_preinit_handle_execve_manual(kname, argv_native, envp_native)) {
        if (fd)
            *fd = AT_FDCWD;
        if (flags)
            *flags &= ~AT_EMPTY_PATH;
        ((char *)filename->name)[0] = '\0';
        return 0;
    }

    if (current_euid().val == 0 && !is_compat && ksu_sulog_is_enabled()) {
        const char __user *fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);

        if (fn_buf)
            pending_root = ksu_sulog_capture_root_execve(fn_buf, argv_native, GFP_KERNEL);
    }

    if (current->pid != 1 && is_init(current_cred())) {
        if (!strcmp(kname, KSUD_PATH)) {
            escape_to_root_for_init();
        } else if (!strstr(kname, "/app_process") && !strstr(kname, "/adbd") &&
                   !strstr(kname, "/stub_zygote")) {
            ksu_unmark_current();
        }

        if (!is_compat && ksu_adb_root_is_enabled()) {
            struct pt_regs regs = { 0 };
            const char __user *fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);

            if (fn_buf) {
                PT_REGS_PARM2(&regs) = (unsigned long)fn_buf;
                PT_REGS_SYSCALL_PARM4(&regs) = (unsigned long)envp_native;
                // setup_ld_preload uses user_stack_pointer(regs); zeroed sp fails.
                regs.sp = user_stack_pointer(task_pt_regs(current));
                ret = ksu_adb_root_handle_execveat(&regs);
                if (!ret && uenvp)
                    uenvp->ptr.native =
                        (const char __user *const __user *)PT_REGS_SYSCALL_PARM4(&regs);
                if (ret)
                    pr_err("manual_hooks: adb root failed: %ld\n", ret);
                ret = 0;
            }
        }
        if (pending_root)
            ksu_sulog_emit_pending(pending_root, ret, GFP_KERNEL);
        return 0;
    }

    if (ksu_su_compat_enabled && fd && *fd == AT_FDCWD && (!flags || !*flags) &&
        ksu_manual_kernel_filename_is_su(kname) && ksu_manual_su_allowed()) {
        struct ksu_sulog_pending_event *pending_su = NULL;
        const char __user *fn_buf = NULL;

        if (!is_compat && ksu_sulog_is_enabled())
            fn_buf = userspace_stack_buffer(kname, strnlen(kname, 4096) + 1);
        if (fn_buf)
            pending_su = ksu_sulog_capture_sucompat(fn_buf, argv_native, GFP_KERNEL);

        ret = escape_with_root_profile();
        ksu_sulog_emit_pending(pending_su, ret, GFP_KERNEL);
        if (ret) {
            pr_err("manual_hooks: escape_with_root_profile failed: %ld\n", ret);
        } else if (!is_compat && !ksu_manual_exec_ksud(uargv, uenvp)) {
            // Nested exec returned with ksud installed; blank outer path so it fails
            // instead of re-execing su (which would close the su-session fd).
            {
                int su_fd = ksu_install_su_fd();

                if (su_fd < 0)
                    pr_warn("manual_hooks: install su session fd failed: %d\n", su_fd);
            }
            ((char *)filename->name)[0] = '\0';
        } else {
            static const char sh[16] = SH_PATH;

            memcpy((char *)filename->name, sh, sizeof(sh));
            ret = 0;
        }
    }

    if (pending_root)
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
