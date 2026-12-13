// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 \xx - downstream extension, see manual_hooks.c.

#ifndef __KSU_H_MANUAL_HOOKS
#define __KSU_H_MANUAL_HOOKS

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>

struct filename;

// Manual hook entry points called from kernel source patches
// (see CONFIG_KSU_MANUAL_HOOKS). Signatures take the arguments of the
// kernel functions they are patched into, mirroring the old manual
// integration points: do_execveat_common(), do_faccessat(), vfs_statx
// via SYSCALL_DEFINE(newfstatat), security_task_fix_setuid() and
// security_file_permission().

int ksu_handle_execveat(int *fd, struct filename **filename, void *argv, void *envp, int *flags);
int ksu_handle_faccessat(int *dfd, const char __user **filename, int *mode, int *flags);
int ksu_handle_stat(int *dfd, const char __user **filename, int *flags);
int ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags);
int ksu_file_permission(struct file *file, int mask);

#endif
