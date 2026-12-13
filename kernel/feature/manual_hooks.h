// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 \xx - downstream extension, see manual_hooks.c.

#ifndef __KSU_H_MANUAL_HOOKS
#define __KSU_H_MANUAL_HOOKS

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>

struct filename;

// Called from kernel-tree patches; signatures mirror the patched kernel functions.

int ksu_handle_execveat(int *fd, struct filename **filename, void *argv, void *envp, int *flags);
int ksu_handle_faccessat(int *dfd, const char __user **filename, int *mode, int *flags);
int ksu_handle_stat(int *dfd, const char __user **filename, int *flags);
int ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags);
int ksu_file_permission(struct file *file, int mask);

#endif
