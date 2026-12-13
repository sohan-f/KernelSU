#ifndef __KSU_H_KSUD
#define __KSU_H_KSUD

#include <asm/syscall.h>

#define KSUD_PATH "/data/adb/ksud"

void ksu_ksud_init();
void ksu_ksud_exit();

void ksu_execve_hook_ksud(const struct pt_regs *regs);
void ksu_execveat_hook_ksud(const struct pt_regs *regs);
void ksu_stop_input_hook_runtime(void);

// Manual-hook entry points (CONFIG_KSU_MANUAL_HOOKS), called from
// feature/manual_hooks.c. Implemented in ksud_integration.c.
struct file;
struct stat;
void ksu_handle_file_permission(struct file *file);
void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);

#endif
