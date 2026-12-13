#ifndef __KSU_H_PREINIT
#define __KSU_H_PREINIT

#include <linux/types.h>
#include <asm/ptrace.h>

#ifndef KSU_NO_PREINIT
void ksu_preinit_init(void);
void ksu_preinit_exit(void);

// Swap the runner in for PID 1's "/system/bin/init selinux_setup" execve.
// Returns true when it issued the syscall itself; the result is in *ret.
bool ksu_preinit_handle_execve(const char __user **filename_user, const char __user *const __user *argv_user,
                               int orig_nr, struct pt_regs *regs, long *ret);

// Drop the staged runner if selinux_setup was never seen.
void ksu_preinit_release(void);

// Manual-hook variant (CONFIG_KSU_MANUAL_HOOKS): same swap as
// ksu_preinit_handle_execve(), but called from do_execveat_common()
// with the resolved kernel filename instead of pt_regs. Returns
// false when the caller should proceed with the original exec.
bool ksu_preinit_handle_execve_manual(const char *kernel_filename,
                                      const char __user *const __user *argv_native,
                                      const char __user *const __user *envp_native);

// Whether the runner is built in and not disabled with preinit=0.
bool ksu_preinit_enabled_param(void);
#else
static inline void ksu_preinit_init(void)
{
}
static inline void ksu_preinit_exit(void)
{
}
static inline bool ksu_preinit_handle_execve(const char __user **filename_user,
                                             const char __user *const __user *argv_user, int orig_nr,
                                             struct pt_regs *regs, long *ret)
{
    return false;
}
static inline void ksu_preinit_release(void)
{
}
static inline bool ksu_preinit_handle_execve_manual(const char *kernel_filename,
                                                     const char __user *const __user *argv_native,
                                                     const char __user *const __user *envp_native)
{
    return false;
}
static inline bool ksu_preinit_enabled_param(void)
{
    return false;
}
#endif

#endif // __KSU_H_PREINIT
