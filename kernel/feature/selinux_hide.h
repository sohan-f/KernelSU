#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

#include <linux/fs.h>
#include <linux/types.h>

struct av_decision;
struct dentry;
struct file;
struct page;

void ksu_selinux_hide_init(void);
void ksu_selinux_hide_exit(void);
void ksu_selinux_hide_drop_backup_if_unused(void);
void ksu_selinux_hide_handle_second_stage(void);
void ksu_selinux_hide_handle_post_fs_data(void);

// Tiny selinux_hide manual entry points, called from kernel source
// patches in security/security.c and security/selinux/.
int ksu_hide_setprocattr(const char *name, void *value, size_t size);
int ksu_hide_inode_setxattr(struct dentry *dentry, const char *name, const void *value, size_t size,
                            int flags);
struct page *ksu_hide_kernel_status_page(void);
void ksu_hide_sanitize_transaction(struct file *file, char *data, size_t size);
void ksu_hide_swap_seqno(struct av_decision *avd);
void ksu_hide_slow_avc_audit(u32 *tsid);

// Track a sepolicy rule (cmd + NULL-terminated args) for hiding.
void ksu_hide_track_sepolicy_cmd(u32 cmd, const char *args[]);

#endif
