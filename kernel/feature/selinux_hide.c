// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * Tiny selinux_hide by \xx (backslashxx), ported from the xxKSU
 * downstream fork to the upstream tiann/KernelSU base. This file
 * is a downstream extension and NOT affiliated with, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This replaces upstream's full selinux_hide backport.
 *
 * Instead of swapping in a sanitized policy copy, hide known KSU
 * types/rules by corrupting their first type character to '!' in
 * context strings visible to app processes: setprocattr/setxattr
 * values, selinuxfs transaction (context/access) buffers, the
 * selinux status page (fake page with enforcing=1, zeroed
 * sequence/policyload), and slow AVC audit target SIDs.
 *
 * Entry points are called from manual kernel source patches
 * (CONFIG_KSU_MANUAL_HOOKS); there is no runtime patching here.
 * Hand-rolled hazard pointers (per-CPU slots + atomics) protect
 * the type/rule lists from concurrent readers.
 */

#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#include <linux/cleanup.h>
#endif
#ifndef __cleanup
#define __cleanup(func) __attribute__((cleanup(func)))
#endif
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/gfp.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/delay.h>

#include <security.h>
#include "avc.h"
#include "klog.h" // IWYU pragma: keep
#include "feature/selinux_hide.h"
#include "policy/feature.h"
#include "selinux/selinux.h"
#include "uapi/selinux.h"

static bool ksu_selinux_hide_enabled __read_mostly = true;

static inline bool ksu_hide_applies(void)
{
    if (unlikely(!ksu_selinux_hide_enabled))
        return false;

    // only hook when seccomp is enabled (i.e. unprivileged apps)
    if (current->seccomp.mode == SECCOMP_MODE_DISABLED)
        return false;

    // only appuid
    return current_uid().val >= 10000;
}

// ---------- type/rule lists (hand-rolled hazard pointers) ----------

struct ksu_hide_buf {
    size_t len;
    char data[];
} __attribute__((aligned(sizeof(size_t))));

// types: ":type1:\0:type2:\0..."
static struct ksu_hide_buf *ksu_hide_type_list __read_mostly = NULL;

// rules: ":src1:\0:tgt1:\0:src2:\0:tgt2:\0..."
static struct ksu_hide_buf *ksu_hide_rule_list __read_mostly = NULL;

static DEFINE_MUTEX(selinux_hide_list_mutex);

static struct ksu_hide_buf *__percpu *ksu_selinux_hide_hazptr_slot __read_mostly = NULL;

static void ksu_selinux_hide_alloc_hazptr_slot(void)
{
    ksu_selinux_hide_hazptr_slot = alloc_percpu(struct ksu_hide_buf *);

    if (!ksu_selinux_hide_hazptr_slot) {
        __builtin_trap();
        __builtin_unreachable();
    }
}

// NOTE: can return NULL on uninitialized state
static inline struct ksu_hide_buf *ksu_selinux_hide_get_buf(struct ksu_hide_buf **g_buf)
{
    // reader has to pin its own slot
    preempt_disable();
    struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
    struct ksu_hide_buf *buf;

check_buf:
    buf = __atomic_load_n(g_buf, __ATOMIC_ACQUIRE);
    __atomic_store_n(slot, buf, __ATOMIC_RELEASE);
    // The pin must be globally visible before the second lookup.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    if (buf != __atomic_load_n(g_buf, __ATOMIC_ACQUIRE))
        goto check_buf;

    return buf;
}

static inline void ksu_selinux_hide_put_buf(struct ksu_hide_buf **unused)
{
    struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);

    (void)unused;
    __atomic_store_n(slot, NULL, __ATOMIC_RELEASE);

    preempt_enable();
}

static void ksu_selinux_hide_hazptr_free(struct ksu_hide_buf *old_ptr)
{
    unsigned int cpu;

    if (!old_ptr)
        return;

    // acquire it on ALL cpus: only free once no slot contains old ptr
    for_each_possible_cpu(cpu) {
        struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);

        while (__atomic_load_n(slot, __ATOMIC_ACQUIRE) == old_ptr)
            cpu_relax();
    }

    kfree(old_ptr);
}

static int ksu_hide_expected_argc(u32 cmd)
{
    switch (cmd) {
    case KSU_SEPOLICY_CMD_NORMAL_PERM:
        return 4;
    case KSU_SEPOLICY_CMD_XPERM:
        return 5;
    case KSU_SEPOLICY_CMD_TYPE_STATE:
        return 1;
    case KSU_SEPOLICY_CMD_TYPE:
    case KSU_SEPOLICY_CMD_TYPE_ATTR:
        return 2;
    case KSU_SEPOLICY_CMD_ATTR:
        return 1;
    case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
        return 5;
    case KSU_SEPOLICY_CMD_TYPE_CHANGE:
        return 4;
    case KSU_SEPOLICY_CMD_GENFSCON:
        return 3;
    default:
        return -EINVAL;
    }
}

static noinline void ksu_hide_add_to_list(u32 cmd, const char *args[])
{
    int argc;

    if (!args || !args[0])
        return;

    mutex_lock(&selinux_hide_list_mutex);

    argc = ksu_hide_expected_argc(cmd);

    if (cmd == KSU_SEPOLICY_CMD_TYPE || cmd == KSU_SEPOLICY_CMD_TYPE_ATTR ||
        cmd == KSU_SEPOLICY_CMD_TYPE_STATE || cmd == KSU_SEPOLICY_CMD_ATTR) {
        const char *name = args[0];
        size_t needed_len = strlen(name) + 3; // :type:\0
        size_t old_len = ksu_hide_type_list ? ksu_hide_type_list->len : 0;
        size_t new_total_len = old_len + needed_len;
        struct ksu_hide_buf *new_ptr;
        struct ksu_hide_buf *old_ptr;
        char *w_ptr;

        if (ksu_hide_type_list) {
            size_t offset = 0;

            // anti duplicate
            while (ksu_hide_type_list->len > offset) {
                const char *current_type = ksu_hide_type_list->data + offset;
                char tmp_buf[64];

                snprintf(tmp_buf, sizeof(tmp_buf), ":%s:", name);

                if (!strcmp(current_type, tmp_buf))
                    goto out_unlock;

                offset = offset + strlen(current_type) + 1;
            }
        }

        new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
        new_ptr->len = new_total_len;

        if (ksu_hide_type_list && old_len > 0)
            memcpy(new_ptr->data, ksu_hide_type_list->data, old_len);

        w_ptr = new_ptr->data + old_len;
        sprintf(w_ptr, ":%s:", name);

        old_ptr = __atomic_exchange_n(&ksu_hide_type_list, new_ptr, __ATOMIC_ACQ_REL);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        ksu_selinux_hide_hazptr_free(old_ptr);

        pr_info("selinux_hide: tracking type: %s\n", w_ptr);
    } else if (argc >= 2) {
        const char *src;
        const char *tgt;
        size_t src_needed, tgt_needed, needed_len;
        size_t old_len, new_total_len;
        struct ksu_hide_buf *new_ptr;
        struct ksu_hide_buf *old_ptr;
        char *w_ptr_src, *w_ptr_tgt;

        if (!args[1])
            goto out_unlock;

        src = args[0];
        tgt = args[1];
        src_needed = strlen(src) + 3; // :src:\0
        tgt_needed = strlen(tgt) + 3; // :tgt:\0
        needed_len = src_needed + tgt_needed;

        if (ksu_hide_rule_list) {
            size_t offset = 0;

            // anti duplicate
            while (ksu_hide_rule_list->len > offset) {
                const char *src_chk = ksu_hide_rule_list->data + offset;
                size_t src_sz = strlen(src_chk) + 1; // for \0
                const char *tgt_chk = src_chk + src_sz;
                size_t tgt_sz = strlen(tgt_chk) + 1; // for \0
                char src_buf[64], tgt_buf[64];

                snprintf(src_buf, sizeof(src_buf), ":%s:", src);
                snprintf(tgt_buf, sizeof(tgt_buf), ":%s:", tgt);

                if (!strcmp(src_chk, src_buf) && !strcmp(tgt_chk, tgt_buf))
                    goto out_unlock;

                offset = offset + src_sz + tgt_sz;
            }
        }

        old_len = ksu_hide_rule_list ? ksu_hide_rule_list->len : 0;
        new_total_len = old_len + needed_len;

        new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
        new_ptr->len = new_total_len;

        if (ksu_hide_rule_list && old_len > 0)
            memcpy(new_ptr->data, ksu_hide_rule_list->data, old_len);

        w_ptr_src = new_ptr->data + old_len;
        sprintf(w_ptr_src, ":%s:", src);

        w_ptr_tgt = w_ptr_src + strlen(w_ptr_src) + 1;
        sprintf(w_ptr_tgt, ":%s:", tgt);

        old_ptr = __atomic_exchange_n(&ksu_hide_rule_list, new_ptr, __ATOMIC_ACQ_REL);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        ksu_selinux_hide_hazptr_free(old_ptr);

        pr_info("selinux_hide: tracking rule: %s %s\n", w_ptr_src, w_ptr_tgt);
    }

out_unlock:
    mutex_unlock(&selinux_hide_list_mutex);
}

void ksu_hide_track_sepolicy_cmd(u32 cmd, const char *args[])
{
    ksu_hide_add_to_list(cmd, args);
}

// ---------- context sanitizing ----------

struct ksu_hide_span {
    size_t start;
    size_t end;
};

static __always_inline bool ksu_hide_type_span(const char *str, size_t limit, struct ksu_hide_span *span)
{
    const char *first, *second, *third;
    size_t start, remaining;

    if (!str || !span)
        return false;

    limit = strnlen(str, limit);
    first = __builtin_memchr(str, ':', limit);
    if (!first || first == str)
        return false;

    remaining = limit - (first - str + 1);
    second = __builtin_memchr(first + 1, ':', remaining);
    if (!second || second == first + 1)
        return false;

    start = second - str + 1;
    if (start >= limit)
        return false;

    third = __builtin_memchr(str + start, ':', limit - start);
    span->start = start;
    span->end = third ? (size_t)(third - str) : limit;
    return span->end > start;
}

static __always_inline bool ksu_hide_span_matches(const char *entry, const char *str,
                                                  const struct ksu_hide_span *span)
{
    size_t entry_len = strlen(entry);
    size_t type_len = span->end - span->start;

    return entry_len == type_len + 2 && entry[0] == ':' && entry[type_len + 1] == ':' &&
           !memcmp(entry + 1, str + span->start, type_len);
}

static __always_inline bool ksu_hide_type_in_list(struct ksu_hide_buf *type_buf, const char *str,
                                                  const struct ksu_hide_span *span)
{
    size_t offset = 0;
    bool found = false;

    if (!type_buf)
        return false;

    while (offset < type_buf->len) {
        const char *entry = type_buf->data + offset;

        found |= ksu_hide_span_matches(entry, str, span);
        offset += strlen(entry) + 1;
    }
    return found;
}

static __always_inline bool ksu_hide_sanitize_context(char *str, size_t limit)
{
    struct ksu_hide_span span;
    bool found;

    if (!ksu_hide_type_span(str, limit, &span))
        return false;

    {
        struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) =
            ksu_selinux_hide_get_buf(&ksu_hide_type_list);
        found = ksu_hide_type_in_list(type_buf, str, &span);
    }

    if (found)
        str[span.start] = '!';
    return found;
}

static __always_inline bool ksu_hide_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static __always_inline bool ksu_hide_next_token(const char *str, size_t limit, size_t *offset,
                                                struct ksu_hide_span *token)
{
    size_t pos = *offset;

    while (pos < limit && ksu_hide_space(str[pos]))
        pos++;
    if (pos == limit)
        return false;

    token->start = pos;
    while (pos < limit && !ksu_hide_space(str[pos]))
        pos++;
    token->end = pos;
    *offset = pos;
    return true;
}

static __always_inline bool ksu_hide_access_class_valid(const char *str, const struct ksu_hide_span *token)
{
    size_t pos = token->start;

    if (pos < token->end && (str[pos] == '+' || str[pos] == '-'))
        pos++;
    return pos < token->end && str[pos] >= '0' && str[pos] <= '9';
}

static __always_inline bool ksu_hide_sanitize_access(char *str, size_t limit)
{
    struct ksu_hide_span source, target, class, source_type, target_type;
    size_t offset = 0;
    bool source_hidden, target_hidden, rule_hidden = false;

    if (!str)
        return false;
    limit = strnlen(str, limit);
    if (!ksu_hide_next_token(str, limit, &offset, &source) ||
        !ksu_hide_next_token(str, limit, &offset, &target) ||
        !ksu_hide_next_token(str, limit, &offset, &class) || !ksu_hide_access_class_valid(str, &class))
        return false;

    if (!ksu_hide_type_span(str + source.start, source.end - source.start, &source_type) ||
        !ksu_hide_type_span(str + target.start, target.end - target.start, &target_type))
        return false;

    source_type.start += source.start;
    source_type.end += source.start;
    target_type.start += target.start;
    target_type.end += target.start;

    {
        struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) =
            ksu_selinux_hide_get_buf(&ksu_hide_type_list);
        source_hidden = ksu_hide_type_in_list(type_buf, str, &source_type);
        target_hidden = ksu_hide_type_in_list(type_buf, str, &target_type);
    }

    {
        struct ksu_hide_buf *rule_buf __cleanup(ksu_selinux_hide_put_buf) =
            ksu_selinux_hide_get_buf(&ksu_hide_rule_list);
        size_t rule_offset = 0;

        while (rule_buf && rule_offset < rule_buf->len) {
            const char *src_rule = rule_buf->data + rule_offset;
            const char *tgt_rule = src_rule + strlen(src_rule) + 1;

            // Keep the work independent of which side matches.
            rule_hidden |= (unsigned)ksu_hide_span_matches(src_rule, str, &source_type) &
                           (unsigned)ksu_hide_span_matches(tgt_rule, str, &target_type);
            rule_offset = tgt_rule - rule_buf->data + strlen(tgt_rule) + 1;
        }
    }

    if (source_hidden)
        str[source_type.start] = '!';
    if (target_hidden || rule_hidden)
        str[target_type.start] = '!';
    return source_hidden || target_hidden || rule_hidden;
}

// ---------- manual entry points ----------

int ksu_hide_setprocattr(const char *name, void *value, size_t size)
{
    char *str;

    if (!ksu_hide_applies())
        return 0;

    if (!size || !name || !value)
        return 0;

    if (memcmp(name, "current", sizeof("current")))
        return 0;

    str = (char *)value;
    if (!str[0])
        return 0;

    ksu_hide_sanitize_context(str, size);
    return 0;
}

int ksu_hide_inode_setxattr(struct dentry *dentry, const char *name, const void *value, size_t size,
                            int flags)
{
    char *str;

    (void)dentry;
    (void)flags;

    if (!ksu_hide_applies())
        return 0;

    if (!size || !name || !value)
        return 0;

    if (memcmp(name, "security.selinux", sizeof("security.selinux")))
        return 0;

    str = (char *)value;
    if (!str[0])
        return 0;

    ksu_hide_sanitize_context(str, size);
    return 0;
}

// selinuxfs transaction buffer (context/access query input).
void ksu_hide_sanitize_transaction(struct file *file, char *data, size_t size)
{
    ino_t ino;

    if (!ksu_hide_applies() || !file || !data)
        return;

#define SEL_CONTEXT_INO 5
#define SEL_ACCESS_INO 6

    ino = file_inode(file)->i_ino;
    if (ino == SEL_CONTEXT_INO)
        ksu_hide_sanitize_context(data, size);
    else if (ino == SEL_ACCESS_INO)
        ksu_hide_sanitize_access(data, size);
}

void ksu_hide_swap_seqno(struct av_decision *avd)
{
    if (!ksu_hide_applies() || !avd)
        return;

    avd->seqno = 1;
}

// ---------- fake status page ----------

static struct page *ksu_fake_status_page __read_mostly = NULL;

static int ksu_prepare_fake_status_page(void)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    extern struct selinux_state selinux_state;
    struct page *real_page = selinux_kernel_status_page(&selinux_state);
#else
    struct page *real_page = selinux_kernel_status_page();
#endif
    struct page *new_page;
    struct selinux_kernel_status *real_status, *fake_status;

    if (!real_page)
        return -ENOMEM;

    // we will leak one page but thats fine
    // not a leak when it is used forever :)
    new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!new_page)
        return -ENOMEM;

    real_status = page_address(real_page);
    fake_status = page_address(new_page);

    memcpy(fake_status, real_status, sizeof(*real_status));

    fake_status->enforcing = 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    fake_status->sequence = 4;
    fake_status->policyload = 1;
#else
    fake_status->sequence = 0;
    fake_status->policyload = 0;
#endif

    ksu_fake_status_page = new_page;

    pr_info("selinux_hide: ksu_fake_status_page ready! seq=%d\n", fake_status->sequence);

    return 0;
}

struct page *ksu_hide_kernel_status_page(void)
{
    if (!ksu_hide_applies())
        return NULL;

    if (!ksu_fake_status_page)
        return NULL;

    return ksu_fake_status_page;
}

// ---------- slow AVC audit SID rewrite ----------

static u32 ksu_hide_su_sid __read_mostly = 0;
static u32 ksu_hide_priv_app_sid __read_mostly = 0;

void ksu_hide_slow_avc_audit(u32 *tsid)
{
    if (!ksu_hide_applies() || !tsid)
        return;

    if (*tsid != ksu_hide_su_sid)
        return;

    *tsid = ksu_hide_priv_app_sid;
}

static void ksu_hide_cache_sids(void)
{
    security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &ksu_hide_su_sid);
    security_secctx_to_secid("u:r:priv_app:s0:c512,c768", strlen("u:r:priv_app:s0:c512,c768"),
                             &ksu_hide_priv_app_sid);
    pr_info("selinux_hide: su_sid=%u priv_app_sid=%u\n", ksu_hide_su_sid, ksu_hide_priv_app_sid);
}

// ---------- init ----------

static int ksu_selinux_hide_init_thread(void *data)
{
    const char *ksu_domain_args[] = { KERNEL_SU_DOMAIN, NULL };
    const char *ksu_file_args[] = { KERNEL_SU_FILE, NULL };
    const char *init_adb_args[] = { "init", "adb_data_file", NULL };
    int tries;

    (void)data;
    set_user_nice(current, 19); // low prio

    ksu_hide_add_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_domain_args);
    ksu_hide_add_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_file_args);
    ksu_hide_add_to_list(KSU_SEPOLICY_CMD_NORMAL_PERM, init_adb_args);

    for (tries = 0; tries <= 10; tries++) {
        if (!ksu_prepare_fake_status_page())
            break;
        msleep(1000);
    }

    for (tries = 0; tries <= 10; tries++) {
        ksu_hide_cache_sids();
        if (ksu_hide_su_sid && ksu_hide_priv_app_sid)
            break;
        msleep(1000);
    }

    return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = ksu_selinux_hide_enabled ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    bool enable = value != 0;

    if (enable == ksu_selinux_hide_enabled)
        return 0;

    ksu_selinux_hide_enabled = enable;
    pr_info("selinux_hide: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

// The tiny implementation keeps no policy backup and needs no
// second-stage/post-fs-data work; upstream callers only.
void ksu_selinux_hide_drop_backup_if_unused(void) {}
void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}

void __init ksu_selinux_hide_init(void)
{
    ksu_selinux_hide_alloc_hazptr_slot();

    // we init this on a kthread
    kthread_run(ksu_selinux_hide_init_thread, NULL, "kthread");

    if (ksu_register_feature_handler(&selinux_hide_handler))
        pr_err("Failed to register selinux_hide feature handler\n");
}

void __exit ksu_selinux_hide_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}
