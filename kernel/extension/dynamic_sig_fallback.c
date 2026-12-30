// SPDX-License-Identifier: GPL-2.0
/*
 * Signature-based manager collection.
 *
 * track_throne() calls this on every scan, independently of KSU_PACKAGE_NAME.
 * It walks /data/app and registers *every* APK signed with the canonical
 * built-in KernelSU signature as a manager, whatever its package name is.
 * That is how the spoofed manager works out of the box: matching the package
 * name is not required, only the build certificate.
 *
 * It is reached through the ksu_sig_fallback static key (see
 * dynamic_sig_fallback.h) rather than a weak symbol, so the call site is an
 * indirect branch with a real default target and an uninstalled fallback can
 * never deref NULL.
 *
 * The scanner is deliberately self-contained: its own dir_context and its own
 * path list. It is an independent pass over /data/app and must not touch
 * track_throne()'s cached_manager_apk_path or its KSU_PACKAGE_NAME
 * bookkeeping.
 *
 * It remembers which APKs are not signed by us, so an app install does not
 * read every installed APK again. Only that verdict is kept, and only from a
 * check that was finished. A manager is verified on every scan.
 *
 * Security note: the s_magic pinning below is load-bearing, not an
 * optimisation. Without it an attacker able to bind-mount a filesystem
 * with a crafted <pkg>/base.apk inside /data/app could feed us an APK
 * that is not on the real data partition. Mirrors the identical check in
 * throne_tracker.c's search_manager().
 */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>

#include "klog.h" // IWYU pragma: keep
#include "util.h"
#include "uapi/app_profile.h"
#include "manager/apk_sign.h"
#include "manager/manager_identity.h"
#include "dynamic_manager.h"
#include "dynamic_sig_fallback.h"

#define DATA_PATH_LEN 384 // 384 is enough for /data/app/<package>/base.apk

#define SIG_FALLBACK_ROOT "/data/app"

#define SIG_FALLBACK_DEPTH 2

// https://docs.kernel.org/filesystems/porting.html
// filldir_t (readdir callbacks) returning bool since 6.1; see throne_tracker.c
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define FILLDIR_RETURN_TYPE bool
#define FILLDIR_ACTOR_CONTINUE true
#define FILLDIR_ACTOR_STOP false
#else
#define FILLDIR_RETURN_TYPE int
#define FILLDIR_ACTOR_CONTINUE 0
#define FILLDIR_ACTOR_STOP -EINVAL
#endif

struct fb_path {
    char dirpath[DATA_PATH_LEN];
    int depth;
    struct list_head list;
};

struct fb_dir_ctx {
    struct dir_context ctx;
    struct list_head *path_list;
    char *parent_dir;
    char *candidate_path;
    int depth;
};

/* An APK known not to be a manager. Protected by throne_tracker_mutex. */
struct fb_foreign {
    struct hlist_node node;
    unsigned long ino;
    loff_t size;
    struct timespec64 ctime;
    unsigned int scan;
};

static DEFINE_HASHTABLE(fb_foreign_apks, 7);
static unsigned int fb_scan;

static bool fb_apk_id(const char *apk, struct fb_foreign *id)
{
    struct path path;
    struct kstat stat;
    int err;

    if (kern_path(apk, 0, &path))
        return false;
    err = vfs_getattr_nosec(&path, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
    path_put(&path);
    if (err)
        return false;

    id->ino = stat.ino;
    id->size = stat.size;
    id->ctime = stat.ctime;
    return true;
}

static bool fb_is_foreign(const struct fb_foreign *id)
{
    struct fb_foreign *f;

    hash_for_each_possible (fb_foreign_apks, f, node, id->ino) {
        if (f->ino == id->ino && f->size == id->size && timespec64_equal(&f->ctime, &id->ctime)) {
            f->scan = fb_scan;
            return true;
        }
    }
    return false;
}

static void fb_add_foreign(const struct fb_foreign *id)
{
    struct fb_foreign *f = kmalloc(sizeof(*f), GFP_KERNEL);

    if (!f)
        return;
    *f = *id;
    f->scan = fb_scan;
    hash_add(fb_foreign_apks, &f->node, f->ino);
}

/* Forget the APKs this scan did not come across. */
static void fb_prune_foreign(void)
{
    struct fb_foreign *f;
    struct hlist_node *tmp;
    int bkt;

    hash_for_each_safe (fb_foreign_apks, bkt, tmp, f, node) {
        if (f->scan != fb_scan) {
            hash_del(&f->node);
            kfree(f);
        }
    }
}

static FILLDIR_RETURN_TYPE fb_actor(struct dir_context *ctx, const char *name, int namelen, loff_t off, u64 ino,
                                    unsigned int d_type)
{
    struct fb_dir_ctx *c = container_of(ctx, struct fb_dir_ctx, ctx);
    char dirpath[DATA_PATH_LEN];

    if (!strncmp(name, "..", namelen) || !strncmp(name, ".", namelen))
        return FILLDIR_ACTOR_CONTINUE; // Skip "." and ".."

    if (d_type == DT_DIR && namelen >= 8 && !strncmp(name, "vmdl", 4) && !strncmp(name + namelen - 4, ".tmp", 4)) {
        pr_info("sig_fallback: skipping staging dir: %.*s\n", namelen, name);
        return FILLDIR_ACTOR_CONTINUE; // Skip staging package
    }

    if (snprintf(dirpath, DATA_PATH_LEN, "%s/%.*s", c->parent_dir, namelen, name) >= DATA_PATH_LEN) {
        pr_err("sig_fallback: path too long: %s/%.*s\n", c->parent_dir, namelen, name);
        return FILLDIR_ACTOR_CONTINUE;
    }

    if (d_type == DT_REG && namelen == 8 && !memcmp(name, "base.apk", 8)) {
        /*
         * Only record the path here. Signature verification opens the APK,
         * which must not happen while the directory is being iterated.
         */
        snprintf(c->candidate_path, DATA_PATH_LEN, "%s", dirpath);
        return FILLDIR_ACTOR_CONTINUE;
    }

    if (d_type == DT_DIR && c->depth > 0) {
        struct fb_path *p = kzalloc(sizeof(*p), GFP_KERNEL);

        if (!p) {
            pr_err("sig_fallback: out of memory queueing %s\n", dirpath);
            return FILLDIR_ACTOR_CONTINUE;
        }

        strscpy(p->dirpath, dirpath, DATA_PATH_LEN);
        p->depth = c->depth - 1;
        list_add_tail(&p->list, c->path_list);
    }

    return FILLDIR_ACTOR_CONTINUE;
}

static bool fb_crown_by_pkg(const char *pkg, struct list_head *uid_data)
{
    struct uid_data *np;

    list_for_each_entry (np, uid_data, list) {
        if (strncmp(np->package, pkg, KSU_MAX_PACKAGE_NAME) == 0) {
            pr_info("sig_fallback: crowning %s(uid=%u)\n", pkg, np->uid);
            ksu_signature_manager_register(np->uid);
            return true;
        }
    }

    pr_warn("sig_fallback: signed apk found but %s is not in packages.list\n", pkg);
    return false;
}

/* Check a registered dynamic manager against the certificate it was added with. */
static void fb_verify_dynamic(char *apk, const char *pkg, struct list_head *uid_data)
{
    struct uid_data *np;

    list_for_each_entry (np, uid_data, list) {
        if (strncmp(np->package, pkg, KSU_MAX_PACKAGE_NAME) == 0) {
            ksu_dynamic_manager_verify_apk(apk, pkg, np->uid);
            return;
        }
    }
}

static bool fb_crown_by_signature(struct list_head *uid_data)
{
    struct list_head data_path_list;
    struct fb_path root;
    struct fb_path *pos, *n;
    unsigned long data_app_magic = 0;
    int i;
    bool crowned = false;

    INIT_LIST_HEAD(&data_path_list);
    memset(&root, 0, sizeof(root));
    strscpy(root.dirpath, SIG_FALLBACK_ROOT, DATA_PATH_LEN);
    root.depth = SIG_FALLBACK_DEPTH;
    list_add_tail(&root.list, &data_path_list);
    ksu_dynamic_manager_scan_begin();
    fb_scan++;

    for (i = SIG_FALLBACK_DEPTH; i >= 0; i--) {
        list_for_each_entry_safe (pos, n, &data_path_list, list) {
            char candidate_path[DATA_PATH_LEN] = {};
            char pkg[KSU_MAX_PACKAGE_NAME];
            struct fb_foreign id;
            bool has_pkg, has_id, checked;
            struct fb_dir_ctx ctx = {
                .ctx.actor = fb_actor,
                .path_list = &data_path_list,
                .parent_dir = pos->dirpath,
                .candidate_path = candidate_path,
                .depth = pos->depth,
            };
            struct file *file;

            file = ksu_filp_open_nonotify(pos->dirpath, O_RDONLY | O_NOFOLLOW | O_NOATIME | O_DIRECTORY);
            if (IS_ERR(file)) {
                pr_err("sig_fallback: open %s: %ld\n", pos->dirpath, PTR_ERR(file));
                goto skip_iterate;
            }

            if (!data_app_magic) {
                if (file->f_inode->i_sb->s_magic) {
                    data_app_magic = file->f_inode->i_sb->s_magic;
                    pr_info("sig_fallback: %s: magic 0x%lx\n", pos->dirpath, data_app_magic);
                } else {
                    filp_close(file, NULL);
                    goto skip_iterate;
                }
            }

            if (file->f_inode->i_sb->s_magic != data_app_magic) {
                pr_info("sig_fallback: skip %s: magic 0x%lx expected 0x%lx\n", pos->dirpath,
                        file->f_inode->i_sb->s_magic, data_app_magic);
                filp_close(file, NULL);
                goto skip_iterate;
            }

            iterate_dir(file, &ctx.ctx);
            filp_close(file, NULL);

            if (!candidate_path[0])
                goto skip_iterate;

            has_pkg = get_pkg_from_apk_dir_path(pkg, pos->dirpath) >= 0;
            if (has_pkg && ksu_dynamic_manager_package_registered(pkg))
                fb_verify_dynamic(candidate_path, pkg, uid_data);

            has_id = fb_apk_id(candidate_path, &id);
            if (has_id && fb_is_foreign(&id))
                goto skip_iterate;

            if (!ksu_check_manager_apk(candidate_path, &checked)) {
                if (has_id && checked)
                    fb_add_foreign(&id);
                goto skip_iterate;
            }

            pr_info("sig_fallback: signed apk found at %s\n", candidate_path);

            if (has_pkg && fb_crown_by_pkg(pkg, uid_data))
                crowned = true;

        skip_iterate:
            list_del(&pos->list);
            if (pos != &root)
                kfree(pos);
        }
    }

    fb_prune_foreign();
    ksu_dynamic_manager_scan_end();

    if (crowned)
        pr_info("sig_fallback: crowned manager(s) by signature\n");
    else
        pr_info("sig_fallback: no signed manager under " SIG_FALLBACK_ROOT "\n");

    return crowned;
}

DEFINE_STATIC_KEY_FALSE(ksu_sig_fallback_key);

ksu_sig_fallback_fn ksu_sig_fallback_current;

int ksu_sig_fallback_register(ksu_sig_fallback_fn fn)
{
    bool was_enabled;

    if (!fn)
        return -EINVAL;

    was_enabled = READ_ONCE(ksu_sig_fallback_current) != NULL;
    if (was_enabled && READ_ONCE(ksu_sig_fallback_current) == fn)
        return 0;

    if (was_enabled)
        static_branch_disable(&ksu_sig_fallback_key);

    WRITE_ONCE(ksu_sig_fallback_current, fn);
    static_branch_enable(&ksu_sig_fallback_key);
    pr_info("sig_fallback: registered %p\n", (void *)fn);
    return 0;
}

void ksu_sig_fallback_unregister(void)
{
    if (!READ_ONCE(ksu_sig_fallback_current))
        return;

    static_branch_disable(&ksu_sig_fallback_key);
    WRITE_ONCE(ksu_sig_fallback_current, NULL);
    pr_info("sig_fallback: unregistered, fallback disabled\n");
}

bool ksu_sig_fallback_registered(void)
{
    return READ_ONCE(ksu_sig_fallback_current) != NULL;
}

void __init ksu_sig_fallback_init(void)
{
    ksu_sig_fallback_register(fb_crown_by_signature);
}

void __exit ksu_sig_fallback_exit(void)
{
    ksu_sig_fallback_unregister();
}
