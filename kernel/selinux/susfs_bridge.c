// SPDX-License-Identifier: GPL-2.0
/*
 * SuSFS <-> KazeSU bridge.
 *
 * KazeSU keeps its own su mechanism (syscall_hook_manager). The susfs core
 * in fs/susfs.c only needs two things from the KSU side that KazeSU does not
 * already provide: the SELinux-domain SIDs used to tell the ksu/app domains
 * apart, and the reboot(2) control path the ksu_susfs userspace tool uses to
 * push its rules. Everything here is self-contained; it does not touch
 * KazeSU's su, allowlist or hooking code.
 */
#include "selinux.h"
#include "objsec.h"
#include "klog.h" // IWYU pragma: keep
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/jump_label.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/susfs.h>
#include <linux/susfs_def.h>

/* KazeSU's su domain is KERNEL_SU_CONTEXT (selinux.h). The rest are stock. */
#define SUSFS_INIT_DOMAIN "u:r:init:s0"
#define SUSFS_ZYGOTE_DOMAIN "u:r:zygote:s0"
#define SUSFS_ZYGOTE_NEXT_DOMAIN "u:r:zygote_next:s0"
#define SUSFS_PRIV_APP_DOMAIN "u:r:priv_app:s0:c512,c768"

u32 susfs_ksu_sid __read_mostly = 0;
u32 susfs_init_sid __read_mostly = 0;
u32 susfs_zygote_sid __read_mostly = 0;
u32 susfs_zygote_next_sid __read_mostly = 0;
u32 susfs_priv_app_sid __read_mostly = 0;

/*
 * fake_status / fake_status_initialize_key / initialize_fake_status are defined
 * by KazeSU's own SELinux-hide feature (feature/selinux_hide.c) and un-static'd
 * there so the susfs selinuxfs.c hunks can reference them. Nothing to define here.
 */

static void susfs_bridge_set_sid(const char *secctx_name, u32 *out_sid)
{
	int err;

	if (!secctx_name || !out_sid)
		return;
	err = security_secctx_to_secid(secctx_name, strlen(secctx_name),
				       out_sid);
	if (err) {
		pr_err("susfs_bridge: cannot resolve sid for '%s', err %d\n",
		       secctx_name, err);
		return;
	}
	pr_info("susfs_bridge: sid %u set for '%s'\n", *out_sid, secctx_name);
}

u32 susfs_get_sid_from_name(const char *secctx_name)
{
	u32 out_sid = 0;

	if (!secctx_name)
		return 0;
	if (security_secctx_to_secid(secctx_name, strlen(secctx_name),
				     &out_sid))
		return 0;
	return out_sid;
}

u32 susfs_get_current_sid(void)
{
	return current_sid();
}

bool susfs_is_current_zygote_domain(void)
{
	return unlikely(current_sid() == susfs_zygote_sid);
}

bool susfs_is_current_zygote_next_domain(void)
{
	return unlikely(current_sid() == susfs_zygote_next_sid);
}

bool susfs_is_current_ksu_domain(void)
{
	return unlikely(current_sid() == susfs_ksu_sid);
}

bool susfs_is_current_init_domain(void)
{
	return unlikely(current_sid() == susfs_init_sid);
}

void susfs_set_batch_sid(void)
{
	susfs_bridge_set_sid(SUSFS_ZYGOTE_DOMAIN, &susfs_zygote_sid);
	susfs_bridge_set_sid(SUSFS_ZYGOTE_NEXT_DOMAIN, &susfs_zygote_next_sid);
	susfs_bridge_set_sid(KERNEL_SU_CONTEXT, &susfs_ksu_sid);
	susfs_bridge_set_sid(SUSFS_INIT_DOMAIN, &susfs_init_sid);
	susfs_bridge_set_sid(SUSFS_PRIV_APP_DOMAIN, &susfs_priv_app_sid);
}

/*
 * The ksu_susfs tool talks to the kernel through reboot(2) with magic2 set to
 * SUSFS_MAGIC. We do NOT patch kernel/reboot.c (KazeSU removed that source
 * hook); instead KazeSU's existing reboot-syscall kprobe recognises the susfs
 * magic and defers to this handler via task_work, so it runs in a sleepable
 * context with the caller's user memory mapped. The susfs rules and SIDs are
 * initialised lazily here, the first time the tool issues a command.
 */
int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
			  void __user **arg)
{
	static bool initialised;

	(void)magic1;

	if (magic2 != SUSFS_MAGIC || current_uid().val != 0)
		return -EINVAL;

	if (!initialised) {
		susfs_init();
		susfs_set_batch_sid();
		initialised = true;
	}

	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH:
		susfs_add_sus_path(arg);
		return 0;
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
		susfs_add_sus_path_loop(arg);
		return 0;
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
		susfs_set_sus_path_uid_filter(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
		susfs_set_hide_sus_mnts_for_non_su_procs(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
		susfs_add_sus_kstat(arg);
		return 0;
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
		susfs_update_sus_kstat(arg);
		return 0;
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		susfs_add_sus_kstat(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG:
		susfs_enable_log(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		susfs_set_cmdline_or_bootconfig(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		susfs_add_open_redirect(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	case CMD_SUSFS_ADD_SUS_MAP:
		susfs_add_sus_map(arg);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
		susfs_set_priority_uid_filter(arg);
		return 0;
#endif
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
		susfs_set_avc_log_spoofing(arg);
		return 0;
	case CMD_SUSFS_SHOW_ENABLED_FEATURES:
		susfs_get_enabled_features(arg);
		return 0;
	case CMD_SUSFS_SHOW_VARIANT:
		susfs_show_variant(arg);
		return 0;
	case CMD_SUSFS_SHOW_VERSION:
		susfs_show_version(arg);
		return 0;
	default:
		return -EINVAL;
	}
}
