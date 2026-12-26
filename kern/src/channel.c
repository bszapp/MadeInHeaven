// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "channel.h"
#include "compat.h"
#include "control.h"
#include "exempt.h"
#include "layout.h"
#include "sc.h"
#include "sym.h"
#include "wire.h"

static char mih_sc_key[SC_KEY_MAX] = "madeinheaven";
static bool mih_sc_ready;

static int mih_pgd_off(u32 *out)
{
	if (!out || !mih_layout_ok(MIH_F_MM_PGD)) {
		return -ENOENT;
	}
	*out = mih_layout_off(MIH_F_MM_PGD);
	return 0;
}

static long mih_sc_exec(const struct pt_regs *regs, void *priv)
{
	void __user *ubuf = (void __user *)mih_regs_arg(regs, SC_ARG_ARG0);
	size_t len = (size_t)mih_regs_arg(regs, SC_ARG_ARG1);
	char command[96];

	(void)priv;
	if (!ubuf || !len || len >= sizeof(command)) {
		return -EINVAL;
	}
	if (copy_from_user(command, ubuf, len)) {
		return -EFAULT;
	}
	command[len] = 0;
	return (long)mih_control_exec(command, len);
}

static long mih_sc_status(const struct pt_regs *regs, void *priv)
{
	void __user *ubuf = (void __user *)mih_regs_arg(regs, SC_ARG_ARG0);
	size_t cap = (size_t)mih_regs_arg(regs, SC_ARG_ARG1);
	char *status;
	int size;

	(void)priv;
	if (!ubuf || !cap) {
		return -EINVAL;
	}
	status = kmalloc(4096, GFP_KERNEL);
	if (!status) {
		return -ENOMEM;
	}
	size = mih_control_status(status, 4096);
	if ((size_t)size > cap) {
		size = (int)cap;
	}
	if (copy_to_user(ubuf, status, (size_t)size)) {
		kfree(status);
		return -EFAULT;
	}
	kfree(status);
	return size;
}

static bool mih_sc_perm_audio_read(const struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	return uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	       mih_exempt_is_audio_service(task_tgid(current));
}

static bool mih_sc_perm_audio_write(const struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	return mih_exempt_is_audio_service(task_tgid(current));
}

static bool mih_sc_perm_ui(const struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	return mih_exempt_is_ui_process(task_tgid(current));
}

static long mih_sc_audio_get(const struct pt_regs *regs, void *priv)
{
	void __user *ubuf = (void __user *)mih_regs_arg(regs, SC_ARG_ARG0);
	struct cm_audio_wire wire;
	int err;

	(void)priv;
	if (!ubuf) {
		return -EINVAL;
	}
	err = mih_control_audio_get(&wire);
	if (err) {
		return err;
	}
	return copy_to_user(ubuf, &wire, sizeof(wire)) ? -EFAULT : 0;
}

static long mih_sc_audio_report(const struct pt_regs *regs, void *priv)
{
	void __user *ubuf = (void __user *)mih_regs_arg(regs, SC_ARG_ARG0);
	struct cm_audio_wire wire;

	(void)priv;
	if (!ubuf) {
		return -EINVAL;
	}
	if (copy_from_user(&wire, ubuf, sizeof(wire))) {
		return -EFAULT;
	}
	return mih_control_audio_report(&wire);
}

static long mih_sc_ui_thread(const struct pt_regs *regs, void *priv)
{
	(void)regs;
	(void)priv;
	return mih_control_ui_ioctl(CM_UI_THREAD, 0);
}

static long mih_sc_ui_report(const struct pt_regs *regs, void *priv)
{
	unsigned long arg = mih_regs_arg(regs, SC_ARG_ARG0);

	(void)priv;
	return mih_control_ui_ioctl(CM_UI_REPORT, arg);
}

static const struct sc_cmd mih_sc_cmds[] = {
	{
		.cmd = MIH_SC_CMD_EXEC,
		.name = "exec",
		.handler = mih_sc_exec,
		.perm = SC_PERM_ROOT,
	},
	{
		.cmd = MIH_SC_CMD_STATUS,
		.name = "status",
		.handler = mih_sc_status,
		.perm = SC_PERM_ROOT,
		.no_replay = true,
		.read_only = true,
	},
	{
		.cmd = MIH_SC_CMD_AUDIO_GET,
		.name = "audio_get",
		.handler = mih_sc_audio_get,
		.perm_check = mih_sc_perm_audio_read,
		.perm = SC_PERM_CUSTOM,
		.no_replay = true,
		.read_only = true,
	},
	{
		.cmd = MIH_SC_CMD_AUDIO_REPORT,
		.name = "audio_report",
		.handler = mih_sc_audio_report,
		.perm_check = mih_sc_perm_audio_write,
		.perm = SC_PERM_CUSTOM,
	},
	{
		.cmd = MIH_SC_CMD_UI_THREAD,
		.name = "ui_thread",
		.handler = mih_sc_ui_thread,
		.perm_check = mih_sc_perm_ui,
		.perm = SC_PERM_CUSTOM,
	},
	{
		.cmd = MIH_SC_CMD_UI_REPORT,
		.name = "ui_report",
		.handler = mih_sc_ui_report,
		.perm_check = mih_sc_perm_ui,
		.perm = SC_PERM_CUSTOM,
	},
};

static const struct sc_layout mih_sc_layout = {
	.resolve = mih_sym_resolve,
	.pgd_off = mih_pgd_off,
};

static struct sc_cfg mih_sc_cfg;

int mih_channel_init(void)
{
	int err;

	if (mih_sc_ready) {
		return 0;
	}
	memset(&mih_sc_cfg, 0, sizeof(mih_sc_cfg));
	mih_sc_cfg.layout = &mih_sc_layout;
	mih_sc_cfg.cmds = mih_sc_cmds;
	mih_sc_cfg.ncmds = ARRAY_SIZE(mih_sc_cmds);
	mih_sc_cfg.no_patch = false;
	memcpy(mih_sc_cfg.key, mih_sc_key, sizeof(mih_sc_cfg.key));

	err = sc_init(&mih_sc_cfg);
	if (err) {
		pr_warn("[madeinheaven] kerncall slot patch failed (%d), falling back to layout-only\n",
			err);
		mih_sc_cfg.no_patch = true;
		err = sc_init(&mih_sc_cfg);
		if (err) {
			return err;
		}
	}
	mih_sc_ready = true;
	return 0;
}

void mih_channel_exit(void)
{
	if (!mih_sc_ready) {
		return;
	}
	sc_exit();
	mih_sc_ready = false;
}

int mih_channel_slot(void)
{
	return mih_sc_ready ? sc_get_slot() : -ENODEV;
}
