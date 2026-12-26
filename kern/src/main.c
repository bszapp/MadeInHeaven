// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/printk.h>

#include "channel.h"
#include "clock.h"
#include "compat.h"
#include "control.h"
#include "devnode.h"
#include "display.h"
#include "exempt.h"
#include "guard.h"
#include "handoff.h"
#include "hook.h"
#include "layout.h"
#include "posix.h"
#include "sym.h"
#include "timerfd.h"
#include "vdso.h"

static long mih_initial_offset_ns;
module_param_named(initial_offset_ns, mih_initial_offset_ns, long, 0400);
MODULE_PARM_DESC(initial_offset_ns,
		 "Carry runtime offset across live replacement");

static char *mih_ui_helper = "/dev/madeinheaven-ui-loader-104";
module_param_named(ui_helper, mih_ui_helper, charp, 0400);
MODULE_PARM_DESC(ui_helper,
		 "Framework UI injector path, empty disables automatic injection");

int __init noinline mih_main_init(void)
{
	int err;

	err = mih_sym_init();
	if (err) {
		return err;
	}

	err = mih_layout_init();
	if (err) {
		goto err_sym;
	}

	err = mih_hook_init();
	if (err) {
		goto err_layout;
	}

	err = mih_exempt_init();
	if (err) {
		goto err_hook;
	}

	err = mih_clock_init(mih_initial_offset_ns);
	if (err) {
		goto err_exempt;
	}

	mih_clock_set_retime(mih_timerfd_retime);

	err = mih_vdso_start();
	if (err) {
		goto err_clock;
	}

	err = mih_display_start();
	if (err) {
		goto err_vdso;
	}

	err = mih_posix_start();
	if (err) {
		goto err_display;
	}

	err = mih_timerfd_start();
	if (err) {
		goto err_posix;
	}

	err = mih_handoff_prepare();
	pr_info("[madeinheaven] handoff prepare=%d\n", err);

	err = mih_devnode_init();
	if (err) {
		goto err_timerfd;
	}

	err = mih_channel_init();
	if (err) {
		pr_warn("[madeinheaven] kerncall channel disabled: %d\n", err);
	}

	mih_control_init(mih_ui_helper);
	pr_info("[madeinheaven] loaded btf=%d slot=%d\n",
		mih_layout_has_btf() ? 1 : 0, mih_channel_slot());
	return 0;

err_timerfd:
	mih_timerfd_stop();
err_posix:
	mih_posix_stop();
err_display:
	mih_display_stop();
err_vdso:
	mih_vdso_stop();
err_clock:
	mih_clock_set_retime(NULL);
	mih_clock_stop();
err_exempt:
	mih_exempt_exit();
	mih_exempt_release();
err_hook:
	mih_hook_exit();
err_layout:
	mih_layout_exit();
err_sym:
	mih_sym_exit();
	return err;
}

static void __exit madeinheaven_exit(void)
{
	if (mih_clock_snapshot().active || mih_vdso_shared_clocksource()) {
		int err = mih_handoff();

		if (err) {
			pr_err("[madeinheaven] unloading with incomplete native handoff: %d\n",
			       err);
		}
	}
	mih_control_stop();
	mih_channel_exit();
	mih_devnode_exit();
	mih_timerfd_stop();
	mih_posix_stop();
	mih_display_stop();
	mih_vdso_stop();
	mih_clock_set_retime(NULL);
	mih_clock_stop();
	mih_exempt_exit();
	mih_hook_exit();
	mih_exempt_release();
	mih_layout_exit();
	mih_sym_exit();
	pr_info("[madeinheaven] unloaded\n");
}

module_exit(madeinheaven_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MadeInHeaven kernel module");
MODULE_AUTHOR("bszapp, dere3046");
