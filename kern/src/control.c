// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kmod.h>
#include <linux/ktime.h>
#include <linux/overflow.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "clock.h"
#include "control.h"
#include "display.h"
#include "exempt.h"
#include "handoff.h"
#include "math.h"
#include "posix.h"
#include "sym.h"
#include "timerfd.h"
#include "vdso.h"

static const char *mih_ui_helper;
static unsigned long mih_umh_setup_addr;
static unsigned long mih_umh_exec_addr;
static atomic_t mih_ui_unload_requested = ATOMIC_INIT(0);

static void mih_ui_load_work(struct work_struct *work);
static void mih_ui_unload_work(struct work_struct *work);
static DECLARE_WORK(mih_ui_work, mih_ui_load_work);
static DECLARE_WORK(mih_ui_unloader, mih_ui_unload_work);

static __nocfi noinline int mih_ui_helper_wait(const char *operation, int wait)
{
	struct subprocess_info *(*setup)(const char *, char **, char **, gfp_t,
		int (*)(struct subprocess_info *, struct cred *),
		void (*)(struct subprocess_info *), void *);
	int (*execute)(struct subprocess_info *, int);
	struct subprocess_info *info;
	char *arguments[3];
	char *environment[3];

	setup = (void *)mih_umh_setup_addr;
	execute = (void *)mih_umh_exec_addr;
	if (!mih_ui_helper || !*mih_ui_helper || !setup || !execute) {
		return -ENOENT;
	}
	arguments[0] = (char *)mih_ui_helper;
	arguments[1] = (char *)operation;
	arguments[2] = NULL;
	environment[0] = "PATH=/system/bin:/system/xbin";
	environment[1] = "HOME=/";
	environment[2] = NULL;

	info = setup(mih_ui_helper, arguments, environment, GFP_KERNEL,
		     NULL, NULL, NULL);
	if (!info) {
		return -ENOMEM;
	}
	info->path = mih_ui_helper;
	return execute(info, wait);
}

static int mih_ui_helper_run(const char *operation)
{
	return mih_ui_helper_wait(operation, UMH_WAIT_PROC);
}

static void mih_ui_load_work(struct work_struct *work)
{
	int result = mih_ui_helper_run("start");

	(void)work;
	mih_exempt_set_ui_helper_result(result);
	pr_info("[madeinheaven] framework UI helper result=%d\n", result);
}

static void mih_ui_unload_work(struct work_struct *work)
{
	int result = mih_ui_helper_wait("unload", UMH_WAIT_EXEC);

	(void)work;
	if (result) {
		mih_exempt_set_ui_helper_result(result);
		atomic_set(&mih_ui_unload_requested, 0);
		pr_err("[madeinheaven] unload helper exec failed: %d\n", result);
	}
}

static int mih_request_unload(void)
{
	if (!mih_ui_helper || !*mih_ui_helper || !mih_umh_exec_addr) {
		return -ENOENT;
	}
	if (atomic_cmpxchg(&mih_ui_unload_requested, 0, 1)) {
		return -EALREADY;
	}
	schedule_work(&mih_ui_unloader);
	return 0;
}

static void mih_cancel_unload(void)
{
	atomic_set(&mih_ui_unload_requested, 0);
}

int mih_control_init(const char *ui_helper_path)
{
	mih_ui_helper = ui_helper_path;
	atomic_set(&mih_ui_unload_requested, 0);
	if (mih_ui_helper && *mih_ui_helper) {
		mih_umh_setup_addr = mih_sym_resolve("call_usermodehelper_setup");
		mih_umh_exec_addr = mih_sym_resolve("call_usermodehelper_exec");
		schedule_work(&mih_ui_work);
	}
	return 0;
}

void mih_control_stop(void)
{
	cancel_work_sync(&mih_ui_work);
	cancel_work_sync(&mih_ui_unloader);
	if (!atomic_read(&mih_ui_unload_requested) &&
	    !mih_exempt_get_ui_helper_result()) {
		int result = mih_ui_helper_run("stop");

		pr_info("[madeinheaven] framework UI removal result=%d\n", result);
	}
}

ssize_t mih_control_exec(char *command, size_t length)
{
	char numerator_text[32];
	char denominator_text[32];
	char extra;
	char *text;
	s64 numerator = 0;
	u64 denominator = 0;
	int pid;
	int err;

	if (!command) {
		return -EINVAL;
	}
	text = strim(command);
	if (!strcmp(text, "ui unload cancel")) {
		mih_cancel_unload();
		return (ssize_t)length;
	}
	if (!strcmp(text, "unload")) {
		err = mih_request_unload();
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "handoff check")) {
		err = mih_handoff_run(false);
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "handoff")) {
		err = mih_handoff();
		return err ? err : (ssize_t)length;
	}
	if (!strncmp(text, "ui service ", 11)) {
		err = kstrtoint(text + 11, 10, &pid);
		if (err) {
			return err;
		}
		err = mih_exempt_register_ui(pid);
		return err ? err : (ssize_t)length;
	}
	if (!strncmp(text, "display sf ", 11) ||
	    !strncmp(text, "display hwc ", 12)) {
		bool hwc = !strncmp(text, "display hwc ", 12);

		err = kstrtoint(text + (hwc ? 12 : 11), 10, &pid);
		if (err) {
			return err;
		}
		err = mih_exempt_register_display(pid, hwc);
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "restore") || !strcmp(text, "reset")) {
		mih_clock_lock_control();
		err = mih_clock_change_rate(1, 1);
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "wallclock on") || !strcmp(text, "wallclock off")) {
		mih_clock_lock_control();
		err = mih_clock_change_wallclock(!strcmp(text, "wallclock on"),
						 false);
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "wallclock reset")) {
		mih_clock_lock_control();
		err = mih_clock_change_wallclock(false, true);
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "refresh on") || !strcmp(text, "refresh off")) {
		bool enabled = !strcmp(text, "refresh on");

		mih_clock_lock_control();
		err = mih_exempt_set_refresh(enabled);
		if (!err) {
			mih_clock_trigger_retime();
		}
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (!strcmp(text, "audio on") || !strcmp(text, "audio off")) {
		mih_clock_lock_control();
		err = mih_exempt_set_audio(!strcmp(text, "audio on"));
		if (!err) {
			mih_clock_trigger_retime();
		}
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (!strncmp(text, "audio service ", 14) ||
	    !strncmp(text, "audio backend ", 14)) {
		bool backend = !strncmp(text, "audio backend ", 14);

		err = kstrtoint(text + 14, 10, &pid);
		if (err) {
			return err;
		}
		mih_clock_lock_control();
		err = mih_exempt_register_audio(pid, backend);
		mih_clock_trigger_retime();
		mih_clock_unlock_control();
		return err ? err : (ssize_t)length;
	}
	if (sscanf(text, "rate %31s %31s %c", numerator_text,
		   denominator_text, &extra) != 2) {
		return -EINVAL;
	}
	err = kstrtoll(numerator_text, 10, &numerator);
	if (!err) {
		err = kstrtoull(denominator_text, 10, &denominator);
	}
	if (err) {
		return err;
	}
	if (numerator < 0 || !denominator) {
		return -EINVAL;
	}
	if (!mih_vdso_coarse_valid()) {
		return -EAGAIN;
	}
	if (!mih_rate_is_one(numerator, denominator) &&
	    (!mih_timerfd_fops() || !mih_timerfd_layout_valid())) {
		return -EAGAIN;
	}
	mih_clock_lock_control();
	err = mih_clock_change_rate(numerator, denominator);
	mih_clock_unlock_control();
	return err ? err : (ssize_t)length;
}

int mih_control_status(char *status, size_t capacity)
{
	struct mih_clock_state state = mih_clock_snapshot();
	s64 offset = 0;
	s64 calendar_offset = 0;
	s64 now = ktime_get();
	bool valid = mih_clock_offset(&state, now, &offset);
	bool calendar_valid = mih_clock_wallclock_offset(&state, now,
							 &calendar_offset);
	int size;

	if (!status || !capacity) {
		return 0;
	}
	size = scnprintf(status, capacity,
			 "backend=vdso-syscall-compat\n"
			 "scope=vdso-posix-futex-nanosleep-epoll-poll-select-evdev-timerfd\n"
			 "highres_vdso=syscall-fallback\n"
			 "active=%u\nrate=%lld/%llu\noffset_ns=%lld\n"
			 "offset_valid=%u\nentries=%lld\nmapped=%lld\nreturns=%lld\n"
			 "missed=%lu\nrejected=%lld\nrecovering=%u\nunload_ready=%u\n"
			 "unload_guard=0\nrate_limits=nonnegative\nrate_format=s64/u64\n"
			 "restore_policy=rate1_preserve_offset\n"
			 "wallclock_real=%u\nwallclock_offset_ns=%lld\n"
			 "wallclock_offset_valid=%u\n"
			 "wallclock_reset_policy=date_only_preserve_runtime\n"
			 "wallclock_policy=always_mapped_toggle_preserves_date\n"
			 "posix_mapped=%lld\nwait_mapped=%lld\ncompat_missed=%lu\n"
			 "publish_rejected=0\nposix_rejected=%lld\nwait_rejected=%lld\n"
			 "wait_saturated=%lld\n"
			 "time_write_guard=0\ntime_write_blocked=0\n"
			 "clocksource_vdso_mode=%d\noriginal_vdso_mode=%d\n"
			 "coarse_vdso=syscall-gate\nvdso_gate_active=%u\n"
			 "publish_probe_missed=%lu\n",
			 state.active, state.numerator, state.denominator,
			 offset, valid, mih_vdso_entries(), mih_vdso_mapped(),
			 mih_vdso_returns(), mih_vdso_missed(),
			 mih_clock_read_rejected(), state.recovering, 1U,
			 state.wallclock_real, calendar_offset, calendar_valid,
			 mih_posix_reads(), mih_posix_waits(),
			 mih_posix_missed(), mih_posix_rejected(),
			 mih_posix_wait_rejected(), mih_clock_read_wait_saturated(),
			 mih_vdso_current_mode(), mih_vdso_original_mode(),
			 mih_vdso_gate_active(), mih_vdso_missed());
	size += mih_ipc_status(status + size, capacity - (size_t)size);
	size += mih_timerfd_status(status + size, capacity - (size_t)size);
	size += mih_exempt_audio_status(status + size, capacity - (size_t)size);
	size += mih_display_status(status + size, capacity - (size_t)size);
	size += mih_exempt_ui_status(status + size, capacity - (size_t)size);
	size += mih_handoff_status(status + size, capacity - (size_t)size);
	return size;
}

int mih_control_audio_get(struct cm_audio_wire *wire)
{
	struct mih_clock_state state;
	s64 offset = 0;

	if (!wire) {
		return -EINVAL;
	}
	memset(wire, 0, sizeof(*wire));
	wire->version = CM_AUDIO_ABI;
	state = mih_clock_snapshot();
	wire->physical_ns = ktime_get();
	if (!mih_clock_offset(&state, wire->physical_ns, &offset) ||
	    check_add_overflow(wire->physical_ns, offset, &wire->virtual_ns)) {
		return -ERANGE;
	}
	wire->numerator = state.numerator;
	wire->denominator = state.denominator;
	wire->generation = state.generation;
	wire->flags = (mih_exempt_audio_enabled() ? CM_AUDIO_ENABLED : 0) |
		      (mih_exempt_audio_attached() ? CM_AUDIO_ATTACHED : 0);
	return 0;
}

int mih_control_audio_report(const struct cm_audio_wire *wire)
{
	if (!wire) {
		return -EINVAL;
	}
	if (!mih_exempt_is_audio_service(task_tgid(current))) {
		return -EPERM;
	}
	if (wire->version != CM_AUDIO_ABI) {
		return -EPROTO;
	}
	mih_exempt_set_audio_report(wire);
	return 0;
}

long mih_control_ui_ioctl(unsigned int command, unsigned long argument)
{
	struct cm_ui_command value;
	struct cm_ui_report report;
	ssize_t result;

	if (!mih_exempt_is_ui_process(task_tgid(current))) {
		return -EPERM;
	}
	if (command == CM_UI_THREAD) {
		return mih_exempt_add_ui_thread();
	}
	if (command == CM_UI_COMMAND) {
		if (copy_from_user(&value, (void __user *)argument, sizeof(value))) {
			return -EFAULT;
		}
		value.text[sizeof(value.text) - 1] = 0;
		if (!strncmp(value.text, "ui ", 3) ||
		    !strncmp(value.text, "audio service ", 14) ||
		    !strncmp(value.text, "audio backend ", 14) ||
		    !strncmp(value.text, "display ", 8)) {
			return -EPERM;
		}
		result = mih_control_exec(value.text, strlen(value.text));
		return result < 0 ? (long)result : 0;
	}
	if (command != CM_UI_REPORT) {
		return -ENOTTY;
	}
	if (copy_from_user(&report, (void __user *)argument, sizeof(report))) {
		return -EFAULT;
	}
	mih_exempt_set_ui_report(&report);
	return 0;
}
