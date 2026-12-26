// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "compat.h"
#include "exempt.h"

#define MIH_UI_THREADS_MAX 8
#define MIH_AUDIO_BACKENDS_MAX 16

static DEFINE_SPINLOCK(mih_exempt_lock);
static DEFINE_MUTEX(mih_ui_lock);

static struct pid *mih_ui_process;
static struct pid *mih_ui_threads[MIH_UI_THREADS_MAX];
static struct cm_ui_report mih_ui_report;
static int mih_ui_helper_result = -EAGAIN;

static bool mih_refresh_enabled = true;
static struct pid *mih_display_sf;
static struct pid *mih_display_hwc;

static bool mih_audio_enabled = true;
static bool mih_audio_attached;
static struct pid *mih_audio_service;
static struct pid *mih_audio_backends[MIH_AUDIO_BACKENDS_MAX];
static struct cm_audio_wire mih_audio_report;

static void mih_discover_display_pids(void)
{
	struct task_struct *task;
	char name[TASK_COMM_LEN];

	rcu_read_lock();
	for_each_process(task) {
		mih_get_task_comm_safe(name, sizeof(name), task);
		if (!mih_display_sf && !strcmp(name, "surfaceflinger")) {
			mih_display_sf = get_pid(task_tgid(task));
		}
		if (!mih_display_hwc &&
		    (!strncmp(name, "composer@", 9) ||
		     strstr(name, "composer"))) {
			mih_display_hwc = get_pid(task_tgid(task));
		}
	}
	rcu_read_unlock();
}

int mih_exempt_init(void)
{
	WRITE_ONCE(mih_audio_enabled, true);
	WRITE_ONCE(mih_audio_attached, false);
	WRITE_ONCE(mih_refresh_enabled, true);
	mih_discover_display_pids();
	return 0;
}

void mih_exempt_exit(void)
{
	unsigned long flags;
	unsigned int i;
	struct pid *old_sf;
	struct pid *old_hwc;
	struct pid *old_audio;
	struct pid *old_backends[MIH_AUDIO_BACKENDS_MAX];

	spin_lock_irqsave(&mih_exempt_lock, flags);
	WRITE_ONCE(mih_audio_enabled, false);
	WRITE_ONCE(mih_audio_attached, false);
	old_sf = mih_display_sf;
	old_hwc = mih_display_hwc;
	old_audio = mih_audio_service;
	mih_display_sf = NULL;
	mih_display_hwc = NULL;
	mih_audio_service = NULL;
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		old_backends[i] = mih_audio_backends[i];
		mih_audio_backends[i] = NULL;
	}
	spin_unlock_irqrestore(&mih_exempt_lock, flags);

	put_pid(old_sf);
	put_pid(old_hwc);
	put_pid(old_audio);
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		put_pid(old_backends[i]);
	}
}

void mih_exempt_release(void)
{
	unsigned int i;
	struct pid *old_ui;
	struct pid *old_threads[MIH_UI_THREADS_MAX];

	mutex_lock(&mih_ui_lock);
	for (i = 0; i < MIH_UI_THREADS_MAX; i++) {
		old_threads[i] = mih_ui_threads[i];
		WRITE_ONCE(mih_ui_threads[i], NULL);
	}
	old_ui = mih_ui_process;
	WRITE_ONCE(mih_ui_process, NULL);
	mutex_unlock(&mih_ui_lock);

	for (i = 0; i < MIH_UI_THREADS_MAX; i++) {
		put_pid(old_threads[i]);
	}
	put_pid(old_ui);
}

bool mih_exempt_ui_current(void)
{
	unsigned int i;
	const struct pid *self = task_pid(current);

	for (i = 0; i < MIH_UI_THREADS_MAX; i++) {
		if (self == READ_ONCE(mih_ui_threads[i])) {
			return true;
		}
	}
	return false;
}

bool mih_exempt_display_pid(const struct pid *pid)
{
	if (!READ_ONCE(mih_refresh_enabled) || !pid) {
		return false;
	}
	return pid == READ_ONCE(mih_display_sf) ||
	       pid == READ_ONCE(mih_display_hwc);
}

bool mih_exempt_audio_pid(const struct pid *pid)
{
	unsigned int i;

	if (!READ_ONCE(mih_audio_enabled) || !pid) {
		return false;
	}
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		if (pid == READ_ONCE(mih_audio_backends[i])) {
			return true;
		}
	}
	return false;
}

bool mih_exempt_physical_pid(const struct pid *pid)
{
	return mih_exempt_display_pid(pid) || mih_exempt_audio_pid(pid);
}

bool mih_exempt_physical_current(void)
{
	return mih_exempt_ui_current() ||
	       mih_exempt_physical_pid(task_tgid(current));
}

int mih_exempt_set_refresh(bool enabled)
{
	if (enabled &&
	    (!READ_ONCE(mih_display_sf) || !READ_ONCE(mih_display_hwc))) {
		return -ESRCH;
	}
	WRITE_ONCE(mih_refresh_enabled, enabled);
	return 0;
}

bool mih_exempt_refresh_enabled(void)
{
	return READ_ONCE(mih_refresh_enabled);
}

struct pid *mih_exempt_display_sf(void)
{
	return READ_ONCE(mih_display_sf);
}

struct pid *mih_exempt_display_hwc(void)
{
	return READ_ONCE(mih_display_hwc);
}

int mih_exempt_register_display(pid_t number, bool hwc)
{
	struct pid *pid = NULL;
	struct pid *old;
	unsigned long flags;

	if (number < 0) {
		return -EINVAL;
	}
	if (number) {
		pid = find_get_pid(number);
		if (!pid) {
			return -ESRCH;
		}
	}
	spin_lock_irqsave(&mih_exempt_lock, flags);
	if (hwc) {
		old = mih_display_hwc;
		WRITE_ONCE(mih_display_hwc, pid);
	} else {
		old = mih_display_sf;
		WRITE_ONCE(mih_display_sf, pid);
	}
	spin_unlock_irqrestore(&mih_exempt_lock, flags);
	put_pid(old);
	return 0;
}

int mih_exempt_set_audio(bool enabled)
{
	if (enabled && !READ_ONCE(mih_audio_attached)) {
		return -EAGAIN;
	}
	WRITE_ONCE(mih_audio_enabled, enabled);
	return 0;
}

bool mih_exempt_audio_enabled(void)
{
	return READ_ONCE(mih_audio_enabled);
}

bool mih_exempt_audio_attached(void)
{
	return READ_ONCE(mih_audio_attached);
}

int mih_exempt_register_audio(pid_t number, bool backend)
{
	struct pid *pid = NULL;
	struct pid *old = NULL;
	struct pid *cleared[MIH_AUDIO_BACKENDS_MAX];
	struct task_struct *task;
	char name[TASK_COMM_LEN];
	unsigned long flags;
	unsigned int i;

	if (number < 0) {
		return -EINVAL;
	}
	if (number) {
		pid = find_get_pid(number);
		if (!pid) {
			return -ESRCH;
		}
		task = get_pid_task(pid, PIDTYPE_TGID);
		if (!task) {
			put_pid(pid);
			return -ESRCH;
		}
		mih_get_task_comm_safe(name, sizeof(name), task);
		put_task_struct(task);
		if (!backend && strcmp(name, "audioserver")) {
			put_pid(pid);
			return -EINVAL;
		}
	}

	if (!backend) {
		spin_lock_irqsave(&mih_exempt_lock, flags);
		WRITE_ONCE(mih_audio_enabled, number != 0);
		WRITE_ONCE(mih_audio_attached, false);
		old = mih_audio_service;
		WRITE_ONCE(mih_audio_service, pid);
		spin_unlock_irqrestore(&mih_exempt_lock, flags);
		put_pid(old);
		return 0;
	}

	memset(cleared, 0, sizeof(cleared));
	spin_lock_irqsave(&mih_exempt_lock, flags);
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		if (!number) {
			cleared[i] = mih_audio_backends[i];
			WRITE_ONCE(mih_audio_backends[i], NULL);
		} else if (mih_audio_backends[i] == pid) {
			spin_unlock_irqrestore(&mih_exempt_lock, flags);
			put_pid(pid);
			return 0;
		}
	}
	if (!number) {
		spin_unlock_irqrestore(&mih_exempt_lock, flags);
		for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
			put_pid(cleared[i]);
		}
		return 0;
	}
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		if (!mih_audio_backends[i]) {
			WRITE_ONCE(mih_audio_backends[i], pid);
			spin_unlock_irqrestore(&mih_exempt_lock, flags);
			return 0;
		}
	}
	spin_unlock_irqrestore(&mih_exempt_lock, flags);
	put_pid(pid);
	return -ENOSPC;
}

bool mih_exempt_is_audio_service(const struct pid *tgid)
{
	return tgid && tgid == READ_ONCE(mih_audio_service);
}

void mih_exempt_set_audio_report(const struct cm_audio_wire *report)
{
	unsigned long flags;

	if (!report) {
		return;
	}
	spin_lock_irqsave(&mih_exempt_lock, flags);
	mih_audio_report = *report;
	spin_unlock_irqrestore(&mih_exempt_lock, flags);
	WRITE_ONCE(mih_audio_attached, !!(report->flags & CM_AUDIO_ATTACHED));
}

void mih_exempt_get_audio_report(struct cm_audio_wire *report,
				 unsigned int *backends,
				 pid_t *service_pid)
{
	unsigned long flags;
	unsigned int i;
	unsigned int count = 0;

	spin_lock_irqsave(&mih_exempt_lock, flags);
	if (report) {
		*report = mih_audio_report;
	}
	if (service_pid) {
		*service_pid = pid_nr(mih_audio_service);
	}
	for (i = 0; i < MIH_AUDIO_BACKENDS_MAX; i++) {
		if (mih_audio_backends[i]) {
			count++;
		}
	}
	spin_unlock_irqrestore(&mih_exempt_lock, flags);
	if (backends) {
		*backends = count;
	}
}

int mih_exempt_register_ui(pid_t number)
{
	struct pid *pid;
	struct task_struct *task;
	char name[TASK_COMM_LEN];

	if (number <= 0) {
		return -EINVAL;
	}
	pid = find_get_pid(number);
	if (!pid) {
		return -ESRCH;
	}
	task = get_pid_task(pid, PIDTYPE_TGID);
	if (!task) {
		put_pid(pid);
		return -ESRCH;
	}
	mih_get_task_comm_safe(name, sizeof(name), task);
	put_task_struct(task);

	mutex_lock(&mih_ui_lock);
	if (strcmp(name, "system_server") ||
	    (mih_ui_process && mih_ui_process != pid)) {
		mutex_unlock(&mih_ui_lock);
		put_pid(pid);
		return -EPERM;
	}
	if (mih_ui_process) {
		put_pid(pid);
	} else {
		WRITE_ONCE(mih_ui_process, pid);
	}
	mutex_unlock(&mih_ui_lock);
	return 0;
}

bool mih_exempt_is_ui_process(const struct pid *tgid)
{
	return tgid && tgid == READ_ONCE(mih_ui_process);
}

int mih_exempt_add_ui_thread(void)
{
	unsigned int i;
	int result = -ENOSPC;
	struct pid *self = task_pid(current);

	mutex_lock(&mih_ui_lock);
	for (i = 0; i < MIH_UI_THREADS_MAX; i++) {
		if (mih_ui_threads[i] == self) {
			result = 0;
			break;
		}
		if (!mih_ui_threads[i]) {
			WRITE_ONCE(mih_ui_threads[i], get_pid(self));
			result = 0;
			break;
		}
	}
	mutex_unlock(&mih_ui_lock);
	return result;
}

void mih_exempt_set_ui_report(const struct cm_ui_report *report)
{
	if (!report) {
		return;
	}
	mutex_lock(&mih_ui_lock);
	mih_ui_report = *report;
	mih_ui_report.detail[sizeof(mih_ui_report.detail) - 1] = 0;
	mutex_unlock(&mih_ui_lock);
}

void mih_exempt_get_ui_report(struct cm_ui_report *report, pid_t *ui_pid)
{
	mutex_lock(&mih_ui_lock);
	if (report) {
		*report = mih_ui_report;
	}
	if (ui_pid) {
		*ui_pid = pid_nr(mih_ui_process);
	}
	mutex_unlock(&mih_ui_lock);
}

void mih_exempt_set_ui_helper_result(int result)
{
	WRITE_ONCE(mih_ui_helper_result, result);
}

int mih_exempt_get_ui_helper_result(void)
{
	return READ_ONCE(mih_ui_helper_result);
}

int mih_exempt_audio_status(char *text, size_t size)
{
	struct cm_audio_wire value;
	unsigned int count = 0;
	pid_t service_pid = 0;

	mih_exempt_get_audio_report(&value, &count, &service_pid);
	return scnprintf(text, size,
			 "audio_mode=service-sonic\naudio_enabled=%u\naudio_attached=%u\n"
			 "audio_service_pid=%d\naudio_backends=%u\naudio_streams=%u\n"
			 "audio_calls=%llu\naudio_logical_frames=%llu\naudio_physical_frames=%llu\n"
			 "audio_errors=%llu\naudio_unsupported=%llu\n",
			 READ_ONCE(mih_audio_enabled), READ_ONCE(mih_audio_attached),
			 service_pid, count, value.streams, value.calls,
			 value.logical_frames, value.physical_frames,
			 value.errors, value.unsupported);
}

int mih_exempt_ui_status(char *text, size_t size)
{
	struct cm_ui_report report;
	pid_t ui_pid = 0;

	mih_exempt_get_ui_report(&report, &ui_pid);
	return scnprintf(text, size,
			 "ui_pid=%d\nui_state=%d\nui_layer=%d\nui_helper_result=%d\nui_detail=%s\n",
			 ui_pid, report.state, report.layer,
			 READ_ONCE(mih_ui_helper_result), report.detail);
}
