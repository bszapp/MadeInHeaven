// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/alarmtimer.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/uaccess.h>
#include <linux/eventpoll.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/input.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timerfd.h>
#include <linux/wait.h>
#include <net/af_unix.h>
#include <net/sock.h>

#include "clock.h"
#include "compat.h"
#include "exempt.h"
#include "hook.h"
#include "layout.h"
#include "math.h"
#include "posix.h"
#include "sym.h"
#include "timerfd.h"

struct mih_input_call {
	ktime_t timestamp[INPUT_CLK_MAX];
};

struct mih_timerfd_record {
	struct hlist_node node;
	void *ctx;
	struct pid *owner;
	s64 numerator;
	u64 denominator;
	s64 mapping_anchor_ns;
	s64 mapping_offset_ns;
	u64 wallclock_generation;
	s64 frozen_remaining;
	s64 frozen_interval;
	bool real_deadline;
	unsigned int busy;
};

struct mih_itimerspec32 {
	s32 it_interval_sec;
	s32 it_interval_nsec;
	s32 it_value_sec;
	s32 it_value_nsec;
};

struct mih_timerfd_call {
	struct file *file;
	struct itimerspec64 replacement;
	struct itimerspec64 *output;
	void __user *user_output;
	struct pt_regs *sys_regs;
	unsigned long saved_user_arg;
	s64 old_num;
	u64 old_den;
	s64 frozen_remaining;
	s64 frozen_interval;
	s64 new_remaining;
	s64 new_interval;
	struct mih_clock_state state;
	bool set;
	bool real_deadline;
	bool mapped_new;
	bool sys_compat;
};

static atomic64_t mih_input_mapped = ATOMIC64_INIT(0);
static atomic64_t mih_device_rejected = ATOMIC64_INIT(0);
static atomic64_t mih_timerfd_mapped = ATOMIC64_INIT(0);
static atomic64_t mih_timerfd_retimed = ATOMIC64_INIT(0);
static atomic64_t mih_timerfd_retry = ATOMIC64_INIT(0);
static atomic64_t mih_wallclock_notifications = ATOMIC64_INIT(0);
static atomic64_t mih_property_sends = ATOMIC64_INIT(0);
static atomic64_t mih_property_epipe = ATOMIC64_INIT(0);

static s64 mih_wallclock_last_notify;
static unsigned int mih_wallclock_notification_sources;

static DEFINE_HASHTABLE(mih_timerfds, 8);
static DEFINE_SPINLOCK(mih_timerfd_lock);
static const struct file_operations *mih_tfd_fops;
static unsigned int mih_tfd_count;
static bool mih_tfd_layout_valid;

static bool mih_property_peer(struct sock *sk)
{
	static const char regular[] = "/dev/socket/property_service";
	static const char system_sock[] = "/dev/socket/property_service_for_system";
	struct sock *peer;
	struct unix_address *address;
	int addr_len = 0;
	const char *path;
	int available;
	bool match = false;

	if (!sk || !mih_layout_ipc_ok()) {
		return false;
	}
	unix_state_lock(sk);
	if (mih_layout_read(sk, MIH_F_UNIX_PEER, &peer, sizeof(peer)) || !peer) {
		goto out;
	}
	if (mih_layout_read(peer, MIH_F_UNIX_ADDR, &address, sizeof(address)) ||
	    !address) {
		goto out;
	}
	if (mih_layout_read(address, MIH_F_UADDR_LEN, &addr_len, sizeof(addr_len))) {
		goto out;
	}
	path = mih_layout_ptr(address, MIH_F_UADDR_NAME);
	if (!path) {
		goto out;
	}
	if (((const struct sockaddr_un *)path)->sun_family == AF_UNIX) {
		const char *sun_path = ((const struct sockaddr_un *)path)->sun_path;

		available = addr_len - (int)offsetof(struct sockaddr_un, sun_path);
		match = (available >= (int)sizeof(regular) &&
			 !memcmp(sun_path, regular, sizeof(regular))) ||
			(available >= (int)sizeof(system_sock) &&
			 !memcmp(sun_path, system_sock, sizeof(system_sock)));
	}
out:
	unix_state_unlock(sk);
	return match;
}
NOKPROBE_SYMBOL(mih_property_peer);

static bool mih_property_prepare(struct socket *socket, struct msghdr *message)
{
	if (!mih_clock_snapshot().active || !socket || !socket->sk ||
	    !message || (message->msg_flags & MSG_NOSIGNAL) ||
	    !mih_property_peer(socket->sk)) {
		return false;
	}
	message->msg_flags |= MSG_NOSIGNAL;
	atomic64_inc(&mih_property_sends);
	return true;
}
NOKPROBE_SYMBOL(mih_property_prepare);

static void mih_property_finish(int ret)
{
	if (ret == -EPIPE) {
		s64 count = atomic64_inc_return(&mih_property_epipe);

		if (count <= 16) {
			pr_warn("[madeinheaven] property EPIPE pid=%d comm=%s count=%lld\n",
				task_pid_nr(current), current->comm, count);
		}
	}
}
NOKPROBE_SYMBOL(mih_property_finish);

static int (*mih_property_orig)(struct socket *sock, struct msghdr *msg,
				size_t len);

static int mih_property_repl(struct socket *sock, struct msghdr *msg,
			     size_t len)
{
	bool watch = mih_property_prepare(sock, msg);
	int ret = HK_CALL_AS(int, mih_property_orig, sock, msg, len);

	if (watch) {
		mih_property_finish(ret);
	}
	return ret;
}

static int mih_property_enter(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	(void)instance;
	return mih_property_prepare((void *)mih_regs_arg(regs, 0),
				    (void *)mih_regs_arg(regs, 1)) ? 0 : 1;
}
NOKPROBE_SYMBOL(mih_property_enter);

static int mih_property_return(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	(void)instance;
	mih_property_finish((int)mih_regs_ret(regs));
	return 0;
}
NOKPROBE_SYMBOL(mih_property_return);

static bool mih_input_prepare(const ktime_t *physical, ktime_t *scaled_out)
{
	ktime_t phys_copy[INPUT_CLK_MAX];
	struct mih_clock_state state = mih_clock_snapshot();
	s64 offset = 0;
	s64 calendar_offset = 0;
	unsigned int i;

	if (!physical || mih_safe_read(phys_copy, physical, sizeof(phys_copy))) {
		return false;
	}
	if (!mih_clock_offset_at(state, phys_copy[INPUT_CLK_MONO], &offset) ||
	    !mih_clock_wallclock_offset_at(state, phys_copy[INPUT_CLK_MONO],
					   &calendar_offset)) {
		return false;
	}
	if (!offset && !calendar_offset) {
		return false;
	}
	for (i = 0; i < INPUT_CLK_MAX; i++) {
		s64 selected = i == INPUT_CLK_REAL ? calendar_offset : offset;

		if (check_add_overflow(phys_copy[i], selected,
				       &scaled_out[i])) {
			atomic64_inc(&mih_device_rejected);
			return false;
		}
	}
	atomic64_inc(&mih_input_mapped);
	return true;
}
NOKPROBE_SYMBOL(mih_input_prepare);

static void (*mih_input_orig)(void *client, const void *vals,
			      unsigned int count, ktime_t *ev_time);

static void mih_input_repl(void *client, const void *vals,
			   unsigned int count, ktime_t *ev_time)
{
	ktime_t scaled[INPUT_CLK_MAX];
	bool mapped = mih_input_prepare(ev_time, scaled);

	HK_CALL_VOID(mih_input_orig, client, vals, count,
		     mapped ? scaled : ev_time);
}

static int mih_input_enter(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct mih_input_call *call = (void *)instance->data;
	const ktime_t *physical = (void *)mih_regs_arg(regs, 3);

	if (!mih_input_prepare(physical, call->timestamp)) {
		return 1;
	}
	mih_regs_set_arg(regs, 3, (unsigned long)call->timestamp);
	return 0;
}
NOKPROBE_SYMBOL(mih_input_enter);

static int mih_input_return_noop(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	(void)instance;
	(void)regs;
	return 0;
}
NOKPROBE_SYMBOL(mih_input_return_noop);

static int mih_tfd_clockid(const void *ctx)
{
	int clockid = CLOCK_MONOTONIC;

	mih_layout_read(ctx, MIH_F_TFD_CLOCKID, &clockid, sizeof(clockid));
	return clockid;
}

static unsigned short mih_tfd_flags(const void *ctx)
{
	unsigned short flags = 0;

	mih_layout_read(ctx, MIH_F_TFD_SETTIME_FLAGS, &flags, sizeof(flags));
	return flags;
}

static bool mih_tfd_is_alarm(const void *ctx)
{
	int clockid = mih_tfd_clockid(ctx);

	return clockid == CLOCK_REALTIME_ALARM || clockid == CLOCK_BOOTTIME_ALARM;
}

static s64 mih_tfd_now(int clock)
{
	if (clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_ALARM) {
		return ktime_get_real();
	}
	if (clock == CLOCK_BOOTTIME || clock == CLOCK_BOOTTIME_ALARM) {
		return ktime_get_boottime();
	}
	return ktime_get();
}

static s64 mih_tfd_base_now(const void *ctx)
{
	int clockid = mih_tfd_clockid(ctx);
	struct hrtimer *tmr;
	struct hrtimer_clock_base *base = NULL;
	clockid_t base_clk = clockid;

	if (mih_tfd_is_alarm(ctx)) {
		return mih_tfd_now(clockid);
	}
	tmr = mih_layout_ptr(ctx, MIH_F_TFD_T);
	if (tmr && !mih_layout_read(tmr, MIH_F_HR_BASE, &base, sizeof(base)) &&
	    base) {
		mih_layout_read(base, MIH_F_HRCLK_CLOCKID, &base_clk,
				sizeof(base_clk));
	}
	return mih_tfd_now(base_clk);
}

static __nocfi noinline void mih_tfd_alarm_start(struct alarm *alm,
					       ktime_t expires)
{
	unsigned long fn = mih_sym_addr(MIH_SYM_ALARM_START);
	void (*start_fn)(struct alarm *, ktime_t);

	if (!fn || !alm) {
		return;
	}
	start_fn = (void *)fn;
	start_fn(alm, expires);
}

static struct mih_timerfd_record *mih_tfd_find(const void *ctx)
{
	struct mih_timerfd_record *record;

	hash_for_each_possible(mih_timerfds, record, node, (unsigned long)ctx) {
		if (record->ctx == ctx) {
			return record;
		}
	}
	return NULL;
}

static struct mih_timerfd_record *mih_tfd_track(struct file *file);

static void mih_tfd_learn_from_fd(int ufd)
{
	struct file *file;
	unsigned long flags;

	if (READ_ONCE(mih_tfd_fops)) {
		return;
	}
	file = fget((unsigned int)ufd);
	if (!file) {
		return;
	}
	if (file->f_op && file->private_data) {
		spin_lock_irqsave(&mih_timerfd_lock, flags);
		if (!mih_tfd_fops) {
			WRITE_ONCE(mih_tfd_fops, file->f_op);
		}
		mih_tfd_track(file);
		spin_unlock_irqrestore(&mih_timerfd_lock, flags);
	}
	fput(file);
}

static struct mih_timerfd_record *mih_tfd_track(struct file *file)
{
	struct mih_timerfd_record *record;
	void *ctx;

	if (!mih_tfd_fops || file->f_op != mih_tfd_fops ||
	    !mih_layout_timerfd_ok()) {
		return NULL;
	}
	ctx = file->private_data;
	if (!ctx) {
		return NULL;
	}
	record = mih_tfd_find(ctx);
	if (record) {
		return record;
	}
	record = kzalloc(sizeof(*record), GFP_ATOMIC);
	if (!record) {
		atomic64_inc(&mih_device_rejected);
		return NULL;
	}
	record->ctx = ctx;
	record->numerator = 1;
	record->denominator = 1;
	record->real_deadline = mih_clock_is_wallclock(mih_tfd_clockid(ctx)) &&
				(mih_tfd_flags(ctx) & TFD_TIMER_ABSTIME);
	hash_add(mih_timerfds, &record->node, (unsigned long)ctx);
	mih_tfd_count++;
	return record;
}

static void mih_tfd_rebase(struct mih_timerfd_record *record,
			   const struct mih_clock_state *state)
{
	struct mih_clock_state adjusted = *state;
	struct mih_clock_state previous = {
		.anchor_ns = record->mapping_anchor_ns,
		.offset_ns = record->mapping_offset_ns,
		.numerator = record->numerator,
		.denominator = record->denominator,
	};
	void *ctx = record->ctx;
	wait_queue_head_t *wqh;
	void *t_union;
	struct hrtimer *tmr;
	struct alarm *alm;
	ktime_t *tintv_ptr;
	s64 now;
	s64 expires;
	s64 remaining;
	s64 interval;
	s64 offset = 0;
	s64 old_offset = 0;
	__int128 corrected;
	unsigned long flags;
	int pending;
	int clockid;
	bool alarm;
	bool physical;
	bool calendar;
	bool real_deadline;

	if (!ctx || !mih_layout_timerfd_ok()) {
		return;
	}
	clockid = mih_tfd_clockid(ctx);
	alarm = mih_tfd_is_alarm(ctx);
	physical = mih_exempt_physical_pid(record->owner);
	calendar = mih_clock_is_wallclock(clockid) &&
		   (mih_tfd_flags(ctx) & TFD_TIMER_ABSTIME);
	real_deadline = calendar && (physical ||
			(state->wallclock_real && !state->wallclock_offset_ns));

	if (physical) {
		adjusted = mih_clock_physical_state(adjusted);
	} else if (calendar) {
		adjusted = mih_clock_wallclock_state(adjusted);
	}
	state = &adjusted;
	if (record->busy || (record->numerator == state->numerator &&
			     record->denominator == state->denominator &&
			     record->real_deadline == real_deadline &&
			     (!calendar || real_deadline ||
			      record->wallclock_generation == state->wallclock_generation))) {
		return;
	}
	if (calendar && !physical) {
		s64 mono = ktime_get();

		if (!mih_clock_offset(&previous, mono, &old_offset) ||
		    !mih_clock_offset(state, mono, &offset)) {
			atomic64_inc(&mih_device_rejected);
			return;
		}
	}

	wqh = mih_layout_ptr(ctx, MIH_F_TFD_WQH);
	t_union = mih_layout_ptr(ctx, MIH_F_TFD_T);
	tintv_ptr = mih_layout_ptr(ctx, MIH_F_TFD_TINTV);
	if (!wqh || !t_union || !tintv_ptr) {
		return;
	}
	tmr = (struct hrtimer *)t_union;
	alm = (struct alarm *)t_union;

	spin_lock_irqsave(&wqh->lock, flags);
	pending = alarm ? alarm_try_to_cancel(alm) : hrtimer_try_to_cancel(tmr);
	if (pending < 0) {
		atomic64_inc(&mih_timerfd_retry);
		goto out;
	}
	now = mih_tfd_base_now(ctx);
	expires = alarm ? alm->node.expires : hrtimer_get_expires(tmr);
	remaining = record->numerator ?
		mih_clock_scale_duration(expires - now, record->numerator,
					 record->denominator) :
		record->frozen_remaining;
	interval = record->numerator ?
		mih_clock_scale_duration(*tintv_ptr, record->numerator,
					 record->denominator) :
		record->frozen_interval;
	if (calendar && !physical && expires) {
		corrected = (__int128)remaining + old_offset - offset;
		if (corrected < -KTIME_MAX || corrected > KTIME_MAX) {
			remaining = corrected < 0 ? -KTIME_MAX : KTIME_MAX;
			mih_clock_inc_wait_saturated();
		} else {
			remaining = (s64)corrected;
		}
	}
	if (!state->numerator) {
		record->frozen_remaining = remaining;
		record->frozen_interval = interval;
	}
	mih_clock_inverse_delta(state, remaining, &remaining);
	if (check_add_overflow(now, remaining, &expires)) {
		expires = remaining < 0 ? -KTIME_MAX : KTIME_MAX;
		mih_clock_inc_wait_saturated();
	}
	mih_clock_inverse_duration(state, interval, &interval);
	if (*tintv_ptr && !interval) {
		interval = 1;
	}
	*tintv_ptr = interval;
	if (alarm) {
		alm->node.expires = expires;
		hrtimer_set_expires(&alm->timer, expires);
		if (pending) {
			mih_tfd_alarm_start(alm, expires);
		}
	} else {
		hrtimer_set_expires(tmr, expires);
		if (pending) {
			hrtimer_start(tmr, expires, HRTIMER_MODE_ABS);
		}
	}
	record->numerator = state->numerator;
	record->denominator = state->denominator;
	record->mapping_anchor_ns = state->anchor_ns;
	record->mapping_offset_ns = state->offset_ns;
	record->wallclock_generation = state->wallclock_generation;
	record->real_deadline = real_deadline;
	atomic64_inc(&mih_timerfd_retimed);
out:
	spin_unlock_irqrestore(&wqh->lock, flags);
}

void mih_timerfd_retime(void)
{
	struct mih_timerfd_record *record;
	struct mih_clock_state state = mih_clock_snapshot();
	unsigned int bucket;
	unsigned long flags;
	s64 now = ktime_get();
	bool notify;
	unsigned int notified = 0;

	mih_posix_futex_retime();
	if (!mih_layout_timerfd_ok()) {
		return;
	}
	notify = READ_ONCE(mih_tfd_layout_valid) &&
		 (mih_clock_wallclock_notify_pending() ||
		  (state.wallclock_real &&
		   !mih_rate_is_one(state.numerator, state.denominator) &&
		   now - mih_wallclock_last_notify >= NSEC_PER_SEC));

	spin_lock_irqsave(&mih_timerfd_lock, flags);
	hash_for_each(mih_timerfds, bucket, record, node) {
		void *ctx = record->ctx;
		wait_queue_head_t *wqh;
		ktime_t *moffs_ptr;
		u64 *ticks_ptr;
		bool *might_cancel_ptr;

		mih_tfd_rebase(record, &state);
		if (!notify || record->busy ||
		    !mih_clock_is_wallclock(mih_tfd_clockid(ctx))) {
			continue;
		}
		wqh = mih_layout_ptr(ctx, MIH_F_TFD_WQH);
		moffs_ptr = mih_layout_ptr(ctx, MIH_F_TFD_MOFFS);
		ticks_ptr = mih_layout_ptr(ctx, MIH_F_TFD_TICKS);
		might_cancel_ptr = mih_layout_ptr(ctx, MIH_F_TFD_MIGHT_CANCEL);
		if (!wqh || !moffs_ptr || !ticks_ptr || !might_cancel_ptr) {
			continue;
		}
		spin_lock(&wqh->lock);
		if (READ_ONCE(*might_cancel_ptr) &&
		    (mih_tfd_flags(ctx) &
		     (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) ==
		    (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) {
			if (*moffs_ptr != KTIME_MAX) {
				*moffs_ptr = KTIME_MAX;
				(*ticks_ptr)++;
				wake_up_locked_poll(wqh, EPOLLIN);
				atomic64_inc(&mih_wallclock_notifications);
			}
			notified++;
		}
		spin_unlock(&wqh->lock);
	}
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);

	if (notify) {
		mih_wallclock_last_notify = now;
		WRITE_ONCE(mih_wallclock_notification_sources, notified);
		if (notified) {
			mih_clock_set_wallclock_notify_pending(false);
		}
	}
}

static void mih_tfd_discover_system(void)
{
	struct task_struct *task;
	char comm[TASK_COMM_LEN];
	unsigned long flags;

	if (!mih_layout_timerfd_ok()) {
		return;
	}
	rcu_read_lock();
	for_each_process(task) {
		struct files_struct *files = NULL;
		struct fdtable *table = NULL;
		unsigned int max_fds = 0;
		unsigned long *open_fds = NULL;
		struct file **fd_arr = NULL;
		unsigned int fd;

		mih_get_task_comm_safe(comm, sizeof(comm), task);
		if (strcmp(comm, "system_server")) {
			continue;
		}
		task_lock(task);
		mih_layout_read(task, MIH_F_TASK_FILES, &files, sizeof(files));
		if (!files) {
			task_unlock(task);
			continue;
		}
		spin_lock_irqsave(&files->file_lock, flags);
		mih_layout_read(files, MIH_F_FILES_FDT, &table, sizeof(table));
		if (table &&
		    !mih_layout_read(table, MIH_F_FDT_MAX_FDS, &max_fds, sizeof(max_fds)) &&
		    !mih_layout_read(table, MIH_F_FDT_OPEN_FDS, &open_fds, sizeof(open_fds)) &&
		    !mih_layout_read(table, MIH_F_FDT_FD, &fd_arr, sizeof(fd_arr)) &&
		    open_fds && fd_arr) {
			for_each_set_bit(fd, open_fds, max_fds) {
				struct file *file = NULL;
				struct mih_timerfd_record *record;

				if (mih_safe_read(&file, &fd_arr[fd], sizeof(file)) ||
				    !file || !file->f_path.dentry ||
				    strcmp(file->f_path.dentry->d_name.name, "[timerfd]")) {
					continue;
				}
				spin_lock(&mih_timerfd_lock);
				if (!mih_tfd_fops) {
					WRITE_ONCE(mih_tfd_fops, file->f_op);
				}
				record = mih_tfd_track(file);
				if (record && !record->owner) {
					record->owner = get_pid(task_tgid(task));
				}
				spin_unlock(&mih_timerfd_lock);
			}
		}
		spin_unlock_irqrestore(&files->file_lock, flags);
		task_unlock(task);
	}
	rcu_read_unlock();
}

static void mih_tfd_show_apply(struct file *file)
{
	unsigned long flags;

	if (!file) {
		return;
	}
	spin_lock_irqsave(&mih_timerfd_lock, flags);
	if (!mih_tfd_fops) {
		WRITE_ONCE(mih_tfd_fops, file->f_op);
	}
	mih_tfd_track(file);
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);
}
NOKPROBE_SYMBOL(mih_tfd_show_apply);

static int mih_tfd_show_decide(struct hk_inline_regs *regs, void *arg)
{
	(void)arg;
	mih_tfd_show_apply((struct file *)regs->x[1]);
	return 0;
}

static int mih_tfd_show_enter(struct kprobe *probe, struct pt_regs *regs)
{
	(void)probe;
	mih_tfd_show_apply((struct file *)mih_regs_arg(regs, 1));
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_show_enter);

static void mih_tfd_release_apply(struct file *file)
{
	struct mih_timerfd_record *record;
	struct pid *owner = NULL;
	unsigned long flags;

	if (!file) {
		return;
	}
	spin_lock_irqsave(&mih_timerfd_lock, flags);
	record = mih_tfd_find(file->private_data);
	if (record) {
		hash_del(&record->node);
		mih_tfd_count--;
		owner = record->owner;
	}
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);
	if (record) {
		put_pid(owner);
		kfree(record);
	}
}
NOKPROBE_SYMBOL(mih_tfd_release_apply);

static int mih_tfd_release_decide(struct hk_inline_regs *regs, void *arg)
{
	(void)arg;
	mih_tfd_release_apply((struct file *)regs->x[1]);
	return 0;
}

static int mih_tfd_release_enter(struct kprobe *probe, struct pt_regs *regs)
{
	(void)probe;
	mih_tfd_release_apply((struct file *)mih_regs_arg(regs, 1));
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_release_enter);

static int mih_tfd_read_user_spec(struct itimerspec64 *dst,
				  const void __user *src, bool compat32,
				  bool inatomic)
{
	if (!src) {
		return -EINVAL;
	}
	if (compat32) {
		struct mih_itimerspec32 ts32;
		int err = inatomic ? mih_user_read_inatomic(&ts32, src,
							    sizeof(ts32)) :
				     (copy_from_user(&ts32, src, sizeof(ts32)) ?
				      -EFAULT : 0);

		if (err) {
			return err;
		}
		dst->it_interval.tv_sec = ts32.it_interval_sec;
		dst->it_interval.tv_nsec = ts32.it_interval_nsec;
		dst->it_value.tv_sec = ts32.it_value_sec;
		dst->it_value.tv_nsec = ts32.it_value_nsec;
		return 0;
	}
	BUILD_BUG_ON(sizeof(struct __kernel_itimerspec) != sizeof(*dst));
	return inatomic ? mih_user_read_inatomic(dst, src, sizeof(*dst)) :
			  (copy_from_user(dst, src, sizeof(*dst)) ? -EFAULT : 0);
}

static int mih_tfd_write_user_spec(void __user *dst,
				   const struct itimerspec64 *src,
				   bool compat32, bool inatomic)
{
	if (!dst || !src) {
		return -EINVAL;
	}
	if (compat32) {
		struct mih_itimerspec32 ts32;

		if (src->it_interval.tv_sec < S32_MIN ||
		    src->it_interval.tv_sec > S32_MAX ||
		    src->it_value.tv_sec < S32_MIN ||
		    src->it_value.tv_sec > S32_MAX) {
			return -EOVERFLOW;
		}
		ts32.it_interval_sec = (s32)src->it_interval.tv_sec;
		ts32.it_interval_nsec = (s32)src->it_interval.tv_nsec;
		ts32.it_value_sec = (s32)src->it_value.tv_sec;
		ts32.it_value_nsec = (s32)src->it_value.tv_nsec;
		return inatomic ? mih_user_write_inatomic(dst, &ts32,
							  sizeof(ts32)) :
				  (copy_to_user(dst, &ts32, sizeof(ts32)) ?
				   -EFAULT : 0);
	}
	BUILD_BUG_ON(sizeof(struct __kernel_itimerspec) != sizeof(*src));
	return inatomic ? mih_user_write_inatomic(dst, src, sizeof(*src)) :
			  (copy_to_user(dst, src, sizeof(*src)) ? -EFAULT : 0);
}

static bool mih_tfd_prepare_val(struct mih_timerfd_call *call, int ufd,
				int options, const struct itimerspec64 *new_in,
				bool has_new, struct itimerspec64 *output,
				void __user *user_output, bool sys_compat,
				bool is_set)
{
	struct mih_timerfd_record *record;
	unsigned long flags;
	s64 now;
	s64 mono;
	s64 value;
	s64 scaled = 0;
	void *ctx;
	bool calendar;

	memset(call, 0, sizeof(*call));
	if (!mih_layout_timerfd_ok()) {
		return false;
	}
	call->file = fget((unsigned int)ufd);
	if (!call->file) {
		return false;
	}
	call->set = is_set;
	call->output = output;
	call->user_output = user_output;
	call->sys_compat = sys_compat;

	spin_lock_irqsave(&mih_timerfd_lock, flags);
	record = mih_tfd_track(call->file);
	if (!record) {
		spin_unlock_irqrestore(&mih_timerfd_lock, flags);
		fput(call->file);
		call->file = NULL;
		return false;
	}
	call->old_num = record->numerator;
	call->old_den = record->denominator;
	call->frozen_remaining = record->frozen_remaining;
	call->frozen_interval = record->frozen_interval;
	if (!record->owner || (call->set && record->owner != task_tgid(current))) {
		put_pid(record->owner);
		record->owner = get_pid(task_tgid(current));
	}
	record->busy++;
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);

	call->state = mih_clock_current_state();
	ctx = call->file->private_data;
	calendar = mih_clock_is_wallclock(mih_tfd_clockid(ctx)) &&
		   ((call->set ? (unsigned int)options : mih_tfd_flags(ctx)) &
		    TFD_TIMER_ABSTIME);
	call->real_deadline = ((call->state.wallclock_real &&
				!call->state.wallclock_offset_ns) ||
			       mih_exempt_physical_pid(task_tgid(current))) &&
			      calendar;
	if (calendar) {
		call->state = mih_clock_wallclock_state(call->state);
	}
	if (!call->set || !has_new) {
		return true;
	}
	call->replacement = *new_in;
	if (!itimerspec64_valid(&call->replacement) ||
	    (options & ~TFD_SETTIME_FLAGS) || !call->state.active) {
		return true;
	}
	mono = ktime_get();
	now = mih_tfd_now(mih_tfd_clockid(ctx));
	value = timespec64_to_ns(&call->replacement.it_value);
	call->new_remaining = value;
	call->new_interval = timespec64_to_ns(&call->replacement.it_interval);
	if (value) {
		if (options & TFD_TIMER_ABSTIME) {
			s64 offset = 0;

			if (!mih_clock_offset(&call->state, mono, &offset) ||
			    check_sub_overflow(value, now, &call->new_remaining) ||
			    check_sub_overflow(call->new_remaining, offset,
					       &call->new_remaining) ||
			    !mih_clock_inverse_deadline(&call->state, value, now,
							mono, true, &scaled)) {
				goto rejected;
			}
		} else {
			mih_clock_inverse_duration(&call->state, value, &scaled);
			if (!scaled) {
				scaled = 1;
			}
		}
		call->replacement.it_value = ns_to_timespec64(scaled);
	}
	value = timespec64_to_ns(&call->replacement.it_interval);
	mih_clock_inverse_duration(&call->state, value, &scaled);
	if (value && !scaled) {
		scaled = 1;
	}
	call->replacement.it_interval = ns_to_timespec64(scaled);
	call->mapped_new = true;
	atomic64_inc(&mih_timerfd_mapped);
	return true;

rejected:
	atomic64_inc(&mih_device_rejected);
	return true;
}
NOKPROBE_SYMBOL(mih_tfd_prepare_val);

static bool mih_tfd_prepare(struct mih_timerfd_call *call, int ufd, int options,
			    const struct itimerspec64 *new_val,
			    struct itimerspec64 *output, bool is_set)
{
	struct itimerspec64 new_copy;
	bool has_new = is_set && !mih_safe_read(&new_copy, new_val,
						sizeof(new_copy));

	return mih_tfd_prepare_val(call, ufd, options, &new_copy, has_new,
				   output, NULL, false, is_set);
}
NOKPROBE_SYMBOL(mih_tfd_prepare);

static void mih_tfd_finish(struct mih_timerfd_call *call, int ret, bool inatomic)
{
	struct mih_timerfd_record *record;
	struct mih_clock_state state = mih_clock_snapshot();
	struct itimerspec64 user_copy;
	struct itimerspec64 *out_spec = NULL;
	unsigned long flags;
	s64 value;

	if (!call->file) {
		return;
	}
	if (!ret && call->output) {
		out_spec = call->output;
	} else if (!ret && call->user_output &&
		   !mih_tfd_read_user_spec(&user_copy, call->user_output,
					   call->sys_compat, inatomic)) {
		out_spec = &user_copy;
	}
	if (out_spec) {
		if (!call->set && !call->state.active &&
		    timespec64_to_ns(&out_spec->it_interval) > 0) {
			void *ctx = call->file->private_data;
			ktime_t *tintv_ptr = mih_layout_ptr(ctx, MIH_F_TFD_TINTV);
			void *t_union = mih_layout_ptr(ctx, MIH_F_TFD_T);
			s64 expected = timespec64_to_ns(&out_spec->it_interval);

			if (tintv_ptr && t_union) {
				struct alarm *alm = (struct alarm *)t_union;
				struct hrtimer *tmr = (struct hrtimer *)t_union;
				s64 remaining = mih_tfd_is_alarm(ctx) ?
					alm->node.expires : hrtimer_get_expires(tmr);

				remaining -= mih_tfd_base_now(ctx);
				if (remaining < 0) {
					remaining = 0;
				}
				remaining -= timespec64_to_ns(&out_spec->it_value);
				if (*tintv_ptr == expected &&
				    remaining > -(25LL * NSEC_PER_MSEC) &&
				    remaining < NSEC_PER_MSEC) {
					WRITE_ONCE(mih_tfd_layout_valid, true);
				} else {
					atomic64_inc(&mih_device_rejected);
				}
			}
		}
		value = call->old_num ?
			mih_clock_scale_duration(
				timespec64_to_ns(&out_spec->it_value),
				call->old_num, call->old_den) :
			max_t(s64, call->frozen_remaining, 0);
		out_spec->it_value = ns_to_timespec64(value);
		value = call->old_num ?
			mih_clock_scale_duration(
				timespec64_to_ns(&out_spec->it_interval),
				call->old_num, call->old_den) :
			max_t(s64, call->frozen_interval, 0);
		out_spec->it_interval = ns_to_timespec64(value);
		if (!call->output && call->user_output) {
			mih_tfd_write_user_spec(call->user_output, out_spec,
						call->sys_compat, inatomic);
		}
	}

	spin_lock_irqsave(&mih_timerfd_lock, flags);
	record = mih_tfd_find(call->file->private_data);
	if (record) {
		if (call->set && (!ret || ret == -ECANCELED)) {
			record->numerator = call->state.numerator;
			record->denominator = call->state.denominator;
			record->mapping_anchor_ns = call->state.anchor_ns;
			record->mapping_offset_ns = call->state.offset_ns;
			record->wallclock_generation = call->state.wallclock_generation;
			record->real_deadline = call->real_deadline;
			if (!call->state.numerator) {
				record->frozen_remaining = call->new_remaining;
				record->frozen_interval = call->new_interval;
			}
		}
		record->busy--;
		mih_tfd_rebase(record, &state);
	}
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);
	fput(call->file);
}
NOKPROBE_SYMBOL(mih_tfd_finish);

static int (*mih_tfd_settime_orig)(int ufd, int flags,
				   const struct itimerspec64 *new_val,
				   struct itimerspec64 *old_val);

static int mih_tfd_settime_repl(int ufd, int flags,
				const struct itimerspec64 *new_val,
				struct itimerspec64 *old_val)
{
	struct mih_timerfd_call call;
	bool tracked = mih_tfd_prepare(&call, ufd, flags, new_val, old_val, true);
	int ret = HK_CALL_AS(int, mih_tfd_settime_orig, ufd, flags,
			     call.mapped_new ? &call.replacement : new_val,
			     old_val);

	if (tracked) {
		mih_tfd_finish(&call, ret, false);
	} else if (!ret) {
		mih_tfd_learn_from_fd(ufd);
	}
	return ret;
}

static long (*mih_tfd_sys_settime_orig)(const struct pt_regs *regs);
static long (*mih_tfd_compat_sys_settime_orig)(const struct pt_regs *regs);

static bool mih_tfd_sys_prepare(struct mih_timerfd_call *call,
				const struct pt_regs *sys_regs,
				bool compat32, bool inatomic, int *ufd_out)
{
	struct pt_regs copy;
	struct itimerspec64 new_spec;
	int ufd;
	int flags;
	const void __user *utmr;
	void __user *otmr;
	bool has_new;

	if (!sys_regs || mih_safe_read(&copy, sys_regs, sizeof(copy))) {
		if (ufd_out) {
			*ufd_out = -1;
		}
		return false;
	}
	ufd = (int)copy.regs[0];
	flags = (int)copy.regs[1];
	utmr = (const void __user *)copy.regs[2];
	otmr = (void __user *)copy.regs[3];
	if (ufd_out) {
		*ufd_out = ufd;
	}
	has_new = utmr && !mih_tfd_read_user_spec(&new_spec, utmr, compat32,
						 inatomic);
	return mih_tfd_prepare_val(call, ufd, flags, &new_spec, has_new, NULL,
				   otmr, compat32, true);
}
NOKPROBE_SYMBOL(mih_tfd_sys_prepare);

static void __user *mih_tfd_user_scratch(const struct mih_timerfd_call *call,
					 bool compat32, bool inatomic)
{
	unsigned long sp = task_pt_regs(current)->sp;
	void __user *scratch;

	if (sp <= PAGE_SIZE) {
		return NULL;
	}
	scratch = (void __user *)((sp - 256) & ~15UL);
	if (mih_tfd_write_user_spec(scratch, &call->replacement, compat32,
				    inatomic)) {
		return NULL;
	}
	return scratch;
}

static long mih_tfd_sys_settime_common(const struct pt_regs *regs,
				       bool compat32,
				       long (*orig)(const struct pt_regs *))
{
	struct mih_timerfd_call call;
	struct pt_regs mod_regs;
	const struct pt_regs *arg_regs = regs;
	int ufd = -1;
	bool tracked = mih_tfd_sys_prepare(&call, regs, compat32, false, &ufd);
	long ret;

	if (tracked && call.mapped_new &&
	    !mih_safe_read(&mod_regs, regs, sizeof(mod_regs))) {
		void __user *scratch = mih_tfd_user_scratch(&call, compat32,
							    false);

		if (scratch) {
			mod_regs.regs[2] = (unsigned long)scratch;
			arg_regs = &mod_regs;
		}
	}
	ret = HK_CALL_AS(long, orig, arg_regs);
	if (tracked) {
		mih_tfd_finish(&call, (int)ret, false);
	} else if (!ret && ufd >= 0) {
		mih_tfd_learn_from_fd(ufd);
	}
	return ret;
}

static long mih_tfd_sys_settime_repl(const struct pt_regs *regs)
{
	return mih_tfd_sys_settime_common(regs, false, mih_tfd_sys_settime_orig);
}

static long mih_tfd_compat_sys_settime_repl(const struct pt_regs *regs)
{
	return mih_tfd_sys_settime_common(regs, true,
					  mih_tfd_compat_sys_settime_orig);
}

static int (*mih_tfd_gettime_orig)(int ufd, struct itimerspec64 *otmr);

static int mih_tfd_gettime_repl(int ufd, struct itimerspec64 *otmr)
{
	struct mih_timerfd_call call;
	bool tracked = mih_tfd_prepare(&call, ufd, 0, NULL, otmr, false);
	int ret = HK_CALL_AS(int, mih_tfd_gettime_orig, ufd, otmr);

	if (tracked) {
		mih_tfd_finish(&call, ret, false);
	} else if (!ret) {
		mih_tfd_learn_from_fd(ufd);
	}
	return ret;
}

static int mih_tfd_settime_enter(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct mih_timerfd_call *call = (void *)instance->data;

	if (!mih_tfd_prepare(call, (int)mih_regs_arg(regs, 0),
			     (int)mih_regs_arg(regs, 1),
			     (const struct itimerspec64 *)mih_regs_arg(regs, 2),
			     (struct itimerspec64 *)mih_regs_arg(regs, 3),
			     true)) {
		return 1;
	}
	if (call->mapped_new) {
		mih_regs_set_arg(regs, 2, (unsigned long)&call->replacement);
	}
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_settime_enter);

static int mih_tfd_sys_enter_common(struct mih_timerfd_call *call,
				    struct pt_regs *sys_regs, bool compat32)
{
	if (!mih_tfd_sys_prepare(call, sys_regs, compat32, true, NULL)) {
		return 1;
	}
	if (call->mapped_new) {
		void __user *scratch = mih_tfd_user_scratch(call, compat32,
							    true);

		if (scratch) {
			call->sys_regs = sys_regs;
			call->saved_user_arg = sys_regs->regs[2];
			sys_regs->regs[2] = (unsigned long)scratch;
		}
	}
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_sys_enter_common);

static int mih_tfd_sys_settime_enter(struct kretprobe_instance *instance,
				     struct pt_regs *regs)
{
	return mih_tfd_sys_enter_common((void *)instance->data,
					(void *)mih_regs_arg(regs, 0), false);
}
NOKPROBE_SYMBOL(mih_tfd_sys_settime_enter);

static int mih_tfd_compat_sys_settime_enter(struct kretprobe_instance *instance,
					    struct pt_regs *regs)
{
	return mih_tfd_sys_enter_common((void *)instance->data,
					(void *)mih_regs_arg(regs, 0), true);
}
NOKPROBE_SYMBOL(mih_tfd_compat_sys_settime_enter);

static int mih_tfd_gettime_enter(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct mih_timerfd_call *call = (void *)instance->data;

	if (!mih_tfd_prepare(call, (int)mih_regs_arg(regs, 0), 0, NULL,
			     (struct itimerspec64 *)mih_regs_arg(regs, 1),
			     false)) {
		return 1;
	}
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_gettime_enter);

static int mih_tfd_return(struct kretprobe_instance *instance,
			  struct pt_regs *regs)
{
	struct mih_timerfd_call *call = (void *)instance->data;

	if (call->sys_regs) {
		call->sys_regs->regs[2] = call->saved_user_arg;
	}
	mih_tfd_finish(call, (int)mih_regs_ret(regs), true);
	return 0;
}
NOKPROBE_SYMBOL(mih_tfd_return);

void mih_timerfd_reset_after_handoff(s64 now)
{
	struct mih_timerfd_record *record;
	unsigned int bucket;
	unsigned long flags;

	spin_lock_irqsave(&mih_timerfd_lock, flags);
	hash_for_each(mih_timerfds, bucket, record, node) {
		void *ctx = record->ctx;

		record->mapping_anchor_ns = now;
		record->mapping_offset_ns = 0;
		record->numerator = 1;
		record->denominator = 1;
		record->real_deadline = mih_clock_is_wallclock(mih_tfd_clockid(ctx)) &&
					(mih_tfd_flags(ctx) & TFD_TIMER_ABSTIME);
	}
	spin_unlock_irqrestore(&mih_timerfd_lock, flags);
	mih_wallclock_last_notify = now;
}

static const struct mih_hook_spec mih_device_common_specs[] = {
	MIH_HOOK_REPL_SPEC(MIH_SYM_EVDEV_PASS_VALUES, mih_input_repl,
			   &mih_input_orig, mih_input_enter,
			   mih_input_return_noop, sizeof(struct mih_input_call),
			   128, MIH_HOOK_F_NONE),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_TIMERFD_SHOW, mih_tfd_show_decide,
			    mih_tfd_show_enter, NULL,
			    MIH_HOOK_F_OPTIONAL | MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_TIMERFD_RELEASE, mih_tfd_release_decide,
			    mih_tfd_release_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_REPL_SPEC(MIH_SYM_DO_TIMERFD_GETTIME, mih_tfd_gettime_repl,
			   &mih_tfd_gettime_orig, mih_tfd_gettime_enter,
			   mih_tfd_return, sizeof(struct mih_timerfd_call), 128,
			   MIH_HOOK_F_NONE),
};

static const struct mih_hook_spec mih_device_settime_direct =
	MIH_HOOK_REPL_SPEC(MIH_SYM_DO_TIMERFD_SETTIME, mih_tfd_settime_repl,
			   &mih_tfd_settime_orig, mih_tfd_settime_enter,
			   mih_tfd_return, sizeof(struct mih_timerfd_call), 128,
			   MIH_HOOK_F_NONE);

static const struct mih_hook_spec mih_device_settime_sys =
	MIH_HOOK_REPL_SPEC(MIH_SYM_SYS_TIMERFD_SETTIME,
			   mih_tfd_sys_settime_repl, &mih_tfd_sys_settime_orig,
			   mih_tfd_sys_settime_enter, mih_tfd_return,
			   sizeof(struct mih_timerfd_call), 128,
			   MIH_HOOK_F_NONE);

static const struct mih_hook_spec mih_device_settime_sys32 =
	MIH_HOOK_REPL_SPEC(MIH_SYM_COMPAT_SYS_TIMERFD_SETTIME,
			   mih_tfd_compat_sys_settime_repl,
			   &mih_tfd_compat_sys_settime_orig,
			   mih_tfd_compat_sys_settime_enter, mih_tfd_return,
			   sizeof(struct mih_timerfd_call), 128,
			   MIH_HOOK_F_OPTIONAL);

static const struct mih_hook_spec mih_property_specs[] = {
	MIH_HOOK_REPL_SPEC(MIH_SYM_UNIX_STREAM_SENDMSG, mih_property_repl,
			   &mih_property_orig, mih_property_enter,
			   mih_property_return, 0, 1024, MIH_HOOK_F_NONE),
};

static struct mih_hook_group mih_device_hooks = MIH_HOOK_GROUP_INIT("device");
static struct mih_hook_group mih_property_hook = MIH_HOOK_GROUP_INIT("property");

void mih_timerfd_stop(void)
{
	struct mih_timerfd_record *record;
	struct hlist_node *next;
	unsigned int bucket;

	mih_hook_remove(&mih_property_hook);
	mih_hook_remove(&mih_device_hooks);
	hash_for_each_safe(mih_timerfds, bucket, next, record, node) {
		hash_del(&record->node);
		put_pid(record->owner);
		kfree(record);
	}
	mih_tfd_count = 0;
	WRITE_ONCE(mih_tfd_fops, NULL);
}

int mih_timerfd_start(void)
{
	struct mih_hook_spec specs[ARRAY_SIZE(mih_device_common_specs) + 2];
	size_t n = ARRAY_SIZE(mih_device_common_specs);
	int err;

	if (mih_layout_has_btf() && mih_layout_timerfd_ok()) {
		WRITE_ONCE(mih_tfd_layout_valid, true);
	}

	memcpy(specs, mih_device_common_specs, sizeof(mih_device_common_specs));
	if (mih_sym_addr(MIH_SYM_DO_TIMERFD_SETTIME)) {
		specs[n++] = mih_device_settime_direct;
	} else {
		specs[n++] = mih_device_settime_sys;
		specs[n++] = mih_device_settime_sys32;
	}

	err = mih_hook_install(&mih_device_hooks, specs, n);
	if (err) {
		goto failed;
	}

	err = mih_hook_install(&mih_property_hook, mih_property_specs,
			       ARRAY_SIZE(mih_property_specs));
	if (err) {
		goto failed;
	}

	mih_tfd_discover_system();
	return 0;

failed:
	mih_timerfd_stop();
	return err;
}

const struct file_operations *mih_timerfd_fops(void)
{
	return READ_ONCE(mih_tfd_fops);
}

bool mih_timerfd_layout_valid(void)
{
	return READ_ONCE(mih_tfd_layout_valid);
}

int mih_timerfd_status(char *buffer, size_t size)
{
	unsigned long missed = mih_hook_missed(&mih_device_hooks);
	int length;

	length = scnprintf(buffer, size,
			   "input_mapped=%lld\ndevice_rejected=%lld\ndevice_missed=%lu\n"
			   "timerfd_ready=%u\ntimerfd_layout_valid=%u\ntimerfd_tracked=%u\n"
			   "timerfd_mapped=%lld\ntimerfd_retimed=%lld\ntimerfd_retry=%lld\n",
			   atomic64_read(&mih_input_mapped),
			   atomic64_read(&mih_device_rejected),
			   missed, !!READ_ONCE(mih_tfd_fops),
			   READ_ONCE(mih_tfd_layout_valid),
			   READ_ONCE(mih_tfd_count),
			   atomic64_read(&mih_timerfd_mapped),
			   atomic64_read(&mih_timerfd_retimed),
			   atomic64_read(&mih_timerfd_retry));
	length += scnprintf(buffer + length, size - length,
			    "wallclock_notifications=%lld\nwallclock_notification_sources=%u\n"
			    "futex_retimed=%lld\nfutex_early_retried=%lld\n",
			    atomic64_read(&mih_wallclock_notifications),
			    READ_ONCE(mih_wallclock_notification_sources),
			    mih_posix_futex_retimed(), mih_posix_futex_early());
	return length;
}

int mih_ipc_status(char *buffer, size_t size)
{
	return scnprintf(buffer, size,
			 "property_sigpipe_guard=%u\nproperty_sends=%lld\n"
			 "property_epipe=%lld\nproperty_probe_missed=%lu\n",
			 mih_hook_active(&mih_property_hook),
			 atomic64_read(&mih_property_sends),
			 atomic64_read(&mih_property_epipe),
			 mih_hook_missed(&mih_property_hook));
}
