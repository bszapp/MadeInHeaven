// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/errno.h>
#include <linux/futex.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/overflow.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/version.h>
#include <vdso/time32.h>

#include "clock.h"
#include "compat.h"
#include "exempt.h"
#include "hook.h"
#include "math.h"
#include "posix.h"
#include "sym.h"
#include "vdso.h"

struct mih_posix_call {
	struct timespec64 *value;
	clockid_t clock;
};

struct mih_timeval_call {
	void __user *value;
	bool compat;
};

struct mih_futex_call {
	struct hlist_node node;
	struct task_struct *task;
	struct hrtimer_sleeper *sleeper;
	s64 deadline;
	u64 generation;
	bool realtime;
};

struct mih_futex_queue_call {
	struct mih_futex_call *wait;
};

static atomic64_t mih_compat_reads = ATOMIC64_INIT(0);
static atomic64_t mih_compat_waits = ATOMIC64_INIT(0);
static atomic64_t mih_posix_rejected_cnt = ATOMIC64_INIT(0);
static atomic64_t mih_wait_rejected_cnt = ATOMIC64_INIT(0);
static atomic64_t mih_futex_retimed_cnt = ATOMIC64_INIT(0);
static atomic64_t mih_futex_early_cnt = ATOMIC64_INIT(0);

static DEFINE_HASHTABLE(mih_futex_calls, 10);
static DEFINE_SPINLOCK(mih_futex_lock);

static void mih_posix_scale(clockid_t clock, struct timespec64 *value_ptr, int ret)
{
	struct mih_clock_state state;
	struct system_time_snapshot snapshot;
	struct timespec64 ts;
	s64 now;
	s64 value;
	s64 offset = 0;
	bool calendar = mih_clock_is_wallclock(clock);

	if (ret || !value_ptr) {
		return;
	}
	state = mih_clock_current_state();
	if (!calendar && !state.active) {
		return;
	}
	if (mih_safe_read(&ts, value_ptr, sizeof(ts)) ||
	    !timespec64_valid_strict(&ts)) {
		goto rejected;
	}
	value = timespec64_to_ns(&ts);
	switch (clock) {
	case CLOCK_MONOTONIC:
	case CLOCK_MONOTONIC_COARSE:
		now = value;
		break;
	case CLOCK_REALTIME:
	case CLOCK_REALTIME_COARSE:
		now = value - mih_vdso_real_offset();
		break;
	case CLOCK_BOOTTIME:
		now = value - mih_vdso_boot_offset();
		break;
	case CLOCK_TAI:
		now = value - mih_vdso_tai_offset();
		break;
	case CLOCK_MONOTONIC_RAW:
		ktime_get_snapshot(&snapshot);
		now = value + (snapshot.real - mih_vdso_real_offset()) - snapshot.raw;
		break;
	default:
		return;
	}
	if (!(calendar ? mih_clock_wallclock_offset_at(state, now, &offset) :
			 mih_clock_offset_at(state, now, &offset)) ||
	    check_add_overflow(value, offset, &value)) {
		goto rejected;
	}
	*value_ptr = ns_to_timespec64(value);
	atomic64_inc(&mih_compat_reads);
	return;

rejected:
	atomic64_inc(&mih_posix_rejected_cnt);
	mih_clock_inc_rejected();
}
NOKPROBE_SYMBOL(mih_posix_scale);

#define MIH_DEFINE_POSIX_CLOCK_REPL(suffix)				\
	static int (*mih_posix_orig_##suffix)(clockid_t clock,		\
					      struct timespec64 *tp);	\
	static int mih_posix_repl_##suffix(clockid_t clock,		\
					   struct timespec64 *tp)	\
	{								\
		int ret = HK_CALL_AS(int, mih_posix_orig_##suffix,	\
				     clock, tp);			\
		mih_posix_scale(clock, tp, ret);			\
		return ret;						\
	}

MIH_DEFINE_POSIX_CLOCK_REPL(realtime)
MIH_DEFINE_POSIX_CLOCK_REPL(monotonic)
MIH_DEFINE_POSIX_CLOCK_REPL(boottime)
MIH_DEFINE_POSIX_CLOCK_REPL(monotonic_raw)
MIH_DEFINE_POSIX_CLOCK_REPL(realtime_coarse)
MIH_DEFINE_POSIX_CLOCK_REPL(monotonic_coarse)
MIH_DEFINE_POSIX_CLOCK_REPL(tai)

static int mih_posix_enter(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct mih_posix_call *call = (void *)instance->data;

	call->clock = (clockid_t)mih_regs_arg(regs, 0);
	call->value = (struct timespec64 *)mih_regs_arg(regs, 1);
	return 0;
}
NOKPROBE_SYMBOL(mih_posix_enter);

static int mih_posix_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct mih_posix_call *call = (void *)instance->data;

	mih_posix_scale(call->clock, call->value, (int)mih_regs_ret(regs));
	return 0;
}
NOKPROBE_SYMBOL(mih_posix_return);

static bool mih_timeval_prepare(const struct pt_regs *user,
				struct mih_timeval_call *call)
{
	unsigned long arg0 = 0;

	if (!user || mih_safe_read(&arg0, &user->regs[0], sizeof(arg0)) || !arg0) {
		return false;
	}
	call->value = (void __user *)arg0;
	call->compat = compat_user_mode(user);
	return true;
}
NOKPROBE_SYMBOL(mih_timeval_prepare);

static void mih_timeval_finish(const struct mih_timeval_call *call, long ret)
{
	struct mih_clock_state state = mih_clock_current_state();
	struct __kernel_old_timeval native;
	struct old_timeval32 compat;
	struct timespec64 mapped;
	s64 value;
	s64 usec;
	s64 offset = 0;
	s64 seconds;
	size_t size = call->compat ? sizeof(compat) : sizeof(native);

	if (ret) {
		return;
	}
	if (mih_user_read_inatomic(call->compat ? (void *)&compat : (void *)&native,
				   call->value, size)) {
		goto rejected;
	}
	seconds = call->compat ? compat.tv_sec : native.tv_sec;
	usec = call->compat ? compat.tv_usec : native.tv_usec;
	if (seconds < 0 || seconds >= KTIME_SEC_MAX ||
	    usec < 0 || usec >= USEC_PER_SEC) {
		goto rejected;
	}
	value = seconds * NSEC_PER_SEC + usec * NSEC_PER_USEC;
	if (!mih_clock_wallclock_offset_at(state, value - mih_vdso_real_offset(),
					   &offset) ||
	    check_add_overflow(value, offset, &value)) {
		goto rejected;
	}
	mapped = ns_to_timespec64(value);
	seconds = mapped.tv_sec;
	usec = mapped.tv_nsec / NSEC_PER_USEC;
	if (call->compat) {
		if (seconds < S32_MIN || seconds > S32_MAX) {
			goto rejected;
		}
		compat.tv_sec = (s32)seconds;
		compat.tv_usec = (s32)usec;
		if (mih_user_write_inatomic(call->value, &compat, sizeof(compat))) {
			goto rejected;
		}
	} else {
		native.tv_sec = seconds;
		native.tv_usec = usec;
		if (mih_user_write_inatomic(call->value, &native, sizeof(native))) {
			goto rejected;
		}
	}
	atomic64_inc(&mih_compat_reads);
	return;

rejected:
	atomic64_inc(&mih_posix_rejected_cnt);
	mih_clock_inc_rejected();
}
NOKPROBE_SYMBOL(mih_timeval_finish);

static long (*mih_timeval_orig_native)(const struct pt_regs *regs);
static long (*mih_timeval_orig_compat)(const struct pt_regs *regs);

static long mih_timeval_repl_native(const struct pt_regs *regs)
{
	struct mih_timeval_call call;
	bool watch = mih_timeval_prepare(regs, &call);
	long ret = HK_CALL_AS(long, mih_timeval_orig_native, regs);

	if (watch) {
		mih_timeval_finish(&call, ret);
	}
	return ret;
}

static long mih_timeval_repl_compat(const struct pt_regs *regs)
{
	struct mih_timeval_call call;
	bool watch = mih_timeval_prepare(regs, &call);
	long ret = HK_CALL_AS(long, mih_timeval_orig_compat, regs);

	if (watch) {
		mih_timeval_finish(&call, ret);
	}
	return ret;
}

static int mih_timeval_enter(struct kretprobe_instance *instance,
			     struct pt_regs *regs)
{
	struct mih_timeval_call *call = (void *)instance->data;
	const struct pt_regs *user = (const struct pt_regs *)mih_regs_arg(regs, 0);

	return mih_timeval_prepare(user, call) ? 0 : 1;
}
NOKPROBE_SYMBOL(mih_timeval_enter);

static int mih_timeval_return(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	struct mih_timeval_call *call = (void *)instance->data;

	mih_timeval_finish(call, mih_regs_ret(regs));
	return 0;
}
NOKPROBE_SYMBOL(mih_timeval_return);

static bool mih_futex_deadline(struct mih_futex_call *call,
			       const struct mih_clock_state *state, s64 *deadline)
{
	struct mih_clock_state mapping = call->realtime ?
		mih_clock_wallclock_state(*state) : *state;
	s64 mono = ktime_get();
	s64 now = call->realtime ? ktime_get_real() : mono;

	return mih_clock_inverse_deadline(&mapping, call->deadline, now, mono,
					  true, deadline);
}

void mih_posix_futex_retime(void)
{
	struct mih_futex_call *call;
	struct mih_clock_state state;
	unsigned int bucket;
	unsigned long flags;
	s64 deadline = 0;

	spin_lock_irqsave(&mih_futex_lock, flags);
	state = mih_clock_snapshot();
	hash_for_each(mih_futex_calls, bucket, call, node) {
		struct hrtimer *timer;
		u64 generation = call->realtime ? state.wallclock_generation :
						  state.generation;

		if (!call->sleeper || call->generation == generation ||
		    !mih_futex_deadline(call, &state, &deadline)) {
			continue;
		}
		timer = &call->sleeper->timer;
		if (hrtimer_try_to_cancel(timer) != 1) {
			continue;
		}
		hrtimer_set_expires(timer, deadline);
		hrtimer_start_expires(timer, HRTIMER_MODE_ABS);
		call->generation = generation;
		atomic64_inc(&mih_futex_retimed_cnt);
	}
	spin_unlock_irqrestore(&mih_futex_lock, flags);
}

static int mih_futex_enter(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct mih_futex_call *call = (void *)instance->data;
	int operation = (int)mih_regs_arg(regs, 1);
	int command = operation & FUTEX_CMD_MASK;
	ktime_t *timeout = (ktime_t *)mih_regs_arg(regs, 3);
	s64 mono_now = ktime_get();
	s64 now = mono_now;
	s64 deadline = 0;
	s64 offset = 0;
	ktime_t orig_timeout;
	unsigned long flags;
	struct mih_clock_state state = mih_clock_current_state();

	if (!timeout || mih_exempt_physical_current() ||
	    (command != FUTEX_WAIT && command != FUTEX_WAIT_BITSET &&
	     command != FUTEX_WAIT_REQUEUE_PI && command != FUTEX_LOCK_PI)) {
		return 1;
	}
	if (mih_safe_read(&orig_timeout, timeout, sizeof(orig_timeout))) {
		return 1;
	}
	call->realtime = (operation & FUTEX_CLOCK_REALTIME) ||
			 command == FUTEX_LOCK_PI;
	if (call->realtime) {
		now = ktime_get_real();
		state = mih_clock_wallclock_state(state);
	}
	if (!mih_clock_inverse_deadline(&state, orig_timeout, now, mono_now,
					command != FUTEX_WAIT, &deadline)) {
		atomic64_inc(&mih_wait_rejected_cnt);
		mih_clock_inc_rejected();
		return 1;
	}
	call->deadline = orig_timeout;
	if (command == FUTEX_WAIT) {
		if (!mih_clock_offset(&state, mono_now, &offset) ||
		    check_add_overflow(call->deadline, offset, &call->deadline)) {
			return 1;
		}
	}
	*timeout = deadline;
	call->task = current;
	call->sleeper = NULL;
	call->generation = state.generation;
	spin_lock_irqsave(&mih_futex_lock, flags);
	hash_add(mih_futex_calls, &call->node, (unsigned long)current);
	spin_unlock_irqrestore(&mih_futex_lock, flags);
	atomic64_inc(&mih_compat_waits);
	return 0;
}
NOKPROBE_SYMBOL(mih_futex_enter);

static int mih_futex_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct mih_futex_call *call = (void *)instance->data;
	unsigned long flags;

	(void)regs;
	spin_lock_irqsave(&mih_futex_lock, flags);
	hash_del(&call->node);
	spin_unlock_irqrestore(&mih_futex_lock, flags);
	return 0;
}
NOKPROBE_SYMBOL(mih_futex_return);

static int mih_futex_queue_enter(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct mih_futex_queue_call *queue = (void *)instance->data;
	struct mih_futex_call *call;
	struct hrtimer_sleeper *sleeper = (void *)mih_regs_arg(regs, 2);
	struct mih_clock_state state;
	unsigned long flags;
	s64 deadline = 0;

	if (!sleeper) {
		return 1;
	}
	spin_lock_irqsave(&mih_futex_lock, flags);
	hash_for_each_possible(mih_futex_calls, call, node, (unsigned long)current) {
		if (call->task != current) {
			continue;
		}
		state = mih_clock_snapshot();
		if (!mih_futex_deadline(call, &state, &deadline)) {
			break;
		}
		hrtimer_set_expires(&sleeper->timer, deadline);
		call->sleeper = sleeper;
		call->generation = call->realtime ? state.wallclock_generation :
						    state.generation;
		queue->wait = call;
		spin_unlock_irqrestore(&mih_futex_lock, flags);
		return 0;
	}
	spin_unlock_irqrestore(&mih_futex_lock, flags);
	return 1;
}
NOKPROBE_SYMBOL(mih_futex_queue_enter);

static int mih_futex_queue_return(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	struct mih_futex_queue_call *queue = (void *)instance->data;
	struct mih_futex_call *call = queue->wait;
	struct mih_clock_state state;
	s64 mono;
	s64 now;
	s64 offset = 0;
	s64 virtual_now = 0;
	unsigned long flags;

	(void)regs;
	if (!call) {
		return 0;
	}
	spin_lock_irqsave(&mih_futex_lock, flags);
	state = mih_clock_snapshot();
	if (call->realtime) {
		state = mih_clock_wallclock_state(state);
	}
	mono = ktime_get();
	now = call->realtime ? ktime_get_real() : mono;
	if (call->sleeper && !READ_ONCE(call->sleeper->task) &&
	    mih_clock_offset(&state, mono, &offset) &&
	    !check_add_overflow(now, offset, &virtual_now) &&
	    call->deadline > virtual_now) {
		WRITE_ONCE(call->sleeper->task, current);
		atomic64_inc(&mih_futex_early_cnt);
	}
	call->sleeper = NULL;
	spin_unlock_irqrestore(&mih_futex_lock, flags);
	return 0;
}
NOKPROBE_SYMBOL(mih_futex_queue_return);

static void mih_nanosleep_apply(struct hrtimer_sleeper *sleeper,
				unsigned long mode)
{
	struct hrtimer *timer;
	s64 mono_now = ktime_get();
	s64 now = mono_now;
	s64 timeout = 0;
	s64 slack = 0;
	clockid_t clock;
	struct mih_clock_state state = mih_clock_current_state();

	if (!sleeper || mih_is_restart_syscall()) {
		return;
	}
	timer = &sleeper->timer;
	if (!timer->base) {
		return;
	}
	clock = timer->base->clockid;
	if (!(mode & HRTIMER_MODE_REL) && mih_clock_is_wallclock(clock)) {
		state = mih_clock_wallclock_state(state);
	}
	if (!state.active) {
		return;
	}
	slack = hrtimer_get_expires(timer) - hrtimer_get_softexpires(timer);
	if (!mih_clock_inverse_duration(&state, slack, &slack)) {
		goto rejected;
	}
	if (mode & HRTIMER_MODE_REL) {
		if (!mih_clock_inverse_duration(&state,
						hrtimer_get_softexpires(timer),
						&timeout)) {
			goto rejected;
		}
	} else {
		if (clock == CLOCK_REALTIME) {
			now = ktime_get_real();
		} else if (clock == CLOCK_BOOTTIME) {
			now = ktime_get_boottime();
		} else if (clock == CLOCK_TAI) {
			now = ktime_get_clocktai();
		} else if (clock != CLOCK_MONOTONIC) {
			return;
		}
		if (!mih_clock_inverse_deadline(&state,
						hrtimer_get_softexpires(timer),
						now, mono_now, true, &timeout)) {
			goto rejected;
		}
	}
	hrtimer_set_expires_range_ns(timer, timeout, slack);
	atomic64_inc(&mih_compat_waits);
	return;

rejected:
	atomic64_inc(&mih_wait_rejected_cnt);
	mih_clock_inc_rejected();
}
NOKPROBE_SYMBOL(mih_nanosleep_apply);

static int mih_nanosleep_decide(struct hk_inline_regs *regs, void *arg)
{
	(void)arg;
	mih_nanosleep_apply((struct hrtimer_sleeper *)regs->x[0], regs->x[1]);
	return 0;
}

static int mih_nanosleep_enter(struct kprobe *probe, struct pt_regs *regs)
{
	(void)probe;
	mih_nanosleep_apply((struct hrtimer_sleeper *)mih_regs_arg(regs, 0),
			    mih_regs_arg(regs, 1));
	return 0;
}
NOKPROBE_SYMBOL(mih_nanosleep_enter);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static void mih_epoll_apply_ts(struct timespec64 *to)
{
	struct mih_clock_state state = mih_clock_current_state();
	struct timespec64 copy;
	s64 value;
	s64 scaled = 0;

	if (!state.active || !to) {
		return;
	}
	if (mih_safe_read(&copy, to, sizeof(copy))) {
		return;
	}
	value = timespec64_to_ns(&copy);
	if (value <= 0) {
		return;
	}
	if (!timespec64_valid(&copy) ||
	    !mih_clock_inverse_duration(&state, value, &scaled)) {
		atomic64_inc(&mih_wait_rejected_cnt);
		mih_clock_inc_rejected();
		return;
	}
	*to = ns_to_timespec64(max_t(s64, scaled, 1));
	atomic64_inc(&mih_compat_waits);
}
NOKPROBE_SYMBOL(mih_epoll_apply_ts);

static int mih_epoll_decide(struct hk_inline_regs *regs, void *arg)
{
	(void)arg;
	mih_epoll_apply_ts((struct timespec64 *)regs->x[3]);
	return 0;
}

static int mih_epoll_enter(struct kprobe *probe, struct pt_regs *regs)
{
	(void)probe;
	mih_epoll_apply_ts((struct timespec64 *)mih_regs_arg(regs, 3));
	return 0;
}
NOKPROBE_SYMBOL(mih_epoll_enter);
#else
static bool mih_epoll_apply(int milliseconds, unsigned long *scaled_out)
{
	struct mih_clock_state state = mih_clock_current_state();
	s64 scaled = 0;

	if (!state.active || milliseconds <= 0) {
		return false;
	}
	if (!mih_clock_inverse_duration(&state,
					(s64)milliseconds * NSEC_PER_MSEC,
					&scaled)) {
		atomic64_inc(&mih_wait_rejected_cnt);
		mih_clock_inc_rejected();
		return false;
	}
	scaled = div_s64(scaled, NSEC_PER_MSEC) + !!(scaled % NSEC_PER_MSEC);
	*scaled_out = (unsigned long)min_t(s64, max_t(s64, scaled, 1), INT_MAX);
	atomic64_inc(&mih_compat_waits);
	return true;
}
NOKPROBE_SYMBOL(mih_epoll_apply);

static int mih_epoll_decide(struct hk_inline_regs *regs, void *arg)
{
	unsigned long out = 0;

	(void)arg;
	if (mih_epoll_apply((int)regs->x[3], &out)) {
		regs->x[3] = out;
	}
	return 0;
}

static int mih_epoll_enter(struct kprobe *probe, struct pt_regs *regs)
{
	unsigned long out = 0;

	(void)probe;
	if (mih_epoll_apply((int)mih_regs_arg(regs, 3), &out)) {
		mih_regs_set_arg(regs, 3, out);
	}
	return 0;
}
NOKPROBE_SYMBOL(mih_epoll_enter);
#endif

static void mih_poll_apply(struct timespec64 *end, const char *sym)
{
	struct timespec64 copy;
	s64 now = ktime_get();
	s64 deadline = 0;
	struct mih_clock_state state = mih_clock_current_state();

	if (!state.active || !end || mih_is_restart_syscall()) {
		return;
	}
	if (mih_safe_read(&copy, end, sizeof(copy)) ||
	    (!copy.tv_sec && !copy.tv_nsec)) {
		return;
	}
	if (!timespec64_valid(&copy) ||
	    !mih_clock_inverse_deadline(&state, timespec64_to_ns(&copy),
					now, now, false, &deadline)) {
		atomic64_inc(&mih_wait_rejected_cnt);
		mih_clock_inc_rejected();
		if (atomic64_read(&mih_wait_rejected_cnt) <= 16) {
			pr_warn("[madeinheaven] rejected %s sec=%lld nsec=%ld\n",
				sym ? sym : "poll", copy.tv_sec, copy.tv_nsec);
		}
		return;
	}
	*end = ns_to_timespec64(deadline);
	atomic64_inc(&mih_compat_waits);
}
NOKPROBE_SYMBOL(mih_poll_apply);

static int mih_poll_decide(struct hk_inline_regs *regs, void *arg)
{
	mih_poll_apply((struct timespec64 *)regs->x[2], (const char *)arg);
	return 0;
}

static int mih_poll_enter(struct kprobe *probe, struct pt_regs *regs)
{
	mih_poll_apply((struct timespec64 *)mih_regs_arg(regs, 2),
		       probe->symbol_name);
	return 0;
}
NOKPROBE_SYMBOL(mih_poll_enter);

static void mih_poll_finish_apply(struct timespec64 *end, unsigned long nr,
				  const char *sym)
{
	struct timespec64 copy;
	s64 now = ktime_get();
	s64 remaining;
	s64 scaled = 0;
	struct mih_clock_state state = mih_clock_current_state();

	if (!state.active || !nr || !end) {
		return;
	}
	if (mih_safe_read(&copy, end, sizeof(copy)) ||
	    (!copy.tv_sec && !copy.tv_nsec)) {
		return;
	}
	if (!timespec64_valid(&copy) ||
	    check_sub_overflow(timespec64_to_ns(&copy), now, &remaining) ||
	    !mih_forward_delta(max_t(s64, remaining, 0), state.numerator,
			       state.denominator, &scaled)) {
		atomic64_inc(&mih_wait_rejected_cnt);
		mih_clock_inc_rejected();
		if (atomic64_read(&mih_wait_rejected_cnt) <= 16) {
			pr_warn("[madeinheaven] rejected %s sec=%lld nsec=%ld\n",
				sym ? sym : "poll_select_finish",
				copy.tv_sec, copy.tv_nsec);
		}
		return;
	}
	*end = ns_to_timespec64(ktime_add_safe(now, max_t(s64, scaled, 0)));
}
NOKPROBE_SYMBOL(mih_poll_finish_apply);

static int mih_poll_finish_decide(struct hk_inline_regs *regs, void *arg)
{
	mih_poll_finish_apply((struct timespec64 *)regs->x[0], regs->x[1],
			      (const char *)arg);
	return 0;
}

static int mih_poll_finish_enter(struct kprobe *probe, struct pt_regs *regs)
{
	mih_poll_finish_apply((struct timespec64 *)mih_regs_arg(regs, 0),
			      mih_regs_arg(regs, 1), probe->symbol_name);
	return 0;
}
NOKPROBE_SYMBOL(mih_poll_finish_enter);

static const struct mih_hook_spec mih_posix_specs[] = {
	MIH_HOOK_RET_SPEC(MIH_SYM_DO_FUTEX, mih_futex_enter, mih_futex_return,
			  sizeof(struct mih_futex_call), 4096, MIH_HOOK_F_NONE),
	MIH_HOOK_RET_SPEC(MIH_SYM_FUTEX_WAIT_QUEUE, mih_futex_queue_enter,
			  mih_futex_queue_return,
			  sizeof(struct mih_futex_queue_call), 4096,
			  MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_REALTIME, mih_posix_repl_realtime,
			   &mih_posix_orig_realtime, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_MONOTONIC, mih_posix_repl_monotonic,
			   &mih_posix_orig_monotonic, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_BOOTTIME, mih_posix_repl_boottime,
			   &mih_posix_orig_boottime, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_MONOTONIC_RAW,
			   mih_posix_repl_monotonic_raw,
			   &mih_posix_orig_monotonic_raw, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_REALTIME_COARSE,
			   mih_posix_repl_realtime_coarse,
			   &mih_posix_orig_realtime_coarse, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_MONOTONIC_COARSE,
			   mih_posix_repl_monotonic_coarse,
			   &mih_posix_orig_monotonic_coarse, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_POSIX_TAI, mih_posix_repl_tai,
			   &mih_posix_orig_tai, mih_posix_enter,
			   mih_posix_return, sizeof(struct mih_posix_call), 64,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_DO_NANOSLEEP, mih_nanosleep_decide,
			    mih_nanosleep_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_DO_EPOLL_WAIT, mih_epoll_decide,
			    mih_epoll_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_DO_SYS_POLL, mih_poll_decide,
			    mih_poll_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_DO_SELECT, mih_poll_decide,
			    mih_poll_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_POLL_SELECT_FINISH, mih_poll_finish_decide,
			    mih_poll_finish_enter, NULL, MIH_HOOK_F_SKIP_PAD),
	MIH_HOOK_REPL_SPEC(MIH_SYM_SYS_GETTIMEOFDAY, mih_timeval_repl_native,
			   &mih_timeval_orig_native, mih_timeval_enter,
			   mih_timeval_return, sizeof(struct mih_timeval_call),
			   128, MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_COMPAT_GETTIMEOFDAY, mih_timeval_repl_compat,
			   &mih_timeval_orig_compat, mih_timeval_enter,
			   mih_timeval_return, sizeof(struct mih_timeval_call),
			   128, MIH_HOOK_F_OPTIONAL),
};

static struct mih_hook_group mih_posix_hooks = MIH_HOOK_GROUP_INIT("posix");

void mih_posix_stop(void)
{
	mih_hook_remove(&mih_posix_hooks);
	hash_init(mih_futex_calls);
}

int mih_posix_start(void)
{
	return mih_hook_install(&mih_posix_hooks, mih_posix_specs,
				ARRAY_SIZE(mih_posix_specs));
}

s64 mih_posix_reads(void)
{
	return atomic64_read(&mih_compat_reads);
}

s64 mih_posix_waits(void)
{
	return atomic64_read(&mih_compat_waits);
}

s64 mih_posix_rejected(void)
{
	return atomic64_read(&mih_posix_rejected_cnt);
}

s64 mih_posix_wait_rejected(void)
{
	return atomic64_read(&mih_wait_rejected_cnt);
}

s64 mih_posix_futex_retimed(void)
{
	return atomic64_read(&mih_futex_retimed_cnt);
}

s64 mih_posix_futex_early(void)
{
	return atomic64_read(&mih_futex_early_cnt);
}

unsigned long mih_posix_missed(void)
{
	return mih_hook_missed(&mih_posix_hooks);
}
