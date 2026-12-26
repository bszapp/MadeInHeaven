// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/time.h>
#include <linux/workqueue.h>

#include "clock.h"
#include "display.h"
#include "exempt.h"
#include "math.h"

static DEFINE_RAW_SPINLOCK(mih_clock_lock);
static DEFINE_MUTEX(mih_clock_control);
static seqcount_t mih_clock_seq = SEQCNT_ZERO(mih_clock_seq);

static struct mih_clock_state mih_clock_state = {
	.numerator = 1,
	.denominator = 1,
	.wallclock_real = true,
};

static bool mih_clock_running;
static bool mih_wallclock_notify_pending = true;
static mih_retime_fn mih_retime_cb;

static atomic64_t mih_clock_rejected = ATOMIC64_INIT(0);
static atomic64_t mih_wait_saturated = ATOMIC64_INIT(0);

static void mih_clock_recover_work(struct work_struct *work);
static DECLARE_DELAYED_WORK(mih_clock_work, mih_clock_recover_work);

static void mih_clock_recover_work(struct work_struct *work)
{
	struct mih_clock_state state;
	bool again;

	(void)work;
	mutex_lock(&mih_clock_control);
	state = mih_clock_snapshot();
	if (mih_retime_cb) {
		mih_retime_cb();
	}
	again = state.active || state.wallclock_real ||
		READ_ONCE(mih_wallclock_notify_pending);
	if (again && READ_ONCE(mih_clock_running)) {
		mod_delayed_work(system_wq, &mih_clock_work,
				 msecs_to_jiffies(state.active ? 10 : 1000));
	}
	mutex_unlock(&mih_clock_control);
}

int mih_clock_init(s64 initial_offset_ns)
{
	s64 now = ktime_get();
	s64 mapped = 0;

	if (check_add_overflow(now, initial_offset_ns, &mapped) || mapped < 0) {
		return -ERANGE;
	}
	mih_clock_state.anchor_ns = now;
	mih_clock_state.wallclock_anchor_ns = now;
	mih_clock_state.wallclock_epoch_ns = now;
	mih_clock_state.offset_ns = initial_offset_ns;
	mih_clock_state.numerator = 1;
	mih_clock_state.denominator = 1;
	mih_clock_state.wallclock_offset_ns = 0;
	mih_clock_state.wallclock_real = true;
	mih_clock_state.active = initial_offset_ns != 0;
	mih_clock_state.recovering = false;
	mih_clock_state.generation = 0;
	mih_clock_state.wallclock_generation = 0;
	mih_clock_state.previous = NULL;
	WRITE_ONCE(mih_wallclock_notify_pending, true);
	WRITE_ONCE(mih_clock_running, true);
	mod_delayed_work(system_wq, &mih_clock_work, msecs_to_jiffies(1000));
	return 0;
}

void mih_clock_stop(void)
{
	WRITE_ONCE(mih_clock_running, false);
	cancel_delayed_work_sync(&mih_clock_work);
	while (mih_clock_state.previous) {
		const struct mih_clock_segment *seg = mih_clock_state.previous;

		mih_clock_state.previous = seg->state.previous;
		kfree(seg);
	}
}

void mih_clock_set_retime(mih_retime_fn fn)
{
	mih_retime_cb = fn;
}

void mih_clock_lock_control(void)
{
	mutex_lock(&mih_clock_control);
}

void mih_clock_unlock_control(void)
{
	mutex_unlock(&mih_clock_control);
}

void mih_clock_trigger_retime(void)
{
	if (mih_retime_cb) {
		mih_retime_cb();
	}
}

struct mih_clock_state mih_clock_snapshot(void)
{
	struct mih_clock_state state;
	unsigned int seq;

	do {
		seq = read_seqcount_begin(&mih_clock_seq);
		state = mih_clock_state;
	} while (read_seqcount_retry(&mih_clock_seq, seq));
	return state;
}

struct mih_clock_state mih_clock_physical_state(struct mih_clock_state state)
{
	state.numerator = 1;
	state.denominator = 1;
	state.offset_ns = 0;
	state.wallclock_offset_ns = 0;
	state.wallclock_real = true;
	state.active = false;
	state.recovering = false;
	state.previous = NULL;
	return state;
}

struct mih_clock_state mih_clock_current_state(void)
{
	struct mih_clock_state state = mih_clock_snapshot();

	if (mih_exempt_physical_current()) {
		state = mih_clock_physical_state(state);
		mih_display_inc_native_call();
	}
	return state;
}

struct mih_clock_state mih_clock_wallclock_state(struct mih_clock_state state)
{
	state.generation = state.wallclock_generation;
	state.anchor_ns = state.wallclock_anchor_ns;
	state.offset_ns = state.wallclock_offset_ns;
	if (state.wallclock_real) {
		state.numerator = 1;
		state.denominator = 1;
	}
	state.active = !mih_rate_is_one(state.numerator, state.denominator) ||
		       state.offset_ns != 0;
	state.previous = NULL;
	return state;
}

bool mih_clock_is_wallclock(clockid_t clock)
{
	return clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE ||
	       clock == CLOCK_REALTIME_ALARM || clock == CLOCK_TAI;
}

bool mih_clock_offset(const struct mih_clock_state *state, s64 real_ns, s64 *offset)
{
	s64 elapsed;
	s64 scaled;
	__int128 mapped_offset;

	if (!state || !offset) {
		return false;
	}
	if (check_sub_overflow(real_ns, state->anchor_ns, &elapsed) ||
	    !mih_forward_delta(elapsed, state->numerator, state->denominator,
			       &scaled)) {
		return false;
	}
	mapped_offset = (__int128)state->offset_ns + scaled - elapsed;
	if (mapped_offset < S64_MIN || mapped_offset > S64_MAX) {
		return false;
	}
	*offset = (s64)mapped_offset;
	return true;
}

struct mih_clock_state mih_clock_at(struct mih_clock_state state, s64 ns)
{
	while (ns < state.anchor_ns && state.previous) {
		state = state.previous->state;
	}
	return state;
}

bool mih_clock_offset_at(struct mih_clock_state state, s64 ns, s64 *offset)
{
	state = mih_clock_at(state, ns);
	return mih_clock_offset(&state, ns, offset);
}

bool mih_clock_wallclock_offset(const struct mih_clock_state *state, s64 ns, s64 *offset)
{
	struct mih_clock_state calendar;

	if (!state || !offset) {
		return false;
	}
	calendar = mih_clock_wallclock_state(*state);
	return mih_clock_offset(&calendar, ns, offset);
}

bool mih_clock_wallclock_offset_at(struct mih_clock_state state, s64 ns, s64 *offset)
{
	if (!offset) {
		return false;
	}
	if (ns < state.wallclock_epoch_ns) {
		*offset = 0;
		return true;
	}
	while (ns < state.wallclock_anchor_ns && state.previous) {
		state = state.previous->state;
	}
	return mih_clock_wallclock_offset(&state, ns, offset);
}

bool mih_clock_inverse_delta(const struct mih_clock_state *state, s64 value, s64 *result)
{
	if (!state || !result) {
		return false;
	}
	if (!state->numerator) {
		*result = value > 0 ? KTIME_MAX : 0;
		return true;
	}
	if (!mih_signed_scale(value, state->denominator,
			      mih_magnitude(state->numerator),
			      state->numerator < 0, result)) {
		*result = ((value < 0) != (state->numerator < 0)) ?
			  -KTIME_MAX : KTIME_MAX;
		atomic64_inc(&mih_wait_saturated);
	}
	return true;
}

bool mih_clock_inverse_duration(const struct mih_clock_state *state, s64 value, s64 *result)
{
	if (!state || !result) {
		return false;
	}
	if (value <= 0) {
		*result = 0;
		return true;
	}
	mih_clock_inverse_delta(state, value, result);
	if (*result < 0) {
		*result = 0;
	}
	return true;
}

bool mih_clock_inverse_deadline(const struct mih_clock_state *state, s64 deadline,
				s64 real_now, s64 mono_now, bool virtual_absolute,
				s64 *result)
{
	s64 offset = 0;
	s64 now;
	s64 remaining;

	if (!state || !result) {
		return false;
	}
	if (virtual_absolute && !mih_clock_offset(state, mono_now, &offset)) {
		return false;
	}
	if (check_add_overflow(real_now, offset, &now) ||
	    check_sub_overflow(deadline, now, &remaining) ||
	    !mih_clock_inverse_delta(state, remaining, &remaining)) {
		return false;
	}
	if (remaining < 0) {
		remaining = 0;
	}
	if (check_add_overflow(real_now, remaining, result)) {
		*result = KTIME_MAX;
		atomic64_inc(&mih_wait_saturated);
	}
	return true;
}

s64 mih_clock_scale_duration(s64 value, s64 num, u64 den)
{
	s64 result = 0;

	if (!mih_forward_delta(value, num, den, &result)) {
		result = ((value < 0) != (num < 0)) ? -KTIME_MAX : KTIME_MAX;
		atomic64_inc(&mih_wait_saturated);
	}
	return result;
}

int mih_clock_change_rate(s64 numerator, u64 denominator)
{
	unsigned long flags;
	s64 now;
	s64 offset = 0;
	s64 calendar_offset = 0;
	struct mih_clock_state old;
	struct mih_clock_segment *segment;

	if (numerator < 0 || !denominator) {
		return -EINVAL;
	}
	segment = kmalloc(sizeof(*segment), GFP_KERNEL);
	if (!segment) {
		return -ENOMEM;
	}
	raw_spin_lock_irqsave(&mih_clock_lock, flags);
	write_seqcount_begin(&mih_clock_seq);
	now = ktime_get();
	old = mih_clock_state;
	if (!mih_clock_offset(&old, now, &offset) ||
	    !mih_clock_wallclock_offset(&old, now, &calendar_offset)) {
		write_seqcount_end(&mih_clock_seq);
		raw_spin_unlock_irqrestore(&mih_clock_lock, flags);
		kfree(segment);
		return -ERANGE;
	}
	segment->state = old;
	mih_clock_state.offset_ns = offset;
	mih_clock_state.anchor_ns = now;
	mih_clock_state.numerator = numerator;
	mih_clock_state.denominator = denominator;
	mih_clock_state.wallclock_anchor_ns = now;
	mih_clock_state.wallclock_offset_ns = calendar_offset;
	mih_clock_state.wallclock_generation++;
	mih_clock_state.active = !mih_rate_is_one(numerator, denominator) ||
				 offset != 0;
	mih_clock_state.recovering = false;
	mih_clock_state.generation++;
	mih_clock_state.previous = segment;
	write_seqcount_end(&mih_clock_seq);
	raw_spin_unlock_irqrestore(&mih_clock_lock, flags);

	if (old.wallclock_real &&
	    (old.numerator != numerator || old.denominator != denominator)) {
		WRITE_ONCE(mih_wallclock_notify_pending, true);
	}
	if (mih_retime_cb) {
		mih_retime_cb();
	}
	if ((!mih_rate_is_one(numerator, denominator) || offset) &&
	    READ_ONCE(mih_clock_running)) {
		mod_delayed_work(system_wq, &mih_clock_work, msecs_to_jiffies(10));
	}
	return 0;
}

int mih_clock_change_wallclock(bool real, bool reset)
{
	unsigned long flags;
	s64 now;
	s64 offset = 0;
	struct mih_clock_segment *segment;

	segment = kmalloc(sizeof(*segment), GFP_KERNEL);
	if (!segment) {
		return -ENOMEM;
	}
	raw_spin_lock_irqsave(&mih_clock_lock, flags);
	if (!reset && mih_clock_state.wallclock_real == real) {
		raw_spin_unlock_irqrestore(&mih_clock_lock, flags);
		kfree(segment);
		return 0;
	}
	write_seqcount_begin(&mih_clock_seq);
	now = ktime_get();
	if (!reset && !mih_clock_wallclock_offset(&mih_clock_state, now, &offset)) {
		write_seqcount_end(&mih_clock_seq);
		raw_spin_unlock_irqrestore(&mih_clock_lock, flags);
		kfree(segment);
		return -ERANGE;
	}
	segment->state = mih_clock_state;
	mih_clock_state.wallclock_anchor_ns = now;
	mih_clock_state.wallclock_offset_ns = offset;
	if (reset) {
		mih_clock_state.wallclock_epoch_ns = now;
	} else {
		mih_clock_state.wallclock_real = real;
	}
	mih_clock_state.wallclock_generation++;
	mih_clock_state.previous = segment;
	write_seqcount_end(&mih_clock_seq);
	raw_spin_unlock_irqrestore(&mih_clock_lock, flags);

	WRITE_ONCE(mih_wallclock_notify_pending, true);
	if (mih_retime_cb) {
		mih_retime_cb();
	}
	if (READ_ONCE(mih_clock_running)) {
		mod_delayed_work(system_wq, &mih_clock_work, msecs_to_jiffies(10));
	}
	return 0;
}

void mih_clock_reset_after_handoff(s64 now)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&mih_clock_lock, flags);
	write_seqcount_begin(&mih_clock_seq);
	mih_clock_state.anchor_ns = now;
	mih_clock_state.offset_ns = 0;
	mih_clock_state.active = false;
	mih_clock_state.wallclock_anchor_ns = now;
	mih_clock_state.wallclock_offset_ns = 0;
	mih_clock_state.wallclock_epoch_ns = now;
	mih_clock_state.generation++;
	mih_clock_state.wallclock_generation++;
	write_seqcount_end(&mih_clock_seq);
	raw_spin_unlock_irqrestore(&mih_clock_lock, flags);
}

void mih_clock_inc_rejected(void)
{
	atomic64_inc(&mih_clock_rejected);
}

void mih_clock_inc_wait_saturated(void)
{
	atomic64_inc(&mih_wait_saturated);
}

s64 mih_clock_read_rejected(void)
{
	return atomic64_read(&mih_clock_rejected);
}

s64 mih_clock_read_wait_saturated(void)
{
	return atomic64_read(&mih_wait_saturated);
}

bool mih_clock_wallclock_notify_pending(void)
{
	return READ_ONCE(mih_wallclock_notify_pending);
}

void mih_clock_set_wallclock_notify_pending(bool pending)
{
	WRITE_ONCE(mih_wallclock_notify_pending, pending);
}
