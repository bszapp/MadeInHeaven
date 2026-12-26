// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_CLOCK_H
#define MIH_CLOCK_H

#include <linux/types.h>

struct mih_clock_segment;

struct mih_clock_state {
	s64 anchor_ns;
	s64 offset_ns;
	s64 numerator;
	u64 denominator;
	s64 wallclock_anchor_ns;
	s64 wallclock_offset_ns;
	s64 wallclock_epoch_ns;
	u64 wallclock_generation;
	bool wallclock_real;
	bool active;
	bool recovering;
	u64 generation;
	const struct mih_clock_segment *previous;
};

struct mih_clock_segment {
	struct mih_clock_state state;
};

typedef void (*mih_retime_fn)(void);

int mih_clock_init(s64 initial_offset_ns);
void mih_clock_stop(void);
void mih_clock_set_retime(mih_retime_fn fn);
void mih_clock_lock_control(void);
void mih_clock_unlock_control(void);
void mih_clock_trigger_retime(void);

struct mih_clock_state mih_clock_snapshot(void);
struct mih_clock_state mih_clock_current_state(void);
struct mih_clock_state mih_clock_physical_state(struct mih_clock_state state);
struct mih_clock_state mih_clock_wallclock_state(struct mih_clock_state state);

bool mih_clock_is_wallclock(clockid_t clock);
bool mih_clock_offset(const struct mih_clock_state *state, s64 real_ns, s64 *offset);
struct mih_clock_state mih_clock_at(struct mih_clock_state state, s64 ns);
bool mih_clock_offset_at(struct mih_clock_state state, s64 ns, s64 *offset);
bool mih_clock_wallclock_offset(const struct mih_clock_state *state, s64 ns, s64 *offset);
bool mih_clock_wallclock_offset_at(struct mih_clock_state state, s64 ns, s64 *offset);

bool mih_clock_inverse_delta(const struct mih_clock_state *state, s64 value, s64 *result);
bool mih_clock_inverse_duration(const struct mih_clock_state *state, s64 value, s64 *result);
bool mih_clock_inverse_deadline(const struct mih_clock_state *state, s64 deadline,
				s64 real_now, s64 mono_now, bool virtual_absolute,
				s64 *result);
s64 mih_clock_scale_duration(s64 value, s64 num, u64 den);

int mih_clock_change_rate(s64 numerator, u64 denominator);
int mih_clock_change_wallclock(bool real, bool reset);
void mih_clock_reset_after_handoff(s64 now);

void mih_clock_inc_rejected(void);
void mih_clock_inc_wait_saturated(void);
s64 mih_clock_read_rejected(void);
s64 mih_clock_read_wait_saturated(void);
bool mih_clock_wallclock_notify_pending(void);
void mih_clock_set_wallclock_notify_pending(bool pending);

#endif
