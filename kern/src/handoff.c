// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/alarmtimer.h>
#include <linux/clockchips.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/hash.h>
#include <linux/hrtimer.h>
#include <linux/overflow.h>
#include <linux/posix-timers.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/seqlock.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/timekeeper_internal.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "clock.h"
#include "handoff.h"
#include "layout.h"
#include "sym.h"
#include "timerfd.h"
#include "vdso.h"

#define MIH_NATIVE_PATCH_BITS 16
#define MIH_NATIVE_PATCH_COUNT (1U << MIH_NATIVE_PATCH_BITS)

struct mih_native_patch {
	u64 *address;
	u64 before;
	u64 after;
};

struct mih_native_tx {
	struct mih_native_patch *patch;
	s64 delta;
	unsigned int used;
	unsigned int timers;
	unsigned int alarms;
	unsigned int timerfds;
	bool apply;
};

static int mih_native_ready = -ENODEV;
static int mih_native_result = -EINPROGRESS;
static u64 mih_native_commits;
static s64 mih_native_last_delta;
static unsigned int mih_native_last_points;
static unsigned int mih_native_last_timers;
static unsigned int mih_native_last_alarms;
static unsigned int mih_native_last_timerfds;
static unsigned int mih_native_stage;

static __nocfi noinline void mih_native_publish(void *tk)
{
	void (*update)(void *, unsigned int);

	update = (void *)mih_sym_addr(MIH_SYM_TIMEKEEPING_UPDATE);
	if (update) {
		update(tk, 2U | 4U);
	}
}

int mih_handoff_prepare(void)
{
	if (!mih_layout_handoff_ok()) {
		mih_native_ready = -ELIBBAD;
		return mih_native_ready;
	}
	if (!mih_sym_addr(MIH_SYM_TIMEKEEPING_UPDATE) ||
	    !mih_sym_addr(MIH_SYM_TK_CORE) ||
	    !mih_sym_addr(MIH_SYM_TIMEKEEPER_LOCK) ||
	    !mih_sym_addr(MIH_SYM_PER_CPU_OFFSET) ||
	    !mih_sym_addr(MIH_SYM_HRTIMER_BASES) ||
	    !mih_sym_addr(MIH_SYM_TICK_CPU_SCHED) ||
	    !mih_sym_addr(MIH_SYM_TICK_CPU_DEVICE) ||
	    !mih_sym_addr(MIH_SYM_TICK_BROADCAST_DEV) ||
	    !mih_sym_addr(MIH_SYM_ALARM_BASES) ||
	    !mih_sym_addr(MIH_SYM_TICK_NEXT_PERIOD) ||
	    !mih_sym_addr(MIH_SYM_LAST_JIFFIES_UPD)) {
		mih_native_ready = -ENOENT;
		return mih_native_ready;
	}
	mih_native_ready = 0;
	return 0;
}

static int mih_native_set(struct mih_native_tx *tx, void *address, u64 value)
{
	unsigned int at = hash_long((unsigned long)address, MIH_NATIVE_PATCH_BITS);
	unsigned int count;

	for (count = 0; count < MIH_NATIVE_PATCH_COUNT; count++) {
		struct mih_native_patch *patch = &tx->patch[at];

		if (patch->address == address) {
			return patch->after == value ? 0 : -EUCLEAN;
		}
		if (!patch->address) {
			patch->address = address;
			patch->before = READ_ONCE(*(u64 *)address);
			patch->after = value;
			tx->used++;
			return 0;
		}
		at = (at + 1) & (MIH_NATIVE_PATCH_COUNT - 1);
	}
	return -ENOSPC;
}

static int mih_native_shift(struct mih_native_tx *tx, void *address,
			    s64 delta, bool empty_zero)
{
	s64 value;
	s64 result = 0;

	if (!address) {
		return -ENOENT;
	}
	value = READ_ONCE(*(s64 *)address);
	if (value == KTIME_MAX || (empty_zero && !value)) {
		return 0;
	}
	if (check_add_overflow(value, delta, &result)) {
		return -ERANGE;
	}
	return mih_native_set(tx, address, (u64)result);
}

static bool mih_native_runtime(clockid_t clock)
{
	return clock == CLOCK_MONOTONIC || clock == CLOCK_BOOTTIME;
}

static int mih_native_timer(struct mih_native_tx *tx, void *timer)
{
	void **base_ptr;
	clockid_t *clk_ptr;
	struct timerqueue_node *node;
	s64 *soft_ptr;
	bool queued;
	int err;

	base_ptr = mih_layout_ptr(timer, MIH_F_HR_BASE);
	node = mih_layout_ptr(timer, MIH_F_HR_NODE);
	soft_ptr = mih_layout_ptr(timer, MIH_F_HR_SOFTEXPIRES);
	if (!base_ptr || !node || !soft_ptr) {
		return -ENOENT;
	}
	if (!*base_ptr) {
		return 0;
	}
	clk_ptr = mih_layout_ptr(*base_ptr, MIH_F_HRCLK_CLOCKID);
	if (!clk_ptr || !mih_native_runtime(*clk_ptr)) {
		return 0;
	}
	queued = hrtimer_is_queued((struct hrtimer *)timer);
	err = mih_native_shift(tx, &node->expires, tx->delta, !queued);
	if (!err) {
		err = mih_native_shift(tx, soft_ptr, tx->delta, !queued);
	}
	return err;
}

static int mih_native_collect_task_timers(struct mih_native_tx *tx,
					  struct task_struct *task)
{
	struct signal_struct **sig_ptr;
	struct signal_struct *sig;
	void *real_timer;
	void *posix_head;
	struct k_itimer *posix;
	int err;

	sig_ptr = mih_layout_ptr(task, MIH_F_TASK_SIGNAL);
	if (!sig_ptr || !*sig_ptr) {
		return 0;
	}
	sig = *sig_ptr;
	real_timer = mih_layout_ptr(sig, MIH_F_SIGNAL_REAL_TIMER);
	posix_head = mih_layout_ptr(sig, MIH_F_SIGNAL_POSIX_TIMERS);
	if (!real_timer || !posix_head) {
		return -ENOENT;
	}
	err = mih_native_timer(tx, real_timer);
	if (err) {
		return err;
	}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	hlist_for_each_entry(posix, (struct hlist_head *)posix_head, list) {
#else
	list_for_each_entry(posix, (struct list_head *)posix_head, list) {
#endif
		if (posix->it_clock == CLOCK_REALTIME ||
		    mih_native_runtime(posix->it_clock) ||
		    posix->it_clock == CLOCK_TAI) {
			err = mih_native_timer(tx, &posix->it.real.timer);
			if (err) {
				return err;
			}
		} else if (posix->it_clock == CLOCK_BOOTTIME_ALARM) {
			void *alm = &posix->it.alarm.alarmtimer;
			struct timerqueue_node *anode =
				mih_layout_ptr(alm, MIH_F_ALARM_NODE);
			void *atmr = mih_layout_ptr(alm, MIH_F_ALARM_TIMER);

			if (!anode || !atmr) {
				return -ENOENT;
			}
			err = mih_native_shift(tx, &anode->expires, tx->delta, true);
			if (!err) {
				err = mih_native_timer(tx, atmr);
			}
			if (err) {
				return err;
			}
		}
	}
	return 0;
}

static int mih_native_collect(struct mih_native_tx *tx)
{
	unsigned long *percpu = (void *)mih_sym_addr(MIH_SYM_PER_CPU_OFFSET);
	unsigned long hrtimers = mih_sym_addr(MIH_SYM_HRTIMER_BASES);
	unsigned long tick_scheds = mih_sym_addr(MIH_SYM_TICK_CPU_SCHED);
	unsigned long tick_devs = mih_sym_addr(MIH_SYM_TICK_CPU_DEVICE);
	void *broadcast = (void *)mih_sym_addr(MIH_SYM_TICK_BROADCAST_DEV);
	void *alarms = (void *)mih_sym_addr(MIH_SYM_ALARM_BASES);
	void *next_tick = (void *)mih_sym_addr(MIH_SYM_TICK_NEXT_PERIOD);
	void *last_jiffies = (void *)mih_sym_addr(MIH_SYM_LAST_JIFFIES_UPD);
	unsigned long restart_sleep = mih_sym_addr(MIH_SYM_HRTIMER_RESTART);
	unsigned long restart_cfi = mih_sym_addr(MIH_SYM_HRTIMER_RESTART_CFI);
	const struct file_operations *tfd_fops = mih_timerfd_fops();
	u32 clk_base_sz = mih_layout_struct_size(MIH_S_HRTIMER_CLOCK_BASE);
	u32 alarm_base_sz = mih_layout_struct_size(MIH_S_ALARM_BASE);
	struct task_struct *task;
	struct task_struct *thread;
	struct rb_node *node;
	unsigned int cpu;
	unsigned int i;
	int err;

#define MIH_TRY(expr) do { err = (expr); if (err) { return err; } } while (0)
#define MIH_MOVE(addr, z) MIH_TRY(mih_native_shift(tx, addr, tx->delta, z))

	MIH_MOVE(next_tick, false);
	MIH_MOVE(last_jiffies, false);

	for_each_possible_cpu(cpu) {
		void *base = (void *)(hrtimers + percpu[cpu]);
		void *tick = (void *)(tick_scheds + percpu[cpu]);
		void *device = (void *)(tick_devs + percpu[cpu]);
		unsigned int *base_cpu = mih_layout_ptr(base, MIH_F_HRCB_CPU);
		u8 *clock_bases = mih_layout_ptr(base, MIH_F_HRCB_CLOCK_BASE);
		struct clock_event_device **evt_ptr =
			mih_layout_ptr(device, MIH_F_TICK_DEV_EVTDEV);

		mih_native_stage = 100 + cpu;
		if (!base_cpu || *base_cpu != cpu || !clock_bases) {
			return -ELIBBAD;
		}
		for (i = 0; i < HRTIMER_MAX_CLOCK_BASES; i++) {
			void *clk = clock_bases + i * clk_base_sz;
			void **cb_ptr = mih_layout_ptr(clk, MIH_F_HRCLK_CPU_BASE);
			unsigned int *idx_ptr = mih_layout_ptr(clk, MIH_F_HRCLK_INDEX);
			clockid_t *cid_ptr = mih_layout_ptr(clk, MIH_F_HRCLK_CLOCKID);
			void **run_ptr = mih_layout_ptr(clk, MIH_F_HRCLK_RUNNING);
			struct timerqueue_head *act =
				mih_layout_ptr(clk, MIH_F_HRCLK_ACTIVE);
			ktime_t *off_ptr = mih_layout_ptr(clk, MIH_F_HRCLK_OFFSET);

			mih_native_stage = 1000 + cpu * HRTIMER_MAX_CLOCK_BASES + i;
			if (!cb_ptr || !idx_ptr || !cid_ptr || !run_ptr ||
			    !act || !off_ptr ||
			    *cb_ptr != base || *idx_ptr != i || *run_ptr) {
				return -EBUSY;
			}
			if (*cid_ptr == CLOCK_REALTIME || *cid_ptr == CLOCK_TAI) {
				MIH_TRY(mih_native_shift(tx, off_ptr, -tx->delta, false));
			}
			for (node = rb_first_cached(&act->rb_root); node;
			     node = rb_next(node)) {
				void *timer = (u8 *)node - mih_layout_off(MIH_F_HR_NODE);
				void **tbase = mih_layout_ptr(timer, MIH_F_HR_BASE);

				if (!tbase || *tbase != clk ||
				    !hrtimer_is_queued((struct hrtimer *)timer)) {
					return -EUCLEAN;
				}
				MIH_TRY(mih_native_timer(tx, timer));
				tx->timers++;
			}
		}
		MIH_MOVE(mih_layout_ptr(base, MIH_F_HRCB_EXPIRES_NEXT), true);
		MIH_MOVE(mih_layout_ptr(base, MIH_F_HRCB_SOFTIRQ_EXPIRES), true);
		MIH_TRY(mih_native_timer(tx, mih_layout_ptr(tick, MIH_F_TICK_SCHED_TIMER)));
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_LAST), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_NEXT), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_IDLE_ENTRY), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_IDLE_WAKE), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_IDLE_EXIT), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_TMR_EXP), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_TMR_EXP_BASE), true);
		MIH_MOVE(mih_layout_ptr(tick, MIH_F_TICK_SCHED_IDLE_EXP), true);
		if (evt_ptr && *evt_ptr) {
			MIH_MOVE(mih_layout_ptr(*evt_ptr, MIH_F_CEDEV_NEXT_EVENT), true);
		}
	}

	{
		struct clock_event_device **bc_evt =
			mih_layout_ptr(broadcast, MIH_F_TICK_DEV_EVTDEV);

		if (bc_evt && *bc_evt) {
			MIH_MOVE(mih_layout_ptr(*bc_evt, MIH_F_CEDEV_NEXT_EVENT), true);
		}
	}

	mih_native_stage = 2000;
	{
		void *boottime_alarm = (u8 *)alarms + ALARM_BOOTTIME * alarm_base_sz;
		clockid_t *aclk = mih_layout_ptr(boottime_alarm,
						 MIH_F_ALARM_BASE_CLOCKID);
		struct timerqueue_head *aqueue =
			mih_layout_ptr(boottime_alarm, MIH_F_ALARM_BASE_QUEUE);

		if (!aclk || !aqueue || *aclk != CLOCK_BOOTTIME) {
			return -ELIBBAD;
		}
		for (node = rb_first_cached(&aqueue->rb_root); node;
		     node = rb_next(node)) {
			void *alarm = (u8 *)node - mih_layout_off(MIH_F_ALARM_NODE);
			enum alarmtimer_type *atype =
				mih_layout_ptr(alarm, MIH_F_ALARM_TYPE);
			struct timerqueue_node *anode =
				mih_layout_ptr(alarm, MIH_F_ALARM_NODE);
			void *atmr = mih_layout_ptr(alarm, MIH_F_ALARM_TIMER);

			if (!atype || !anode || !atmr || *atype != ALARM_BOOTTIME) {
				return -EUCLEAN;
			}
			MIH_MOVE(&anode->expires, false);
			MIH_TRY(mih_native_timer(tx, atmr));
			tx->alarms++;
		}
	}

	for_each_process(task) {
		struct files_struct **files_ptr =
			mih_layout_ptr(task, MIH_F_TASK_FILES);
		struct files_struct *files = files_ptr ? *files_ptr : NULL;

		mih_native_stage = 3000;
		MIH_TRY(mih_native_collect_task_timers(tx, task));

		for_each_thread(task, thread) {
			struct restart_block *rb =
				mih_layout_ptr(thread, MIH_F_TASK_RESTART_BLOCK);
			unsigned long restart;

			if (!rb) {
				continue;
			}
			restart = (unsigned long)rb->fn;
			if ((restart == restart_sleep ||
			     (restart_cfi && restart == restart_cfi)) &&
			    mih_native_runtime(rb->nanosleep.clockid)) {
				MIH_MOVE(&rb->nanosleep.expires, true);
			}
		}

		if (files && tfd_fops) {
			struct fdtable **fdt_ptr =
				mih_layout_ptr(files, MIH_F_FILES_FDT);
			struct fdtable *table = fdt_ptr ? *fdt_ptr : NULL;

			if (table) {
				unsigned int *max_ptr =
					mih_layout_ptr(table, MIH_F_FDT_MAX_FDS);
				unsigned long **open_ptr =
					mih_layout_ptr(table, MIH_F_FDT_OPEN_FDS);
				struct file ***fd_ptr =
					mih_layout_ptr(table, MIH_F_FDT_FD);
				unsigned int fd;

				if (!max_ptr || !open_ptr || !fd_ptr) {
					return -ENOENT;
				}
				for_each_set_bit(fd, *open_ptr, *max_ptr) {
					struct file *file = rcu_dereference_raw((*fd_ptr)[fd]);
					void *ctx;
					int *cid_ptr;
					void *t_union;
					ktime_t *moffs_ptr;

					if (!file || file->f_op != tfd_fops) {
						continue;
					}
					ctx = file->private_data;
					cid_ptr = mih_layout_ptr(ctx, MIH_F_TFD_CLOCKID);
					t_union = mih_layout_ptr(ctx, MIH_F_TFD_T);
					moffs_ptr = mih_layout_ptr(ctx, MIH_F_TFD_MOFFS);
					if (!cid_ptr || !t_union || !moffs_ptr) {
						return -ENOENT;
					}
					if (*cid_ptr == CLOCK_REALTIME_ALARM ||
					    *cid_ptr == CLOCK_BOOTTIME_ALARM) {
						if (*cid_ptr == CLOCK_BOOTTIME_ALARM) {
							struct timerqueue_node *anode =
								mih_layout_ptr(t_union, MIH_F_ALARM_NODE);

							MIH_MOVE(&anode->expires, true);
						}
						MIH_TRY(mih_native_timer(tx,
							mih_layout_ptr(t_union, MIH_F_ALARM_TIMER)));
					} else {
						MIH_TRY(mih_native_timer(tx, t_union));
					}
					MIH_TRY(mih_native_shift(tx, moffs_ptr,
								 -tx->delta, true));
					tx->timerfds++;
				}
			}
		}
	}
#undef MIH_MOVE
#undef MIH_TRY
	mih_native_stage = 4000;
	return 0;
}

static int mih_native_commit(void *argument)
{
	struct mih_native_tx *tx = argument;
	void *core = (void *)mih_sym_addr(MIH_SYM_TK_CORE);
	raw_spinlock_t *tlock = (void *)mih_sym_addr(MIH_SYM_TIMEKEEPER_LOCK);
	seqcount_raw_spinlock_t *seq = mih_layout_ptr(core, MIH_F_TK_CORE_SEQ);
	void *tk = mih_vdso_live_tk();
	struct mih_clock_state old = mih_clock_snapshot();
	void *tkr_mono;
	void *tkr_raw;
	struct clocksource **mono_cs;
	u32 *raw_shift;
	u64 *raw_xtime_nsec;
	u64 *raw_sec_ptr;
	ktime_t *offs_real_ptr;
	ktime_t *offs_tai_ptr;
	struct timespec64 *wtm_ptr;
	struct timespec64 wtm;
	struct timespec64 delta;
	unsigned long flags;
	unsigned int i;
	s64 now = ktime_get();
	s64 remainder;
	s64 raw_nsec;
	s64 raw_seconds;
	s32 delta_remainder;
	int err;

	if (!tk) {
		tk = mih_layout_ptr(core, MIH_F_TK_CORE_TK);
	}
	if (!seq || !tk || !tlock) {
		return -ENOENT;
	}
	if (!mih_clock_offset(&old, now, &tx->delta) || tx->delta == S64_MIN ||
	    check_add_overflow(now, tx->delta, &now) || now < 0) {
		return -ERANGE;
	}

	tkr_mono = mih_layout_ptr(tk, MIH_F_TK_TKR_MONO);
	tkr_raw = mih_layout_ptr(tk, MIH_F_TK_TKR_RAW);
	offs_real_ptr = mih_layout_ptr(tk, MIH_F_TK_OFFS_REAL);
	offs_tai_ptr = mih_layout_ptr(tk, MIH_F_TK_OFFS_TAI);
	wtm_ptr = mih_layout_ptr(tk, MIH_F_TK_WTM);
	raw_sec_ptr = mih_layout_ptr(tk, MIH_F_TK_RAW_SEC);
	if (!tkr_mono || !tkr_raw || !offs_real_ptr || !offs_tai_ptr ||
	    !wtm_ptr || !raw_sec_ptr) {
		return -ENOENT;
	}
	mono_cs = mih_layout_ptr(tkr_mono, MIH_F_TKR_CLOCK);
	raw_shift = mih_layout_ptr(tkr_raw, MIH_F_TKR_SHIFT);
	raw_xtime_nsec = mih_layout_ptr(tkr_raw, MIH_F_TKR_XTIME_NSEC);
	if (!mono_cs || !raw_shift || !raw_xtime_nsec) {
		return -ENOENT;
	}

	mih_native_stage = 1;
	if (*raw_shift > 32) {
		return -ELIBBAD;
	}
	mih_native_stage = 2;
	if ((__int128)*offs_real_ptr +
	    (__int128)wtm_ptr->tv_sec * NSEC_PER_SEC + wtm_ptr->tv_nsec != 0) {
		return -ELIBBAD;
	}
	mih_native_stage = 3;
	if (*mono_cs != mih_vdso_shared_clocksource()) {
		return -ELIBBAD;
	}

	err = mih_native_collect(tx);
	if (err) {
		return err;
	}

	delta = ns_to_timespec64(tx->delta);
	wtm = timespec64_add(*wtm_ptr, delta);
	raw_seconds = div_s64_rem(tx->delta, NSEC_PER_SEC, &delta_remainder);
	raw_nsec = (s64)*raw_xtime_nsec +
		   (s64)delta_remainder * (1LL << *raw_shift);
	remainder = (s64)NSEC_PER_SEC << *raw_shift;
	if (raw_nsec < 0) {
		raw_nsec += remainder;
		raw_seconds--;
	} else if (raw_nsec >= remainder) {
		raw_nsec -= remainder;
		raw_seconds++;
	}
	if ((__int128)*raw_sec_ptr + raw_seconds < 0 ||
	    (__int128)*raw_sec_ptr + raw_seconds > KTIME_SEC_MAX) {
		return -ERANGE;
	}
	if (check_sub_overflow(*offs_real_ptr, tx->delta, &remainder)) {
		return -ERANGE;
	}
	if (!tx->apply) {
		return 0;
	}

	raw_spin_lock_irqsave(tlock, flags);
	write_seqcount_begin(seq);
	for (i = 0; i < MIH_NATIVE_PATCH_COUNT; i++) {
		if (tx->patch[i].address) {
			WRITE_ONCE(*tx->patch[i].address, tx->patch[i].after);
		}
	}
	*wtm_ptr = wtm;
	*offs_real_ptr -= tx->delta;
	*offs_tai_ptr -= tx->delta;
	*raw_sec_ptr += raw_seconds;
	*raw_xtime_nsec = (u64)raw_nsec;
	mih_native_publish(tk);
	write_seqcount_end(seq);
	raw_spin_unlock_irqrestore(tlock, flags);

	mih_clock_reset_after_handoff(now);
	mih_timerfd_reset_after_handoff(now);
	return 0;
}

int mih_handoff_run(bool apply)
{
	struct mih_native_tx tx;
	int err;
	int attempt;

	memset(&tx, 0, sizeof(tx));
	tx.apply = apply;

	mih_clock_lock_control();
	err = mih_native_ready;
	if (err) {
		goto done;
	}
	if (apply) {
		err = mih_clock_change_rate(1, 1);
		if (err) {
			goto done;
		}
		err = mih_clock_change_wallclock(true, false);
		if (!err) {
			err = mih_clock_change_wallclock(true, true);
		}
		if (err) {
			goto done;
		}
	}
	tx.patch = vzalloc(array_size(MIH_NATIVE_PATCH_COUNT, sizeof(*tx.patch)));
	if (!tx.patch) {
		err = -ENOMEM;
		goto done;
	}
	for (attempt = 0; attempt < 8; attempt++) {
		memset(tx.patch, 0,
		       array_size(MIH_NATIVE_PATCH_COUNT, sizeof(*tx.patch)));
		tx.used = 0;
		tx.timers = 0;
		tx.alarms = 0;
		tx.timerfds = 0;
		err = stop_machine(mih_native_commit, &tx, NULL);
		if (err != -EBUSY) {
			break;
		}
		usleep_range(1000, 2000);
	}
	mih_native_last_delta = tx.delta;
	mih_native_last_points = tx.used;
	mih_native_last_timers = tx.timers;
	mih_native_last_alarms = tx.alarms;
	mih_native_last_timerfds = tx.timerfds;
	if (!err && apply) {
		mih_native_commits++;
	}
	vfree(tx.patch);
done:
	mih_native_result = err;
	mih_clock_unlock_control();
	pr_info("[madeinheaven] handoff apply=%u result=%d delta=%lld points=%u timers=%u alarms=%u timerfds=%u stage=%u\n",
		apply, err, mih_native_last_delta, mih_native_last_points,
		mih_native_last_timers, mih_native_last_alarms,
		mih_native_last_timerfds, mih_native_stage);
	return err;
}

int mih_handoff(void)
{
	return mih_handoff_run(true);
}

int mih_handoff_status(char *buffer, size_t size)
{
	return scnprintf(buffer, size,
			 "native_handoff_ready=%u\nnative_handoff_result=%d\n"
			 "native_handoff_commits=%llu\nnative_handoff_delta_ns=%lld\n"
			 "native_handoff_points=%u\nnative_handoff_timers=%u\n"
			 "native_handoff_alarms=%u\nnative_handoff_timerfds=%u\n"
			 "native_handoff_stage=%u\n",
			 !mih_native_ready, mih_native_result,
			 mih_native_commits, mih_native_last_delta,
			 mih_native_last_points, mih_native_last_timers,
			 mih_native_last_alarms, mih_native_last_timerfds,
			 mih_native_stage);
}
