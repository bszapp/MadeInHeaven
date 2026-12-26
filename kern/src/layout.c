// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/alarmtimer.h>
#include <linux/bitops.h>
#include <linux/clockchips.h>
#include <linux/clocksource.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/posix-timers.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seqlock.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeper_internal.h>
#include <linux/timerfd.h>
#include <linux/wait.h>
#include <net/af_unix.h>
#include <net/sock.h>

#include "anchor.h"
#include "layout.h"
#include "sym.h"
#include "type_info.h"

#define MIH_TI_KINDS (BIT(4) | BIT(5))

struct mih_field_desc {
	const char *type;
	const char *alt_type;
	const char *member;
	const char *alt_member;
};

struct mih_field_state {
	u32 off;
	u32 size;
	bool valid;
};

struct mih_struct_desc {
	const char *type;
	const char *alt_type;
};

struct mih_struct_state {
	u32 size;
	bool valid;
};

struct mih_fallback_tfd {
	union {
		struct hrtimer tmr;
		struct alarm alarm;
	} t;
	ktime_t tintv;
	ktime_t moffs;
	wait_queue_head_t wqh;
	u64 ticks;
	int clockid;
	unsigned short expired;
	unsigned short settime_flags;
	struct rcu_head rcu;
	struct list_head clist;
	spinlock_t cancel_lock;
	bool might_cancel;
};

struct mih_fallback_tick_sched {
	struct hrtimer sched_timer;
	unsigned long check_clocks;
	int nohz_mode;
	unsigned int flags;
	ktime_t last_tick;
	ktime_t next_tick;
	unsigned long idle_jiffies;
	unsigned long idle_calls;
	unsigned long idle_sleeps;
	ktime_t idle_entrytime;
	ktime_t idle_waketime;
	ktime_t idle_exittime;
	ktime_t idle_sleeptime;
	ktime_t iowait_sleeptime;
	unsigned long last_jiffies;
	u64 timer_expires;
	u64 timer_expires_base;
	u64 next_timer;
	ktime_t idle_expires;
	atomic_t tick_dep_mask;
	unsigned long last_tick_jiffies;
	unsigned int stalled_jiffies;
};

struct mih_fallback_tick_dev {
	struct clock_event_device *evtdev;
	int mode;
};

struct mih_fallback_alarm_base {
	spinlock_t lock;
	struct timerqueue_head timerqueue;
	ktime_t (*get_ktime)(void);
	void (*get_timespec)(struct timespec64 *tp);
	clockid_t base_clockid;
};

struct mih_fallback_tk_core {
	seqcount_raw_spinlock_t seq;
	struct timekeeper timekeeper;
};

static const struct mih_field_desc mih_field_table[MIH_F_COUNT] = {
	[MIH_F_TASK_FILES] = { "task_struct", NULL, "files", NULL },
	[MIH_F_TASK_SIGNAL] = { "task_struct", NULL, "signal", NULL },
	[MIH_F_TASK_RESTART_BLOCK] = { "task_struct", NULL, "restart_block", NULL },
	[MIH_F_TASK_MM] = { "task_struct", NULL, "mm", NULL },
	[MIH_F_MM_PGD] = { "mm_struct", NULL, "pgd", NULL },
	[MIH_F_FILES_FDT] = { "files_struct", NULL, "fdt", NULL },
	[MIH_F_FDT_MAX_FDS] = { "fdtable", NULL, "max_fds", NULL },
	[MIH_F_FDT_OPEN_FDS] = { "fdtable", NULL, "open_fds", NULL },
	[MIH_F_FDT_FD] = { "fdtable", NULL, "fd", NULL },
	[MIH_F_SIGNAL_REAL_TIMER] = { "signal_struct", NULL, "real_timer", NULL },
	[MIH_F_SIGNAL_POSIX_TIMERS] = { "signal_struct", NULL, "posix_timers", NULL },
	[MIH_F_TFD_T] = { "timerfd_ctx", NULL, "t", NULL },
	[MIH_F_TFD_TINTV] = { "timerfd_ctx", NULL, "tintv", NULL },
	[MIH_F_TFD_MOFFS] = { "timerfd_ctx", NULL, "moffs", NULL },
	[MIH_F_TFD_WQH] = { "timerfd_ctx", NULL, "wqh", NULL },
	[MIH_F_TFD_TICKS] = { "timerfd_ctx", NULL, "ticks", NULL },
	[MIH_F_TFD_CLOCKID] = { "timerfd_ctx", NULL, "clockid", NULL },
	[MIH_F_TFD_EXPIRED] = { "timerfd_ctx", NULL, "expired", NULL },
	[MIH_F_TFD_SETTIME_FLAGS] = { "timerfd_ctx", NULL, "settime_flags", NULL },
	[MIH_F_TFD_MIGHT_CANCEL] = { "timerfd_ctx", NULL, "might_cancel", NULL },
	[MIH_F_TK_TKR_MONO] = { "timekeeper", NULL, "tkr_mono", NULL },
	[MIH_F_TK_TKR_RAW] = { "timekeeper", NULL, "tkr_raw", NULL },
	[MIH_F_TK_OFFS_REAL] = { "timekeeper", NULL, "offs_real", NULL },
	[MIH_F_TK_OFFS_BOOT] = { "timekeeper", NULL, "offs_boot", NULL },
	[MIH_F_TK_OFFS_TAI] = { "timekeeper", NULL, "offs_tai", NULL },
	[MIH_F_TK_WTM] = { "timekeeper", NULL, "wall_to_monotonic", NULL },
	[MIH_F_TK_RAW_SEC] = { "timekeeper", NULL, "raw_sec", NULL },
	[MIH_F_TKR_CLOCK] = { "tk_read_base", NULL, "clock", NULL },
	[MIH_F_TKR_XTIME_NSEC] = { "tk_read_base", NULL, "xtime_nsec", NULL },
	[MIH_F_TKR_SHIFT] = { "tk_read_base", NULL, "shift", NULL },
	[MIH_F_CS_VDSO_MODE] = { "clocksource", NULL, "vdso_clock_mode", NULL },
	[MIH_F_TK_CORE_SEQ] = { "tk_data", "tk_core", "seq", NULL },
	[MIH_F_TK_CORE_TK] = { "tk_data", "tk_core", "timekeeper", NULL },
	[MIH_F_HRCB_CPU] = { "hrtimer_cpu_base", NULL, "cpu", NULL },
	[MIH_F_HRCB_CLOCK_BASE] = { "hrtimer_cpu_base", NULL, "clock_base", NULL },
	[MIH_F_HRCB_EXPIRES_NEXT] = { "hrtimer_cpu_base", NULL, "expires_next", NULL },
	[MIH_F_HRCB_SOFTIRQ_EXPIRES] = { "hrtimer_cpu_base", NULL, "softirq_expires_next", NULL },
	[MIH_F_HRCLK_CPU_BASE] = { "hrtimer_clock_base", NULL, "cpu_base", NULL },
	[MIH_F_HRCLK_INDEX] = { "hrtimer_clock_base", NULL, "index", NULL },
	[MIH_F_HRCLK_CLOCKID] = { "hrtimer_clock_base", NULL, "clockid", NULL },
	[MIH_F_HRCLK_RUNNING] = { "hrtimer_clock_base", NULL, "running", NULL },
	[MIH_F_HRCLK_ACTIVE] = { "hrtimer_clock_base", NULL, "active", NULL },
	[MIH_F_HRCLK_OFFSET] = { "hrtimer_clock_base", NULL, "offset", NULL },
	[MIH_F_HR_NODE] = { "hrtimer", NULL, "node", NULL },
	[MIH_F_HR_SOFTEXPIRES] = { "hrtimer", NULL, "_softexpires", NULL },
	[MIH_F_HR_BASE] = { "hrtimer", NULL, "base", NULL },
	[MIH_F_ALARM_BASE_LOCK] = { "alarm_base", NULL, "lock", NULL },
	[MIH_F_ALARM_BASE_QUEUE] = { "alarm_base", NULL, "timerqueue", "queue" },
	[MIH_F_ALARM_BASE_CLOCKID] = { "alarm_base", NULL, "base_clockid", "clock" },
	[MIH_F_ALARM_NODE] = { "alarm", NULL, "node", NULL },
	[MIH_F_ALARM_TIMER] = { "alarm", NULL, "timer", NULL },
	[MIH_F_ALARM_TYPE] = { "alarm", NULL, "type", NULL },
	[MIH_F_TICK_SCHED_TIMER] = { "tick_sched", NULL, "sched_timer", "timer" },
	[MIH_F_TICK_SCHED_LAST] = { "tick_sched", NULL, "last_tick", NULL },
	[MIH_F_TICK_SCHED_NEXT] = { "tick_sched", NULL, "next_tick", NULL },
	[MIH_F_TICK_SCHED_IDLE_ENTRY] = { "tick_sched", NULL, "idle_entrytime", NULL },
	[MIH_F_TICK_SCHED_IDLE_WAKE] = { "tick_sched", NULL, "idle_waketime", NULL },
	[MIH_F_TICK_SCHED_IDLE_EXIT] = { "tick_sched", NULL, "idle_exittime", NULL },
	[MIH_F_TICK_SCHED_TMR_EXP] = { "tick_sched", NULL, "timer_expires", NULL },
	[MIH_F_TICK_SCHED_TMR_EXP_BASE] = { "tick_sched", NULL, "timer_expires_base", NULL },
	[MIH_F_TICK_SCHED_IDLE_EXP] = { "tick_sched", NULL, "idle_expires", NULL },
	[MIH_F_TICK_DEV_EVTDEV] = { "tick_device", NULL, "evtdev", "device" },
	[MIH_F_CEDEV_NEXT_EVENT] = { "clock_event_device", NULL, "next_event", NULL },
	[MIH_F_SOCK_SK_FAMILY] = { "sock", "__sk_common", "skc_family", "sk_family" },
	[MIH_F_SOCK_SK_PEER_PID] = { "sock", NULL, "sk_peer_pid", NULL },
	[MIH_F_UNIX_PEER] = { "unix_sock", NULL, "peer", NULL },
	[MIH_F_UNIX_ADDR] = { "unix_sock", NULL, "addr", NULL },
	[MIH_F_UADDR_LEN] = { "unix_address", NULL, "len", NULL },
	[MIH_F_UADDR_NAME] = { "unix_address", NULL, "name", NULL },
	[MIH_F_FILE_F_OP] = { "file", NULL, "f_op", NULL },
	[MIH_F_FILE_PRIVATE_DATA] = { "file", NULL, "private_data", NULL },
	[MIH_F_FILE_F_PATH] = { "file", NULL, "f_path", NULL },
};

static const struct mih_struct_desc mih_struct_table[MIH_S_COUNT] = {
	[MIH_S_TIMERFD_CTX] = { "timerfd_ctx", NULL },
	[MIH_S_HRTIMER_CPU_BASE] = { "hrtimer_cpu_base", NULL },
	[MIH_S_HRTIMER_CLOCK_BASE] = { "hrtimer_clock_base", NULL },
	[MIH_S_ALARM_BASE] = { "alarm_base", NULL },
	[MIH_S_TICK_SCHED] = { "tick_sched", NULL },
	[MIH_S_TICK_DEVICE] = { "tick_device", NULL },
	[MIH_S_TK_CORE] = { "tk_data", NULL },
	[MIH_S_TIMEKEEPER] = { "timekeeper", NULL },
};

static struct mih_field_state mih_fields[MIH_F_COUNT];
static struct mih_struct_state mih_structs[MIH_S_COUNT];
static bool mih_layout_initialized;
static bool mih_layout_btf;

static void mih_set_field(enum mih_field_id id, u32 off, u32 size)
{
	mih_fields[id].off = off;
	mih_fields[id].size = size;
	mih_fields[id].valid = true;
}

static void mih_set_struct(enum mih_struct_id id, u32 size)
{
	mih_structs[id].size = size;
	mih_structs[id].valid = true;
}

static void mih_resolve_btf(void)
{
	struct ti_ctx *base = ti_base();
	unsigned int i;
	u32 tid;
	u32 bit_off;
	u32 bit_sz;

	for (i = 0; i < MIH_S_COUNT; i++) {
		const struct mih_struct_desc *sd = &mih_struct_table[i];
		u32 sz;

		tid = 0;
		if (ti_type_by_name(base, sd->type, MIH_TI_KINDS, &tid)) {
			if (!sd->alt_type ||
			    ti_type_by_name(base, sd->alt_type, MIH_TI_KINDS, &tid)) {
				continue;
			}
		}
		sz = ti_type_size(base, tid);
		if (sz) {
			mih_set_struct(i, sz);
		}
	}

	for (i = 0; i < MIH_F_COUNT; i++) {
		const struct mih_field_desc *fd = &mih_field_table[i];
		int err;

		tid = 0;
		if (ti_type_by_name(base, fd->type, MIH_TI_KINDS, &tid)) {
			if (!fd->alt_type ||
			    ti_type_by_name(base, fd->alt_type, MIH_TI_KINDS, &tid)) {
				continue;
			}
		}
		bit_off = 0;
		bit_sz = 0;
		err = ti_member_off(base, tid, fd->member, &bit_off, &bit_sz);
		if (err && fd->alt_member) {
			err = ti_member_off(base, tid, fd->alt_member,
					    &bit_off, &bit_sz);
		}
		if (err || (bit_off & 7U)) {
			continue;
		}
		mih_set_field(i, bit_off / 8U, (bit_sz + 7U) / 8U);
	}

	/* Before 6.18 tk_core is an anonymous struct inside timekeeping.c */
	if (!mih_fields[MIH_F_TK_CORE_TK].valid &&
	    !ti_type_by_name(base, "seqcount_raw_spinlock", MIH_TI_KINDS, &tid)) {
		u32 seq_sz = ti_type_size(base, tid);

		if (seq_sz) {
			mih_set_field(MIH_F_TK_CORE_SEQ, 0, seq_sz);
			mih_set_field(MIH_F_TK_CORE_TK, ALIGN(seq_sz, 8U),
				      mih_structs[MIH_S_TIMEKEEPER].size);
		}
	}
}

static bool mih_verify_sym_size(const char *name, size_t expected)
{
	unsigned long actual = 0;

	if (mih_sym_size(name, &actual)) {
		return false;
	}
	return actual == expected;
}

static void mih_resolve_fallback(void)
{
	struct ti_boot_args args;
	struct ti_task_offs offs;
	struct ti_member_desc mm_m[2];
	u32 mn = 0;

	memset(&args, 0, sizeof(args));
	memset(&offs, 0, sizeof(offs));
	args.pid = current->pid;
	args.tgid = current->tgid;
	memcpy((char *)args.comm, current->comm, sizeof(args.comm));
	if (!ti_bootstrap_task(&args, &offs)) {
		if (offs.off_mm) {
			mih_set_field(MIH_F_TASK_MM, offs.off_mm,
				      sizeof(struct mm_struct *));
		}
		if (offs.mm_pgd) {
			mih_set_field(MIH_F_MM_PGD, offs.mm_pgd, sizeof(pgd_t *));
			mm_m[mn++] = (struct ti_member_desc){
				"pgd", offs.mm_pgd * 8U, 64
			};
		}
		if (offs.mm_arg_start) {
			mm_m[mn++] = (struct ti_member_desc){
				"arg_start", offs.mm_arg_start * 8U, 64
			};
		}
		if (mn) {
			ti_reg_struct("mm_struct", 0, mm_m, mn);
		}
	}

	mih_set_field(MIH_F_TASK_FILES, offsetof(struct task_struct, files),
		      sizeof(struct files_struct *));
	mih_set_field(MIH_F_TASK_SIGNAL, offsetof(struct task_struct, signal),
		      sizeof(struct signal_struct *));
	mih_set_field(MIH_F_TASK_RESTART_BLOCK,
		      offsetof(struct task_struct, restart_block),
		      sizeof(struct restart_block));
	mih_set_field(MIH_F_FILES_FDT, offsetof(struct files_struct, fdt),
		      sizeof(struct fdtable *));
	mih_set_field(MIH_F_FDT_MAX_FDS, offsetof(struct fdtable, max_fds),
		      sizeof(unsigned int));
	mih_set_field(MIH_F_FDT_OPEN_FDS, offsetof(struct fdtable, open_fds),
		      sizeof(unsigned long *));
	mih_set_field(MIH_F_FDT_FD, offsetof(struct fdtable, fd),
		      sizeof(struct file **));
	mih_set_field(MIH_F_SIGNAL_REAL_TIMER,
		      offsetof(struct signal_struct, real_timer),
		      sizeof(struct hrtimer));
	mih_set_field(MIH_F_SIGNAL_POSIX_TIMERS,
		      offsetof(struct signal_struct, posix_timers),
		      sizeof(struct list_head));

	mih_set_field(MIH_F_TK_TKR_MONO, offsetof(struct timekeeper, tkr_mono),
		      sizeof(struct tk_read_base));
	mih_set_field(MIH_F_TK_TKR_RAW, offsetof(struct timekeeper, tkr_raw),
		      sizeof(struct tk_read_base));
	mih_set_field(MIH_F_TK_OFFS_REAL, offsetof(struct timekeeper, offs_real),
		      sizeof(ktime_t));
	mih_set_field(MIH_F_TK_OFFS_BOOT, offsetof(struct timekeeper, offs_boot),
		      sizeof(ktime_t));
	mih_set_field(MIH_F_TK_OFFS_TAI, offsetof(struct timekeeper, offs_tai),
		      sizeof(ktime_t));
	mih_set_field(MIH_F_TK_WTM, offsetof(struct timekeeper, wall_to_monotonic),
		      sizeof(struct timespec64));
	mih_set_field(MIH_F_TK_RAW_SEC, offsetof(struct timekeeper, raw_sec),
		      sizeof(u64));
	mih_set_field(MIH_F_TKR_CLOCK, offsetof(struct tk_read_base, clock),
		      sizeof(struct clocksource *));
	mih_set_field(MIH_F_TKR_XTIME_NSEC,
		      offsetof(struct tk_read_base, xtime_nsec), sizeof(u64));
	mih_set_field(MIH_F_TKR_SHIFT, offsetof(struct tk_read_base, shift),
		      sizeof(u32));
	mih_set_field(MIH_F_CS_VDSO_MODE,
		      offsetof(struct clocksource, vdso_clock_mode),
		      sizeof(enum vdso_clock_mode));
	mih_set_struct(MIH_S_TIMEKEEPER, sizeof(struct timekeeper));

	mih_set_field(MIH_F_SOCK_SK_FAMILY,
		      offsetof(struct sock, __sk_common.skc_family),
		      sizeof(unsigned short));
	mih_set_field(MIH_F_SOCK_SK_PEER_PID, offsetof(struct sock, sk_peer_pid),
		      sizeof(struct pid *));
	mih_set_field(MIH_F_UNIX_PEER, offsetof(struct unix_sock, peer),
		      sizeof(struct sock *));
	mih_set_field(MIH_F_UNIX_ADDR, offsetof(struct unix_sock, addr),
		      sizeof(struct unix_address *));
	mih_set_field(MIH_F_UADDR_LEN, offsetof(struct unix_address, len),
		      sizeof(int));
	mih_set_field(MIH_F_UADDR_NAME, offsetof(struct unix_address, name),
		      sizeof(struct sockaddr_un));
	mih_set_field(MIH_F_FILE_F_OP, offsetof(struct file, f_op),
		      sizeof(const struct file_operations *));
	mih_set_field(MIH_F_FILE_PRIVATE_DATA,
		      offsetof(struct file, private_data), sizeof(void *));
	mih_set_field(MIH_F_FILE_F_PATH, offsetof(struct file, f_path),
		      sizeof(struct path));

	mih_set_field(MIH_F_TFD_T, offsetof(struct mih_fallback_tfd, t),
		      sizeof(struct alarm));
	mih_set_field(MIH_F_TFD_TINTV, offsetof(struct mih_fallback_tfd, tintv),
		      sizeof(ktime_t));
	mih_set_field(MIH_F_TFD_MOFFS, offsetof(struct mih_fallback_tfd, moffs),
		      sizeof(ktime_t));
	mih_set_field(MIH_F_TFD_WQH, offsetof(struct mih_fallback_tfd, wqh),
		      sizeof(wait_queue_head_t));
	mih_set_field(MIH_F_TFD_TICKS, offsetof(struct mih_fallback_tfd, ticks),
		      sizeof(u64));
	mih_set_field(MIH_F_TFD_CLOCKID,
		      offsetof(struct mih_fallback_tfd, clockid), sizeof(int));
	mih_set_field(MIH_F_TFD_EXPIRED,
		      offsetof(struct mih_fallback_tfd, expired),
		      sizeof(unsigned short));
	mih_set_field(MIH_F_TFD_SETTIME_FLAGS,
		      offsetof(struct mih_fallback_tfd, settime_flags),
		      sizeof(unsigned short));
	mih_set_field(MIH_F_TFD_MIGHT_CANCEL,
		      offsetof(struct mih_fallback_tfd, might_cancel),
		      sizeof(bool));
	mih_set_struct(MIH_S_TIMERFD_CTX, sizeof(struct mih_fallback_tfd));

	if (mih_verify_sym_size("tk_core", sizeof(struct mih_fallback_tk_core)) &&
	    mih_verify_sym_size("hrtimer_bases", sizeof(struct hrtimer_cpu_base)) &&
	    mih_verify_sym_size("tick_cpu_sched", sizeof(struct mih_fallback_tick_sched)) &&
	    mih_verify_sym_size("tick_cpu_device", sizeof(struct mih_fallback_tick_dev)) &&
	    mih_verify_sym_size("alarm_bases",
				ALARM_NUMTYPE * sizeof(struct mih_fallback_alarm_base))) {
		mih_set_struct(MIH_S_TK_CORE, sizeof(struct mih_fallback_tk_core));
		mih_set_struct(MIH_S_HRTIMER_CPU_BASE, sizeof(struct hrtimer_cpu_base));
		mih_set_struct(MIH_S_HRTIMER_CLOCK_BASE, sizeof(struct hrtimer_clock_base));
		mih_set_struct(MIH_S_TICK_SCHED, sizeof(struct mih_fallback_tick_sched));
		mih_set_struct(MIH_S_TICK_DEVICE, sizeof(struct mih_fallback_tick_dev));
		mih_set_struct(MIH_S_ALARM_BASE, sizeof(struct mih_fallback_alarm_base));

		mih_set_field(MIH_F_TK_CORE_SEQ,
			      offsetof(struct mih_fallback_tk_core, seq),
			      sizeof(seqcount_raw_spinlock_t));
		mih_set_field(MIH_F_TK_CORE_TK,
			      offsetof(struct mih_fallback_tk_core, timekeeper),
			      sizeof(struct timekeeper));
		mih_set_field(MIH_F_HRCB_CPU, offsetof(struct hrtimer_cpu_base, cpu),
			      sizeof(unsigned int));
		mih_set_field(MIH_F_HRCB_CLOCK_BASE,
			      offsetof(struct hrtimer_cpu_base, clock_base),
			      sizeof(struct hrtimer_clock_base) * HRTIMER_MAX_CLOCK_BASES);
		mih_set_field(MIH_F_HRCB_EXPIRES_NEXT,
			      offsetof(struct hrtimer_cpu_base, expires_next),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_HRCB_SOFTIRQ_EXPIRES,
			      offsetof(struct hrtimer_cpu_base, softirq_expires_next),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_HRCLK_CPU_BASE,
			      offsetof(struct hrtimer_clock_base, cpu_base),
			      sizeof(struct hrtimer_cpu_base *));
		mih_set_field(MIH_F_HRCLK_INDEX,
			      offsetof(struct hrtimer_clock_base, index),
			      sizeof(unsigned int));
		mih_set_field(MIH_F_HRCLK_CLOCKID,
			      offsetof(struct hrtimer_clock_base, clockid),
			      sizeof(clockid_t));
		mih_set_field(MIH_F_HRCLK_RUNNING,
			      offsetof(struct hrtimer_clock_base, running),
			      sizeof(struct hrtimer *));
		mih_set_field(MIH_F_HRCLK_ACTIVE,
			      offsetof(struct hrtimer_clock_base, active),
			      sizeof(struct timerqueue_head));
		mih_set_field(MIH_F_HRCLK_OFFSET,
			      offsetof(struct hrtimer_clock_base, offset),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_HR_NODE, offsetof(struct hrtimer, node),
			      sizeof(struct timerqueue_node));
		mih_set_field(MIH_F_HR_SOFTEXPIRES,
			      offsetof(struct hrtimer, _softexpires),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_HR_BASE, offsetof(struct hrtimer, base),
			      sizeof(struct hrtimer_clock_base *));
		mih_set_field(MIH_F_ALARM_BASE_LOCK,
			      offsetof(struct mih_fallback_alarm_base, lock),
			      sizeof(spinlock_t));
		mih_set_field(MIH_F_ALARM_BASE_QUEUE,
			      offsetof(struct mih_fallback_alarm_base, timerqueue),
			      sizeof(struct timerqueue_head));
		mih_set_field(MIH_F_ALARM_BASE_CLOCKID,
			      offsetof(struct mih_fallback_alarm_base, base_clockid),
			      sizeof(clockid_t));
		mih_set_field(MIH_F_ALARM_NODE, offsetof(struct alarm, node),
			      sizeof(struct timerqueue_node));
		mih_set_field(MIH_F_ALARM_TIMER, offsetof(struct alarm, timer),
			      sizeof(struct hrtimer));
		mih_set_field(MIH_F_ALARM_TYPE, offsetof(struct alarm, type),
			      sizeof(enum alarmtimer_type));
		mih_set_field(MIH_F_TICK_SCHED_TIMER,
			      offsetof(struct mih_fallback_tick_sched, sched_timer),
			      sizeof(struct hrtimer));
		mih_set_field(MIH_F_TICK_SCHED_LAST,
			      offsetof(struct mih_fallback_tick_sched, last_tick),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_SCHED_NEXT,
			      offsetof(struct mih_fallback_tick_sched, next_tick),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_SCHED_IDLE_ENTRY,
			      offsetof(struct mih_fallback_tick_sched, idle_entrytime),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_SCHED_IDLE_WAKE,
			      offsetof(struct mih_fallback_tick_sched, idle_waketime),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_SCHED_IDLE_EXIT,
			      offsetof(struct mih_fallback_tick_sched, idle_exittime),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_SCHED_TMR_EXP,
			      offsetof(struct mih_fallback_tick_sched, timer_expires),
			      sizeof(u64));
		mih_set_field(MIH_F_TICK_SCHED_TMR_EXP_BASE,
			      offsetof(struct mih_fallback_tick_sched, timer_expires_base),
			      sizeof(u64));
		mih_set_field(MIH_F_TICK_SCHED_IDLE_EXP,
			      offsetof(struct mih_fallback_tick_sched, idle_expires),
			      sizeof(ktime_t));
		mih_set_field(MIH_F_TICK_DEV_EVTDEV,
			      offsetof(struct mih_fallback_tick_dev, evtdev),
			      sizeof(struct clock_event_device *));
		mih_set_field(MIH_F_CEDEV_NEXT_EVENT,
			      offsetof(struct clock_event_device, next_event),
			      sizeof(ktime_t));
	}
}

int mih_layout_init(void)
{
	struct ti_resolver res;
	unsigned int i;
	unsigned int resolved = 0;
	int err;

	if (mih_layout_initialized) {
		return 0;
	}
	if (!mih_sym_ready()) {
		return -ENODEV;
	}

	memset(mih_fields, 0, sizeof(mih_fields));
	memset(mih_structs, 0, sizeof(mih_structs));
	memset(&res, 0, sizeof(res));
	res.name_to_addr = mih_sym_resolve;
	err = ti_init(&res);
	if (err || !ti_ready()) {
		pr_err("[madeinheaven] type_info init failed: %d\n", err);
		return err ? err : -ENODEV;
	}

	mih_layout_btf = ti_btf_available();
	if (mih_layout_btf) {
		mih_resolve_btf();
	} else {
		mih_resolve_fallback();
	}

	for (i = 0; i < MIH_F_COUNT; i++) {
		if (mih_fields[i].valid) {
			resolved++;
		}
	}

	mih_layout_initialized = true;
	pr_info("[madeinheaven] layout: btf=%d fields=%u/%u vdso=%d timerfd=%d ipc=%d display=%d handoff=%d\n",
		mih_layout_btf ? 1 : 0, resolved, MIH_F_COUNT,
		mih_layout_vdso_ok() ? 1 : 0, mih_layout_timerfd_ok() ? 1 : 0,
		mih_layout_ipc_ok() ? 1 : 0, mih_layout_display_ok() ? 1 : 0,
		mih_layout_handoff_ok() ? 1 : 0);
	return 0;
}

void mih_layout_exit(void)
{
	if (!mih_layout_initialized) {
		return;
	}
	ti_exit();
	memset(mih_fields, 0, sizeof(mih_fields));
	memset(mih_structs, 0, sizeof(mih_structs));
	mih_layout_btf = false;
	mih_layout_initialized = false;
}

bool mih_layout_ready(void)
{
	return mih_layout_initialized;
}

bool mih_layout_has_btf(void)
{
	return mih_layout_btf;
}

bool mih_layout_ok(enum mih_field_id id)
{
	if (!mih_layout_initialized || id < 0 || id >= MIH_F_COUNT) {
		return false;
	}
	return mih_fields[id].valid;
}

u32 mih_layout_off(enum mih_field_id id)
{
	if (!mih_layout_ok(id)) {
		return 0;
	}
	return mih_fields[id].off;
}

u32 mih_layout_size(enum mih_field_id id)
{
	if (!mih_layout_ok(id)) {
		return 0;
	}
	return mih_fields[id].size;
}

void *mih_layout_ptr(const void *base, enum mih_field_id id)
{
	if (!base || !mih_layout_ok(id)) {
		return NULL;
	}
	return (char *)base + mih_fields[id].off;
}

int mih_layout_read(const void *base, enum mih_field_id id, void *dst, size_t sz)
{
	const void *ptr;

	if (!dst || !sz) {
		return -EINVAL;
	}
	memset(dst, 0, sz);
	ptr = mih_layout_ptr(base, id);
	if (!ptr) {
		return -ENOENT;
	}
	return mih_safe_read(dst, ptr, sz);
}

u32 mih_layout_struct_size(enum mih_struct_id id)
{
	if (!mih_layout_initialized || id < 0 || id >= MIH_S_COUNT ||
	    !mih_structs[id].valid) {
		return 0;
	}
	return mih_structs[id].size;
}

static bool mih_fields_all_ok(const enum mih_field_id *ids, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (!mih_layout_ok(ids[i])) {
			return false;
		}
	}
	return true;
}

bool mih_layout_vdso_ok(void)
{
	static const enum mih_field_id req[] = {
		MIH_F_TK_TKR_MONO, MIH_F_TK_OFFS_REAL, MIH_F_TK_OFFS_BOOT,
		MIH_F_TK_OFFS_TAI, MIH_F_TKR_CLOCK, MIH_F_CS_VDSO_MODE,
	};

	return mih_fields_all_ok(req, ARRAY_SIZE(req));
}

bool mih_layout_timerfd_ok(void)
{
	static const enum mih_field_id req[] = {
		MIH_F_TASK_FILES, MIH_F_FILES_FDT, MIH_F_FDT_MAX_FDS,
		MIH_F_FDT_OPEN_FDS, MIH_F_FDT_FD, MIH_F_FILE_F_OP,
		MIH_F_FILE_PRIVATE_DATA, MIH_F_FILE_F_PATH,
		MIH_F_TFD_T, MIH_F_TFD_TINTV, MIH_F_TFD_MOFFS,
		MIH_F_TFD_WQH, MIH_F_TFD_TICKS, MIH_F_TFD_CLOCKID,
		MIH_F_TFD_SETTIME_FLAGS, MIH_F_TFD_MIGHT_CANCEL,
		MIH_F_HR_NODE, MIH_F_HR_BASE, MIH_F_HRCLK_CLOCKID,
		MIH_F_ALARM_NODE, MIH_F_ALARM_TIMER,
	};

	return mih_fields_all_ok(req, ARRAY_SIZE(req));
}

bool mih_layout_ipc_ok(void)
{
	static const enum mih_field_id req[] = {
		MIH_F_UNIX_PEER, MIH_F_UNIX_ADDR,
		MIH_F_UADDR_LEN, MIH_F_UADDR_NAME,
	};

	return mih_fields_all_ok(req, ARRAY_SIZE(req));
}

bool mih_layout_display_ok(void)
{
	static const enum mih_field_id req[] = {
		MIH_F_SOCK_SK_FAMILY, MIH_F_SOCK_SK_PEER_PID,
	};

	return mih_fields_all_ok(req, ARRAY_SIZE(req));
}

bool mih_layout_handoff_ok(void)
{
	static const enum mih_field_id req[] = {
		MIH_F_TK_CORE_SEQ, MIH_F_TK_CORE_TK, MIH_F_TK_TKR_MONO,
		MIH_F_TK_TKR_RAW, MIH_F_TK_OFFS_REAL, MIH_F_TK_OFFS_TAI,
		MIH_F_TK_WTM, MIH_F_TK_RAW_SEC, MIH_F_TKR_CLOCK,
		MIH_F_TKR_XTIME_NSEC, MIH_F_TKR_SHIFT,
		MIH_F_HRCB_CPU, MIH_F_HRCB_CLOCK_BASE,
		MIH_F_HRCB_EXPIRES_NEXT, MIH_F_HRCB_SOFTIRQ_EXPIRES,
		MIH_F_HRCLK_CPU_BASE, MIH_F_HRCLK_INDEX, MIH_F_HRCLK_CLOCKID,
		MIH_F_HRCLK_RUNNING, MIH_F_HRCLK_ACTIVE, MIH_F_HRCLK_OFFSET,
		MIH_F_HR_NODE, MIH_F_HR_SOFTEXPIRES, MIH_F_HR_BASE,
		MIH_F_ALARM_BASE_QUEUE, MIH_F_ALARM_BASE_CLOCKID,
		MIH_F_ALARM_NODE, MIH_F_ALARM_TIMER, MIH_F_ALARM_TYPE,
		MIH_F_TICK_SCHED_TIMER, MIH_F_TICK_SCHED_LAST,
		MIH_F_TICK_SCHED_NEXT, MIH_F_TICK_SCHED_IDLE_ENTRY,
		MIH_F_TICK_SCHED_IDLE_WAKE, MIH_F_TICK_SCHED_IDLE_EXIT,
		MIH_F_TICK_SCHED_TMR_EXP, MIH_F_TICK_SCHED_TMR_EXP_BASE,
		MIH_F_TICK_SCHED_IDLE_EXP, MIH_F_TICK_DEV_EVTDEV,
		MIH_F_CEDEV_NEXT_EVENT,
		MIH_F_TASK_SIGNAL, MIH_F_TASK_RESTART_BLOCK,
		MIH_F_SIGNAL_REAL_TIMER, MIH_F_SIGNAL_POSIX_TIMERS,
	};

	return mih_fields_all_ok(req, ARRAY_SIZE(req)) &&
	       mih_layout_timerfd_ok() &&
	       mih_layout_struct_size(MIH_S_HRTIMER_CPU_BASE) > 0 &&
	       mih_layout_struct_size(MIH_S_HRTIMER_CLOCK_BASE) > 0 &&
	       mih_layout_struct_size(MIH_S_ALARM_BASE) > 0;
}
