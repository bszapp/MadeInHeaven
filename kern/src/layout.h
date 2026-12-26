// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_LAYOUT_H
#define MIH_LAYOUT_H

#include <linux/types.h>

enum mih_field_id {
	MIH_F_TASK_FILES = 0,
	MIH_F_TASK_SIGNAL,
	MIH_F_TASK_RESTART_BLOCK,
	MIH_F_TASK_MM,
	MIH_F_MM_PGD,
	MIH_F_FILES_FDT,
	MIH_F_FDT_MAX_FDS,
	MIH_F_FDT_OPEN_FDS,
	MIH_F_FDT_FD,
	MIH_F_SIGNAL_REAL_TIMER,
	MIH_F_SIGNAL_POSIX_TIMERS,
	MIH_F_TFD_T,
	MIH_F_TFD_TINTV,
	MIH_F_TFD_MOFFS,
	MIH_F_TFD_WQH,
	MIH_F_TFD_TICKS,
	MIH_F_TFD_CLOCKID,
	MIH_F_TFD_EXPIRED,
	MIH_F_TFD_SETTIME_FLAGS,
	MIH_F_TFD_MIGHT_CANCEL,
	MIH_F_TK_TKR_MONO,
	MIH_F_TK_TKR_RAW,
	MIH_F_TK_OFFS_REAL,
	MIH_F_TK_OFFS_BOOT,
	MIH_F_TK_OFFS_TAI,
	MIH_F_TK_WTM,
	MIH_F_TK_RAW_SEC,
	MIH_F_TKR_CLOCK,
	MIH_F_TKR_XTIME_NSEC,
	MIH_F_TKR_SHIFT,
	MIH_F_CS_VDSO_MODE,
	MIH_F_TK_CORE_SEQ,
	MIH_F_TK_CORE_TK,
	MIH_F_HRCB_CPU,
	MIH_F_HRCB_CLOCK_BASE,
	MIH_F_HRCB_EXPIRES_NEXT,
	MIH_F_HRCB_SOFTIRQ_EXPIRES,
	MIH_F_HRCLK_CPU_BASE,
	MIH_F_HRCLK_INDEX,
	MIH_F_HRCLK_CLOCKID,
	MIH_F_HRCLK_RUNNING,
	MIH_F_HRCLK_ACTIVE,
	MIH_F_HRCLK_OFFSET,
	MIH_F_HR_NODE,
	MIH_F_HR_SOFTEXPIRES,
	MIH_F_HR_BASE,
	MIH_F_ALARM_BASE_LOCK,
	MIH_F_ALARM_BASE_QUEUE,
	MIH_F_ALARM_BASE_CLOCKID,
	MIH_F_ALARM_NODE,
	MIH_F_ALARM_TIMER,
	MIH_F_ALARM_TYPE,
	MIH_F_TICK_SCHED_TIMER,
	MIH_F_TICK_SCHED_LAST,
	MIH_F_TICK_SCHED_NEXT,
	MIH_F_TICK_SCHED_IDLE_ENTRY,
	MIH_F_TICK_SCHED_IDLE_WAKE,
	MIH_F_TICK_SCHED_IDLE_EXIT,
	MIH_F_TICK_SCHED_TMR_EXP,
	MIH_F_TICK_SCHED_TMR_EXP_BASE,
	MIH_F_TICK_SCHED_IDLE_EXP,
	MIH_F_TICK_DEV_EVTDEV,
	MIH_F_CEDEV_NEXT_EVENT,
	MIH_F_SOCK_SK_FAMILY,
	MIH_F_SOCK_SK_PEER_PID,
	MIH_F_UNIX_PEER,
	MIH_F_UNIX_ADDR,
	MIH_F_UADDR_LEN,
	MIH_F_UADDR_NAME,
	MIH_F_FILE_F_OP,
	MIH_F_FILE_PRIVATE_DATA,
	MIH_F_FILE_F_PATH,
	MIH_F_COUNT
};

enum mih_struct_id {
	MIH_S_TIMERFD_CTX = 0,
	MIH_S_HRTIMER_CPU_BASE,
	MIH_S_HRTIMER_CLOCK_BASE,
	MIH_S_ALARM_BASE,
	MIH_S_TICK_SCHED,
	MIH_S_TICK_DEVICE,
	MIH_S_TK_CORE,
	MIH_S_TIMEKEEPER,
	MIH_S_COUNT
};

int mih_layout_init(void);
void mih_layout_exit(void);
bool mih_layout_ready(void);
bool mih_layout_has_btf(void);

bool mih_layout_ok(enum mih_field_id id);
u32 mih_layout_off(enum mih_field_id id);
u32 mih_layout_size(enum mih_field_id id);
void *mih_layout_ptr(const void *base, enum mih_field_id id);
int mih_layout_read(const void *base, enum mih_field_id id, void *dst, size_t sz);
u32 mih_layout_struct_size(enum mih_struct_id id);

bool mih_layout_vdso_ok(void);
bool mih_layout_timerfd_ok(void);
bool mih_layout_ipc_ok(void);
bool mih_layout_display_ok(void);
bool mih_layout_handoff_ok(void);

#endif
