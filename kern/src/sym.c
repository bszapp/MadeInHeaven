// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "core.h"
#include "sym.h"

struct mih_sym_entry {
	const char *name;
	const char *fallback;
	unsigned long addr;
	const char *resolved;
};

static struct mih_sym_entry mih_syms[MIH_SYM_COUNT] = {
	[MIH_SYM_UPDATE_VSYSCALL] = { "update_vsyscall", NULL, 0, NULL },
	[MIH_SYM_VDSO_START] = { "vdso_start", NULL, 0, NULL },
	[MIH_SYM_VDSO_END] = { "vdso_end", NULL, 0, NULL },
	[MIH_SYM_VDSO32_START] = { "vdso32_start", NULL, 0, NULL },
	[MIH_SYM_VDSO32_END] = { "vdso32_end", NULL, 0, NULL },
	[MIH_SYM_TIMEKEEPING_UPDATE] = { "timekeeping_update", NULL, 0, NULL },
	[MIH_SYM_TK_CORE] = { "tk_core", "timekeeper_data", 0, NULL },
	[MIH_SYM_TIMEKEEPER_LOCK] = { "timekeeper_lock", NULL, 0, NULL },
	[MIH_SYM_POSIX_REALTIME] = { "posix_get_realtime_timespec", NULL, 0, NULL },
	[MIH_SYM_POSIX_MONOTONIC] = { "posix_get_monotonic_timespec", NULL, 0, NULL },
	[MIH_SYM_POSIX_BOOTTIME] = { "posix_get_boottime_timespec", NULL, 0, NULL },
	[MIH_SYM_POSIX_MONOTONIC_RAW] = { "posix_get_monotonic_raw", NULL, 0, NULL },
	[MIH_SYM_POSIX_REALTIME_COARSE] = { "posix_get_realtime_coarse", NULL, 0, NULL },
	[MIH_SYM_POSIX_MONOTONIC_COARSE] = { "posix_get_monotonic_coarse", NULL, 0, NULL },
	[MIH_SYM_POSIX_TAI] = { "posix_get_tai_timespec", NULL, 0, NULL },
	[MIH_SYM_SYS_GETTIMEOFDAY] = { "__arm64_sys_gettimeofday", NULL, 0, NULL },
	[MIH_SYM_COMPAT_GETTIMEOFDAY] = { "__arm64_compat_sys_gettimeofday", NULL, 0, NULL },
	[MIH_SYM_DO_FUTEX] = { "do_futex", NULL, 0, NULL },
	[MIH_SYM_FUTEX_WAIT_QUEUE] = { "futex_wait_queue", "futex_wait_queue_me", 0, NULL },
	[MIH_SYM_DO_NANOSLEEP] = { "do_nanosleep", NULL, 0, NULL },
	[MIH_SYM_DO_EPOLL_WAIT] = { "do_epoll_wait", NULL, 0, NULL },
	[MIH_SYM_DO_SYS_POLL] = { "do_sys_poll", NULL, 0, NULL },
	[MIH_SYM_DO_SELECT] = { "do_select", NULL, 0, NULL },
	[MIH_SYM_POLL_SELECT_FINISH] = { "poll_select_finish", NULL, 0, NULL },
	[MIH_SYM_EVDEV_PASS_VALUES] = { "evdev_pass_values", NULL, 0, NULL },
	[MIH_SYM_TIMERFD_SHOW] = { "timerfd_show", NULL, 0, NULL },
	[MIH_SYM_TIMERFD_RELEASE] = { "timerfd_release", NULL, 0, NULL },
	[MIH_SYM_DO_TIMERFD_SETTIME] = { "do_timerfd_settime", NULL, 0, NULL },
	[MIH_SYM_SYS_TIMERFD_SETTIME] = { "__arm64_sys_timerfd_settime", NULL, 0, NULL },
	[MIH_SYM_COMPAT_SYS_TIMERFD_SETTIME] = { "__arm64_sys_timerfd_settime32", NULL, 0, NULL },
	[MIH_SYM_DO_TIMERFD_GETTIME] = { "do_timerfd_gettime", NULL, 0, NULL },
	[MIH_SYM_SOCK_FROM_FILE] = { "sock_from_file", NULL, 0, NULL },
	[MIH_SYM_ALARM_START] = { "alarm_start", NULL, 0, NULL },
	[MIH_SYM_UNIX_STREAM_SENDMSG] = { "unix_stream_sendmsg", NULL, 0, NULL },
	[MIH_SYM_SYS_RECVFROM] = { "__sys_recvfrom", NULL, 0, NULL },
	[MIH_SYM_SYNC_FILE_IOCTL] = { "sync_file_ioctl", NULL, 0, NULL },
	[MIH_SYM_KALLSYMS_SIZE_OFF] = { "kallsyms_lookup_size_offset", NULL, 0, NULL },
	[MIH_SYM_PER_CPU_OFFSET] = { "__per_cpu_offset", NULL, 0, NULL },
	[MIH_SYM_HRTIMER_BASES] = { "hrtimer_bases", NULL, 0, NULL },
	[MIH_SYM_TICK_CPU_SCHED] = { "tick_cpu_sched", NULL, 0, NULL },
	[MIH_SYM_TICK_CPU_DEVICE] = { "tick_cpu_device", NULL, 0, NULL },
	[MIH_SYM_TICK_BROADCAST_DEV] = { "tick_broadcast_device", NULL, 0, NULL },
	[MIH_SYM_ALARM_BASES] = { "alarm_bases", NULL, 0, NULL },
	[MIH_SYM_TICK_NEXT_PERIOD] = { "tick_next_period", NULL, 0, NULL },
	[MIH_SYM_LAST_JIFFIES_UPD] = { "last_jiffies_update", NULL, 0, NULL },
	[MIH_SYM_HRTIMER_RESTART] = { "hrtimer_nanosleep_restart", NULL, 0, NULL },
	[MIH_SYM_HRTIMER_RESTART_CFI] = { "hrtimer_nanosleep_restart.cfi_jt", NULL, 0, NULL },
};

static bool mih_sym_initialized;

__nocfi noinline unsigned long mih_sym_resolve(const char *name)
{
	unsigned long addr;

	if (!name || !name[0] || !klnum_val) {
		return 0;
	}
	if (kallrecon_klp) {
		addr = kallrecon_klp(name);
		if (addr) {
			return addr;
		}
	}
	return kallsyms_name_to_addr(name);
}

static __nocfi noinline int mih_call_size_off(unsigned long fn,
					      unsigned long addr,
					      unsigned long *size,
					      unsigned long *offset)
{
	int (*lookup)(unsigned long, unsigned long *, unsigned long *);

	lookup = (void *)fn;
	return lookup(addr, size, offset);
}

int mih_sym_init(void)
{
	unsigned int i;
	unsigned int found = 0;

	if (mih_sym_initialized) {
		return 0;
	}

	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		pr_err("[madeinheaven] kallrecon init failed\n");
		return -ENODEV;
	}

	for (i = 0; i < MIH_SYM_COUNT; i++) {
		struct mih_sym_entry *ent = &mih_syms[i];

		ent->addr = mih_sym_resolve(ent->name);
		ent->resolved = ent->addr ? ent->name : NULL;
		if (!ent->addr && ent->fallback) {
			ent->addr = mih_sym_resolve(ent->fallback);
			if (ent->addr) {
				ent->resolved = ent->fallback;
			}
		}
		if (ent->addr) {
			found++;
		}
	}

	mih_sym_initialized = true;
	pr_info("[madeinheaven] sym: %u/%u resolved (syms=%u)\n",
		found, MIH_SYM_COUNT, klnum_val);
	return 0;
}

void mih_sym_exit(void)
{
	unsigned int i;

	for (i = 0; i < MIH_SYM_COUNT; i++) {
		mih_syms[i].addr = 0;
		mih_syms[i].resolved = NULL;
	}
	mih_sym_initialized = false;
}

bool mih_sym_ready(void)
{
	return mih_sym_initialized;
}

unsigned long mih_sym_addr(enum mih_sym_id id)
{
	if (id < 0 || id >= MIH_SYM_COUNT || !mih_sym_initialized) {
		return 0;
	}
	return mih_syms[id].addr;
}

const char *mih_sym_name(enum mih_sym_id id)
{
	if (id < 0 || id >= MIH_SYM_COUNT) {
		return NULL;
	}
	if (mih_syms[id].resolved) {
		return mih_syms[id].resolved;
	}
	return mih_syms[id].name;
}

int mih_sym_size(const char *name, unsigned long *size)
{
	unsigned long fn;
	unsigned long addr;
	unsigned long actual = 0;
	unsigned long offset = 0;

	if (!name || !size || !mih_sym_initialized) {
		return -EINVAL;
	}
	*size = 0;
	fn = mih_syms[MIH_SYM_KALLSYMS_SIZE_OFF].addr;
	addr = mih_sym_resolve(name);
	if (!fn || !addr) {
		return -ENOENT;
	}
	if (!mih_call_size_off(fn, addr, &actual, &offset) || offset) {
		return -ENODATA;
	}
	*size = actual;
	return 0;
}

int mih_safe_read(void *dst, const void *src, size_t sz)
{
	if (!dst || !src || !sz) {
		return -EINVAL;
	}
	memset(dst, 0, sz);
	return safe_read(dst, src, sz);
}
