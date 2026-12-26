// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/socket.h>
#include <net/sock.h>
#include <uapi/linux/sync_file.h>

#include "clock.h"
#include "compat.h"
#include "display.h"
#include "exempt.h"
#include "hook.h"
#include "layout.h"
#include "math.h"
#include "sym.h"

#define MIH_DISPLAY_VSYNC 0x7673796eU
#define MIH_DISPLAY_MODE 0x6d6f6465U

struct mih_display_event {
	u32 type;
	u32 pad;
	u64 display_id;
	s64 timestamp;
	union {
		struct {
			u32 count;
			u32 pad;
			s64 interval;
			u32 preferred;
			u32 length;
			struct {
				s64 id;
				s64 deadline;
				s64 presentation;
			} timeline[7];
		} vsync;
		struct {
			u32 id;
			u32 pad;
			s64 period;
		} mode;
	} data;
};

struct mih_display_recv_call {
	void __user *buffer;
	size_t length;
};

struct mih_display_fence_call {
	void __user *info;
	u32 capacity;
};

static atomic64_t mih_display_native_calls = ATOMIC64_INIT(0);
static atomic64_t mih_display_events = ATOMIC64_INIT(0);
static atomic64_t mih_display_fences = ATOMIC64_INIT(0);
static atomic64_t mih_display_rejected = ATOMIC64_INIT(0);

static bool mih_display_timestamp(struct mih_clock_state state, s64 *value)
{
	s64 offset = 0;

	if (*value <= 0) {
		return true;
	}
	return mih_clock_offset_at(state, *value, &offset) &&
	       !check_add_overflow(*value, offset, value);
}

static bool mih_display_recv_prepare(int fd, size_t len, void __user *buf,
				     struct mih_display_recv_call *call)
{
	struct file *file;
	struct socket *socket;
	struct pid *sf_pid;
	struct pid *peer_pid = NULL;
	unsigned short family = 0;
	bool match = false;

	if (mih_exempt_physical_current() || !mih_exempt_refresh_enabled() ||
	    !mih_clock_snapshot().active || !mih_layout_display_ok()) {
		return false;
	}
	sf_pid = mih_exempt_display_sf();
	if (!sf_pid) {
		return false;
	}
	file = fget((unsigned int)fd);
	if (!file) {
		return false;
	}
	socket = mih_sock_from_file(file);
	if (socket && socket->type == SOCK_SEQPACKET && socket->sk &&
	    !mih_layout_read(socket->sk, MIH_F_SOCK_SK_FAMILY, &family,
			     sizeof(family)) &&
	    family == AF_UNIX &&
	    !mih_layout_read(socket->sk, MIH_F_SOCK_SK_PEER_PID, &peer_pid,
			     sizeof(peer_pid)) &&
	    peer_pid == sf_pid) {
		match = true;
	}
	fput(file);
	if (!match) {
		return false;
	}
	call->buffer = buf;
	call->length = len;
	return true;
}
NOKPROBE_SYMBOL(mih_display_recv_prepare);

static void mih_display_recv_finish(const struct mih_display_recv_call *call,
				    long length)
{
	struct mih_clock_state state = mih_clock_snapshot();
	struct mih_clock_state segment;
	struct mih_display_event event;
	size_t at;
	unsigned int i;
	void __user *output;

	if (length <= 0 || !state.active || !mih_exempt_refresh_enabled() ||
	    (size_t)length > call->length || (size_t)length % sizeof(event)) {
		return;
	}
	for (at = 0; at < (size_t)length; at += sizeof(event)) {
		output = (char __user *)call->buffer + at;
		if (mih_user_read_inatomic(&event, output, sizeof(event))) {
			goto rejected;
		}
		if (event.type != MIH_DISPLAY_VSYNC &&
		    event.type != MIH_DISPLAY_MODE) {
			continue;
		}
		segment = mih_clock_at(state, event.timestamp);
		if (!mih_display_timestamp(state, &event.timestamp)) {
			goto rejected;
		}
		if (event.type == MIH_DISPLAY_VSYNC) {
			if (!event.data.vsync.length ||
			    event.data.vsync.length > 7 ||
			    event.data.vsync.preferred >= event.data.vsync.length ||
			    !mih_forward_delta(event.data.vsync.interval,
					       segment.numerator,
					       segment.denominator,
					       &event.data.vsync.interval)) {
				goto rejected;
			}
			for (i = 0; i < event.data.vsync.length; i++) {
				if (!mih_display_timestamp(state,
					&event.data.vsync.timeline[i].deadline) ||
				    !mih_display_timestamp(state,
					&event.data.vsync.timeline[i].presentation)) {
					goto rejected;
				}
			}
		} else if (!mih_forward_delta(event.data.mode.period,
					      segment.numerator,
					      segment.denominator,
					      &event.data.mode.period)) {
			goto rejected;
		}
		if (mih_user_write_inatomic(output, &event, sizeof(event))) {
			goto rejected;
		}
		atomic64_inc(&mih_display_events);
	}
	return;

rejected:
	atomic64_inc(&mih_display_rejected);
}
NOKPROBE_SYMBOL(mih_display_recv_finish);

static int (*mih_display_recv_orig)(int fd, void __user *buf, size_t len,
				    unsigned int flags,
				    struct sockaddr __user *addr,
				    int __user *addr_len);

static int mih_display_recv_repl(int fd, void __user *buf, size_t len,
				 unsigned int flags,
				 struct sockaddr __user *addr,
				 int __user *addr_len)
{
	struct mih_display_recv_call call;
	bool watch = mih_display_recv_prepare(fd, len, buf, &call);
	int ret = HK_CALL_AS(int, mih_display_recv_orig, fd, buf, len, flags,
			     addr, addr_len);

	if (watch) {
		mih_display_recv_finish(&call, ret);
	}
	return ret;
}

static int mih_display_recv_enter(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	struct mih_display_recv_call *call = (void *)instance->data;

	return mih_display_recv_prepare((int)mih_regs_arg(regs, 0),
					(size_t)mih_regs_arg(regs, 2),
					(void __user *)mih_regs_arg(regs, 1),
					call) ? 0 : 1;
}
NOKPROBE_SYMBOL(mih_display_recv_enter);

static int mih_display_recv_return(struct kretprobe_instance *instance,
				   struct pt_regs *regs)
{
	struct mih_display_recv_call *call = (void *)instance->data;

	mih_display_recv_finish(call, mih_regs_ret(regs));
	return 0;
}
NOKPROBE_SYMBOL(mih_display_recv_return);

static bool mih_display_fence_prepare(unsigned int cmd, void __user *uinfo,
				      struct mih_display_fence_call *call)
{
	struct sync_file_info info;

	if (mih_exempt_physical_current() || !mih_exempt_refresh_enabled() ||
	    !mih_clock_snapshot().active || cmd != SYNC_IOC_FILE_INFO) {
		return false;
	}
	call->info = uinfo;
	if (mih_user_read_inatomic(&info, call->info, sizeof(info))) {
		return false;
	}
	call->capacity = info.num_fences;
	return call->capacity != 0;
}
NOKPROBE_SYMBOL(mih_display_fence_prepare);

static void mih_display_fence_finish(const struct mih_display_fence_call *call,
				     long ret)
{
	struct mih_clock_state state = mih_clock_snapshot();
	struct sync_file_info info;
	struct sync_fence_info fence;
	struct sync_fence_info __user *output;
	s64 timestamp;
	u32 i;

	if (ret || !state.active || !mih_exempt_refresh_enabled()) {
		return;
	}
	if (mih_user_read_inatomic(&info, call->info, sizeof(info)) ||
	    info.num_fences > call->capacity) {
		goto rejected;
	}
	output = u64_to_user_ptr(info.sync_fence_info);
	for (i = 0; i < info.num_fences; i++) {
		if (mih_user_read_inatomic(&fence, output + i, sizeof(fence))) {
			goto rejected;
		}
		if (!fence.timestamp_ns) {
			continue;
		}
		timestamp = (s64)fence.timestamp_ns;
		if (!mih_display_timestamp(state, &timestamp)) {
			goto rejected;
		}
		if (mih_user_write_inatomic(&output[i].timestamp_ns,
					    &timestamp, sizeof(timestamp))) {
			goto rejected;
		}
		atomic64_inc(&mih_display_fences);
	}
	return;

rejected:
	atomic64_inc(&mih_display_rejected);
}
NOKPROBE_SYMBOL(mih_display_fence_finish);

static long (*mih_display_fence_orig)(struct file *file, unsigned int cmd,
				      unsigned long arg);

static long mih_display_fence_repl(struct file *file, unsigned int cmd,
				   unsigned long arg)
{
	struct mih_display_fence_call call;
	bool watch = mih_display_fence_prepare(cmd, (void __user *)arg, &call);
	long ret = HK_CALL_AS(long, mih_display_fence_orig, file, cmd, arg);

	if (watch) {
		mih_display_fence_finish(&call, ret);
	}
	return ret;
}

static int mih_display_fence_enter(struct kretprobe_instance *instance,
				   struct pt_regs *regs)
{
	struct mih_display_fence_call *call = (void *)instance->data;

	return mih_display_fence_prepare((unsigned int)mih_regs_arg(regs, 1),
					 (void __user *)mih_regs_arg(regs, 2),
					 call) ? 0 : 1;
}
NOKPROBE_SYMBOL(mih_display_fence_enter);

static int mih_display_fence_return(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	struct mih_display_fence_call *call = (void *)instance->data;

	mih_display_fence_finish(call, mih_regs_ret(regs));
	return 0;
}
NOKPROBE_SYMBOL(mih_display_fence_return);

static const struct mih_hook_spec mih_display_specs[] = {
	MIH_HOOK_REPL_SPEC(MIH_SYM_SYS_RECVFROM, mih_display_recv_repl,
			   &mih_display_recv_orig, mih_display_recv_enter,
			   mih_display_recv_return,
			   sizeof(struct mih_display_recv_call), 128,
			   MIH_HOOK_F_NONE),
	MIH_HOOK_REPL_SPEC(MIH_SYM_SYNC_FILE_IOCTL, mih_display_fence_repl,
			   &mih_display_fence_orig, mih_display_fence_enter,
			   mih_display_fence_return,
			   sizeof(struct mih_display_fence_call), 128,
			   MIH_HOOK_F_NONE),
};

static struct mih_hook_group mih_display_hooks = MIH_HOOK_GROUP_INIT("display");

void mih_display_stop(void)
{
	mih_hook_remove(&mih_display_hooks);
}

int mih_display_start(void)
{
	if (sizeof(struct mih_display_event) != 216) {
		return -EINVAL;
	}
	return mih_hook_install(&mih_display_hooks, mih_display_specs,
				ARRAY_SIZE(mih_display_specs));
}

void mih_display_inc_native_call(void)
{
	atomic64_inc(&mih_display_native_calls);
}

int mih_display_status(char *buffer, size_t size)
{
	unsigned long missed = mih_hook_missed(&mih_display_hooks);

	return scnprintf(buffer, size,
			 "refresh_compensation=%u\ndisplay_backend=physical-compositor-mapped-vsync\n"
			 "display_surfaceflinger_pid=%d\ndisplay_hwc_pid=%d\n"
			 "display_native_calls=%lld\ndisplay_events_mapped=%lld\n"
			 "display_fences_mapped=%lld\ndisplay_rejected=%lld\ndisplay_missed=%lu\n",
			 mih_exempt_refresh_enabled(),
			 pid_nr(mih_exempt_display_sf()),
			 pid_nr(mih_exempt_display_hwc()),
			 atomic64_read(&mih_display_native_calls),
			 atomic64_read(&mih_display_events),
			 atomic64_read(&mih_display_fences),
			 atomic64_read(&mih_display_rejected), missed);
}
