// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <asm/processor.h>
#include <asm/unistd.h>
#include <linux/compat.h>
#include <linux/errno.h>
#include <linux/net.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "compat.h"
#include "sym.h"

unsigned long mih_regs_arg(const struct pt_regs *regs, unsigned int idx)
{
	if (!regs || idx >= 8) {
		return 0;
	}
	return regs->regs[idx];
}

void mih_regs_set_arg(struct pt_regs *regs, unsigned int idx, unsigned long val)
{
	if (!regs || idx >= 8) {
		return;
	}
	((struct pt_regs *)regs)->regs[idx] = val;
}

long mih_regs_ret(const struct pt_regs *regs)
{
	if (!regs) {
		return 0;
	}
	return (long)regs->regs[0];
}

bool mih_is_restart_syscall(void)
{
	struct pt_regs *regs = task_pt_regs(current);

	if (!regs) {
		return false;
	}
	if (compat_user_mode(regs)) {
		return regs->syscallno == 0;
	}
	return regs->syscallno == __NR_restart_syscall;
}

int mih_user_read_inatomic(void *dst, const void __user *src, size_t sz)
{
	unsigned long missing;

	if (!dst || !src || !sz) {
		return -EINVAL;
	}
	memset(dst, 0, sz);
	if (!access_ok(src, sz)) {
		return -EFAULT;
	}
	pagefault_disable();
	missing = __copy_from_user_inatomic(dst, src, sz);
	pagefault_enable();
	return missing ? -EFAULT : 0;
}

int mih_user_write_inatomic(void __user *dst, const void *src, size_t sz)
{
	unsigned long missing;

	if (!dst || !src || !sz || !access_ok(dst, sz)) {
		return -EFAULT;
	}
	pagefault_disable();
	missing = __copy_to_user_inatomic(dst, src, sz);
	pagefault_enable();
	return missing ? -EFAULT : 0;
}

int mih_get_task_comm_safe(char *dst, size_t len, struct task_struct *task)
{
	char comm[TASK_COMM_LEN];

	if (!dst || !len || !task) {
		return -EINVAL;
	}
	memset(dst, 0, len);
	memset(comm, 0, sizeof(comm));
	get_task_comm(comm, task);
	strscpy(dst, comm, len);
	return 0;
}

static __nocfi noinline struct socket *mih_call_sock_from_file(unsigned long fn,
							      struct file *file)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	struct socket *(*resolve)(struct file *);

	resolve = (void *)fn;
	return resolve(file);
#else
	struct socket *(*resolve)(struct file *, int *);
	int err = 0;

	resolve = (void *)fn;
	return resolve(file, &err);
#endif
}

struct socket *mih_sock_from_file(struct file *file)
{
	unsigned long fn;

	if (!file) {
		return NULL;
	}
	fn = mih_sym_addr(MIH_SYM_SOCK_FROM_FILE);
	if (!fn) {
		return NULL;
	}
	return mih_call_sock_from_file(fn, file);
}
