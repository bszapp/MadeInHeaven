// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_COMPAT_H
#define MIH_COMPAT_H

#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/types.h>

struct file;
struct socket;

unsigned long mih_regs_arg(const struct pt_regs *regs, unsigned int idx);
void mih_regs_set_arg(struct pt_regs *regs, unsigned int idx, unsigned long val);
long mih_regs_ret(const struct pt_regs *regs);
bool mih_is_restart_syscall(void);

int mih_user_read_inatomic(void *dst, const void __user *src, size_t sz);
int mih_user_write_inatomic(void __user *dst, const void *src, size_t sz);
int mih_get_task_comm_safe(char *dst, size_t len, struct task_struct *task);
struct socket *mih_sock_from_file(struct file *file);

#endif
