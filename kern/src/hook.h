// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_HOOK_H
#define MIH_HOOK_H

#include <linux/bits.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/types.h>

#include "hk_api.h"
#include "sym.h"

enum mih_hook_kind {
	MIH_HOOK_ENTRY = 0,
	MIH_HOOK_REPLACE,
	MIH_HOOK_RET,
};

enum mih_hook_flags {
	MIH_HOOK_F_NONE = 0,
	MIH_HOOK_F_OPTIONAL = BIT(0),
	MIH_HOOK_F_SKIP_PAD = BIT(1),
};

typedef int (*mih_hook_decide_fn)(struct hk_inline_regs *regs, void *arg);

struct mih_hook_spec {
	enum mih_hook_kind kind;
	enum mih_sym_id sym;
	unsigned int flags;
	mih_hook_decide_fn decide;
	void *arg;
	kprobe_pre_handler_t pre;
	void *repl;
	void **orig_out;
	kretprobe_handler_t entry;
	kretprobe_handler_t ret;
	size_t data_size;
	unsigned int maxactive;
};

struct mih_hook_slot;

struct mih_hook_group {
	const char *name;
	struct mih_hook_slot *slots;
	unsigned int count;
	bool installed;
	struct list_head node;
};

#define MIH_HOOK_GROUP_INIT(grp_name)				\
	{							\
		.name = (grp_name),				\
	}

#define MIH_HOOK_ENTRY_SPEC(sym_id, decide_fn, pre_fn, cb_arg, hook_flags) \
	{							\
		.kind = MIH_HOOK_ENTRY,				\
		.sym = (sym_id),				\
		.flags = (hook_flags),				\
		.decide = (decide_fn),				\
		.arg = (cb_arg),				\
		.pre = (pre_fn),				\
	}

#define MIH_HOOK_REPL_SPEC(sym_id, repl_fn, orig_ptr, entry_fn, ret_fn,	\
			   data_sz, max_act, hook_flags)	\
	{							\
		.kind = MIH_HOOK_REPLACE,			\
		.sym = (sym_id),				\
		.flags = (hook_flags),				\
		.repl = (repl_fn),				\
		.orig_out = (void **)(orig_ptr),		\
		.entry = (entry_fn),				\
		.ret = (ret_fn),				\
		.data_size = (data_sz),				\
		.maxactive = (max_act),				\
	}

#define MIH_HOOK_RET_SPEC(sym_id, entry_fn, ret_fn, data_sz, max_act,	\
			  hook_flags)				\
	{							\
		.kind = MIH_HOOK_RET,				\
		.sym = (sym_id),				\
		.flags = (hook_flags),				\
		.entry = (entry_fn),				\
		.ret = (ret_fn),				\
		.data_size = (data_sz),				\
		.maxactive = (max_act),				\
	}

int mih_hook_init(void);
void mih_hook_exit(void);
bool mih_hook_ready(void);

int mih_hook_install(struct mih_hook_group *grp,
		     const struct mih_hook_spec *specs,
		     unsigned int count);
void mih_hook_remove(struct mih_hook_group *grp);
bool mih_hook_active(const struct mih_hook_group *grp);
unsigned long mih_hook_missed(const struct mih_hook_group *grp);

int mih_hook_patch_text(void **addrs, const u32 *insns, unsigned int count);

#endif
