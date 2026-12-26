// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "hook.h"
#include "sym.h"

struct mih_hook_slot {
	struct hk_hook hook;
	void **orig_out;
	bool active;
};

static DEFINE_MUTEX(mih_hook_lock);
static LIST_HEAD(mih_hook_groups);
static bool mih_hook_initialized;
static bool mih_blacklist_cleared;

static void mih_ensure_blacklist_cleared(const char *sym)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;
	int err;

	if (mih_blacklist_cleared || !sym) {
		return;
	}
	err = hk_inspect(sym, 0, HK_INSPECT_F_KPROBE, &info);
	if (!err && info.kp_state == HK_KPROBE_BLACKLISTED) {
		err = hk_kprobe_clear_blacklist();
		if (!err) {
			mih_blacklist_cleared = true;
		}
	}
}

static int mih_build_cfg(const struct mih_hook_spec *spec, const char *sym,
			 struct hk_hook_cfg *cfg)
{
	*cfg = (struct hk_hook_cfg)HK_HOOK_CFG_INIT;
	cfg->name = sym;

	switch (spec->kind) {
	case MIH_HOOK_ENTRY:
		if (!spec->decide && !spec->pre) {
			return -EINVAL;
		}
		cfg->mode = HK_HOOK_AUTO;
		cfg->flags = HK_HOOK_F_FALLBACK;
		cfg->order[0] = HK_HOOK_INLINE;
		cfg->order[1] = HK_HOOK_KPROBE;
		cfg->decide = spec->decide;
		cfg->arg = spec->arg ? spec->arg : (void *)sym;
		cfg->pre = spec->pre;
		if (spec->flags & MIH_HOOK_F_SKIP_PAD) {
			cfg->adjust = hk_kprobe_adjust_pad;
		}
		return 0;

	case MIH_HOOK_REPLACE:
		if (!spec->repl || !spec->orig_out || !spec->ret) {
			return -EINVAL;
		}
		cfg->mode = HK_HOOK_AUTO;
		cfg->flags = HK_HOOK_F_FALLBACK | HK_HOOK_F_AUTO_KCFI;
		cfg->order[0] = HK_HOOK_INLINE;
		cfg->order[1] = HK_HOOK_KRETPROBE;
		cfg->repl = spec->repl;
		cfg->orig_out = spec->orig_out;
		cfg->entry = spec->entry;
		cfg->ret = spec->ret;
		cfg->data_size = spec->data_size;
		cfg->maxactive = (int)spec->maxactive;
		return 0;

	case MIH_HOOK_RET:
		if (!spec->ret) {
			return -EINVAL;
		}
		cfg->mode = HK_HOOK_KRETPROBE;
		cfg->entry = spec->entry;
		cfg->ret = spec->ret;
		cfg->data_size = spec->data_size;
		cfg->maxactive = (int)spec->maxactive;
		return 0;

	default:
		return -EINVAL;
	}
}

static int mih_install_slot(struct mih_hook_slot *slot,
			    const struct mih_hook_spec *spec)
{
	struct hk_hook_cfg cfg;
	const char *sym;
	int err;

	if (!slot || !spec) {
		return -EINVAL;
	}
	sym = mih_sym_name(spec->sym);
	if (!sym) {
		return -EINVAL;
	}
	if ((spec->flags & MIH_HOOK_F_OPTIONAL) && !mih_sym_addr(spec->sym)) {
		slot->active = false;
		slot->orig_out = NULL;
		return 0;
	}

	err = mih_build_cfg(spec, sym, &cfg);
	if (err) {
		return err;
	}
	mih_ensure_blacklist_cleared(sym);

	err = hk_hook_install(&slot->hook, &cfg);
	if (err) {
		return err;
	}
	slot->orig_out = spec->orig_out;
	slot->active = true;
	return 0;
}

static void mih_remove_slot(struct mih_hook_slot *slot)
{
	if (!slot || !slot->active) {
		return;
	}
	hk_hook_remove(&slot->hook);
	if (slot->orig_out) {
		WRITE_ONCE(*slot->orig_out, NULL);
		slot->orig_out = NULL;
	}
	slot->active = false;
}

static void mih_cleanup_group_locked(struct mih_hook_group *grp)
{
	unsigned int i;

	if (!grp || !grp->installed) {
		return;
	}
	i = grp->count;
	while (i > 0) {
		i--;
		mih_remove_slot(&grp->slots[i]);
	}
	list_del_init(&grp->node);
	kfree(grp->slots);
	grp->slots = NULL;
	grp->count = 0;
	WRITE_ONCE(grp->installed, false);
}

int mih_hook_init(void)
{
	struct hk_env env = HK_ENV_INIT;
	int err;

	mutex_lock(&mih_hook_lock);
	if (mih_hook_initialized) {
		mutex_unlock(&mih_hook_lock);
		return 0;
	}
	if (!mih_sym_ready()) {
		mutex_unlock(&mih_hook_lock);
		return -ENODEV;
	}

	env.resolve = mih_sym_resolve;
	err = hk_env_init(&env);
	if (err && err != -EALREADY) {
		mutex_unlock(&mih_hook_lock);
		pr_err("[madeinheaven] hookern v2 env init failed: %d\n", err);
		return err;
	}

	mih_hook_initialized = true;
	mutex_unlock(&mih_hook_lock);
	return 0;
}

void mih_hook_exit(void)
{
	struct mih_hook_group *grp;

	mutex_lock(&mih_hook_lock);
	if (!mih_hook_initialized) {
		mutex_unlock(&mih_hook_lock);
		return;
	}
	while (!list_empty(&mih_hook_groups)) {
		grp = list_first_entry(&mih_hook_groups,
				       struct mih_hook_group, node);
		pr_warn("[madeinheaven] removing dangling hook group %s on exit\n",
			grp->name ? grp->name : "unknown");
		mih_cleanup_group_locked(grp);
	}
	hk_env_exit();
	hk_env_wait_exit();
	mih_blacklist_cleared = false;
	mih_hook_initialized = false;
	mutex_unlock(&mih_hook_lock);
}

bool mih_hook_ready(void)
{
	return READ_ONCE(mih_hook_initialized);
}

int mih_hook_install(struct mih_hook_group *grp,
		     const struct mih_hook_spec *specs,
		     unsigned int count)
{
	struct mih_hook_slot *slots;
	unsigned int inline_cnt = 0;
	unsigned int kprobe_cnt = 0;
	unsigned int kretprobe_cnt = 0;
	unsigned int skipped_cnt = 0;
	unsigned int i;
	int err;

	if (!grp || !specs || !count) {
		return -EINVAL;
	}

	mutex_lock(&mih_hook_lock);
	if (!mih_hook_initialized) {
		mutex_unlock(&mih_hook_lock);
		return -ENODEV;
	}
	if (grp->installed) {
		mutex_unlock(&mih_hook_lock);
		return 0;
	}

	slots = kcalloc(count, sizeof(*slots), GFP_KERNEL);
	if (!slots) {
		mutex_unlock(&mih_hook_lock);
		return -ENOMEM;
	}

	for (i = 0; i < count; i++) {
		err = mih_install_slot(&slots[i], &specs[i]);
		if (err) {
			pr_err("[madeinheaven] hook group %s failed on %s: %d\n",
			       grp->name ? grp->name : "unknown",
			       mih_sym_name(specs[i].sym) ?
			       mih_sym_name(specs[i].sym) : "unknown",
			       err);
			while (i > 0) {
				i--;
				mih_remove_slot(&slots[i]);
			}
			kfree(slots);
			mutex_unlock(&mih_hook_lock);
			return err;
		}
		if (!slots[i].active) {
			skipped_cnt++;
		} else if (slots[i].hook.mode == HK_HOOK_INLINE) {
			inline_cnt++;
		} else if (slots[i].hook.mode == HK_HOOK_KPROBE) {
			kprobe_cnt++;
		} else if (slots[i].hook.mode == HK_HOOK_KRETPROBE) {
			kretprobe_cnt++;
		}
	}

	INIT_LIST_HEAD(&grp->node);
	grp->slots = slots;
	grp->count = count;
	WRITE_ONCE(grp->installed, true);
	list_add_tail(&grp->node, &mih_hook_groups);
	mutex_unlock(&mih_hook_lock);

	pr_info("[madeinheaven] hook %s: inline=%u kprobe=%u kretprobe=%u skipped=%u\n",
		grp->name ? grp->name : "unknown",
		inline_cnt, kprobe_cnt, kretprobe_cnt, skipped_cnt);
	return 0;
}

void mih_hook_remove(struct mih_hook_group *grp)
{
	if (!grp) {
		return;
	}
	mutex_lock(&mih_hook_lock);
	mih_cleanup_group_locked(grp);
	mutex_unlock(&mih_hook_lock);
}

bool mih_hook_active(const struct mih_hook_group *grp)
{
	return grp && READ_ONCE(grp->installed);
}

unsigned long mih_hook_missed(const struct mih_hook_group *grp)
{
	unsigned long missed = 0;
	unsigned int i;

	if (!grp || !READ_ONCE(grp->installed) || !grp->slots) {
		return 0;
	}
	for (i = 0; i < grp->count; i++) {
		const struct mih_hook_slot *slot = &grp->slots[i];

		if (!slot->active) {
			continue;
		}
		if (slot->hook.mode == HK_HOOK_KPROBE) {
			missed += READ_ONCE(slot->hook.u.kp.kp.kp.nmissed);
		} else if (slot->hook.mode == HK_HOOK_KRETPROBE) {
			missed += READ_ONCE(slot->hook.u.krp.rp.nmissed) +
				  READ_ONCE(slot->hook.u.krp.rp.kp.nmissed);
		}
	}
	return missed;
}

int mih_hook_patch_text(void **addrs, const u32 *insns, unsigned int count)
{
	unsigned int i;
	int err;

	if (!READ_ONCE(mih_hook_initialized) || !addrs || !insns || !count) {
		return -EINVAL;
	}
	for (i = 0; i < count; i++) {
		if (!addrs[i] || ((unsigned long)addrs[i] & 3UL)) {
			return -EINVAL;
		}
	}
	for (i = 0; i < count; i++) {
		err = hk_write_kernel(addrs[i], &insns[i], sizeof(u32));
		if (err) {
			return err;
		}
	}
	return 0;
}
