// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/types.h>

#include "guard.h"

/*
 * 6.18 is not supported yet because sp_el0 and tpidrro_el0 split KMI ABI
 * reject mismatched kernels with ENOEXEC before stack protector or current
 * reads so anyone testing unverified 6.18 builds can resolve the KMI mismatch
 */

static bool mih_is_kernel_va(unsigned long val)
{
	return val && val != ~0UL && (val & (1UL << 55)) && !(val & 7UL);
}

static int __init mih_guard_abi(void)
{
#ifdef CONFIG_ARM64
	unsigned long sp_el0 = 0;
	unsigned long tp_el0 = 0;
	bool sp_kva;
	bool tp_kva;

	asm volatile("mrs %0, sp_el0" : "=r" (sp_el0));
	asm volatile("mrs %0, tpidrro_el0" : "=r" (tp_el0));

	sp_kva = mih_is_kernel_va(sp_el0);
	tp_kva = mih_is_kernel_va(tp_el0);

#ifdef MIH_CURRENT_TPIDRRO_EL0
	if (!tp_kva) {
		pr_err("[madeinheaven] KMI ABI mismatch: built for tpidrro_el0, kernel uses sp_el0 (sp=0x%lx tp=0x%lx)\n",
		       sp_el0, tp_el0);
		return -ENOEXEC;
	}
#else
	if (!sp_kva || tp_kva) {
		pr_err("[madeinheaven] KMI ABI mismatch: built for sp_el0, kernel uses tpidrro_el0 (sp=0x%lx tp=0x%lx)\n",
		       sp_el0, tp_el0);
		return -ENOEXEC;
	}
#endif
#endif
	return 0;
}

static int __init mih_entry(void)
{
	int err;

	err = mih_guard_abi();
	if (err) {
		return err;
	}
	return mih_main_init();
}

module_init(mih_entry);
