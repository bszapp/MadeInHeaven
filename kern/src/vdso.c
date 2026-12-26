// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/clocksource.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "clock.h"
#include "compat.h"
#include "hook.h"
#include "layout.h"
#include "sym.h"
#include "vdso.h"

#define MIH_VDSO_PATCHES_MAX 4

struct mih_vdso_patch {
	void *addr;
	u32 orig;
	u32 repl;
};

static struct mih_vdso_patch mih_gate_patches[MIH_VDSO_PATCHES_MAX];
static unsigned int mih_gate_patch_count;
static bool mih_gate_active;

static struct clocksource *mih_shared_cs;
static enum vdso_clock_mode mih_orig_mode;
static void *mih_live_tk;
static s64 mih_off_real;
static s64 mih_off_boot;
static s64 mih_off_tai;
static bool mih_coarse_ok;

static atomic64_t mih_entries = ATOMIC64_INIT(0);
static atomic64_t mih_mapped = ATOMIC64_INIT(0);
static atomic64_t mih_returns = ATOMIC64_INIT(0);

static void mih_vsyscall_on_entry(void *tk)
{
	u8 *tkr_mono;
	struct clocksource *cs = NULL;
	s64 offs_real = 0;
	s64 offs_boot = 0;
	s64 offs_tai = 0;
	enum vdso_clock_mode *mode_ptr;

	atomic64_inc(&mih_entries);
	if (!tk || !mih_layout_vdso_ok()) {
		return;
	}

	WRITE_ONCE(mih_live_tk, tk);
	tkr_mono = mih_layout_ptr(tk, MIH_F_TK_TKR_MONO);
	if (tkr_mono &&
	    !mih_layout_read(tkr_mono, MIH_F_TKR_CLOCK, &cs, sizeof(cs)) && cs) {
		mode_ptr = mih_layout_ptr(cs, MIH_F_CS_VDSO_MODE);
		if (mode_ptr) {
			if (!READ_ONCE(mih_shared_cs)) {
				mih_orig_mode = READ_ONCE(*mode_ptr);
				WRITE_ONCE(mih_shared_cs, cs);
			}
			WRITE_ONCE(*mode_ptr, VDSO_CLOCKMODE_NONE);
		}
	}

	if (!mih_layout_read(tk, MIH_F_TK_OFFS_REAL, &offs_real, sizeof(offs_real))) {
		WRITE_ONCE(mih_off_real, offs_real);
	}
	if (!mih_layout_read(tk, MIH_F_TK_OFFS_BOOT, &offs_boot, sizeof(offs_boot))) {
		WRITE_ONCE(mih_off_boot, offs_boot);
	}
	if (!mih_layout_read(tk, MIH_F_TK_OFFS_TAI, &offs_tai, sizeof(offs_tai))) {
		WRITE_ONCE(mih_off_tai, offs_tai);
	}

	if (mih_clock_snapshot().active) {
		atomic64_inc(&mih_mapped);
	}
	WRITE_ONCE(mih_coarse_ok, true);
	atomic64_inc(&mih_returns);
}
NOKPROBE_SYMBOL(mih_vsyscall_on_entry);

static int mih_vsyscall_decide(struct hk_inline_regs *regs, void *arg)
{
	(void)arg;
	mih_vsyscall_on_entry((void *)regs->x[0]);
	return 0;
}

static int mih_vsyscall_enter(struct kprobe *probe, struct pt_regs *regs)
{
	(void)probe;
	mih_vsyscall_on_entry((void *)mih_regs_arg(regs, 0));
	return 0;
}
NOKPROBE_SYMBOL(mih_vsyscall_enter);

static bool mih_elf64_find_sym(unsigned long base, unsigned long end,
			       const char *target, unsigned long *sym_start,
			       unsigned long *sym_end)
{
	const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)base;
	const Elf64_Shdr *shdrs;
	unsigned long size = end - base;
	unsigned int i;

	if (size < sizeof(*ehdr) || memcmp(ehdr->e_ident, ELFMAG, SELFMAG) ||
	    ehdr->e_machine != EM_AARCH64 || !ehdr->e_shoff ||
	    ehdr->e_shentsize != sizeof(Elf64_Shdr) ||
	    ehdr->e_shoff + (unsigned long)ehdr->e_shnum * sizeof(Elf64_Shdr) > size) {
		return false;
	}
	shdrs = (const Elf64_Shdr *)(base + ehdr->e_shoff);
	for (i = 0; i < ehdr->e_shnum; i++) {
		const Elf64_Sym *syms;
		const char *strs;
		unsigned long count;
		unsigned int j;

		if (shdrs[i].sh_type != SHT_DYNSYM ||
		    shdrs[i].sh_link >= ehdr->e_shnum ||
		    shdrs[i].sh_offset + shdrs[i].sh_size > size) {
			continue;
		}
		strs = (const char *)(base + shdrs[shdrs[i].sh_link].sh_offset);
		if (shdrs[shdrs[i].sh_link].sh_offset +
		    shdrs[shdrs[i].sh_link].sh_size > size) {
			continue;
		}
		syms = (const Elf64_Sym *)(base + shdrs[i].sh_offset);
		count = shdrs[i].sh_size / sizeof(*syms);
		for (j = 0; j < count; j++) {
			if (syms[j].st_name >= shdrs[shdrs[i].sh_link].sh_size) {
				continue;
			}
			if (!strcmp(strs + syms[j].st_name, target) &&
			    syms[j].st_size >= 8 &&
			    syms[j].st_value + syms[j].st_size <= size) {
				*sym_start = base + syms[j].st_value;
				*sym_end = *sym_start + syms[j].st_size;
				return true;
			}
		}
	}
	return false;
}

static bool mih_elf32_find_sym(unsigned long base, unsigned long end,
			       const char *target, unsigned long *sym_start,
			       unsigned long *sym_end)
{
	const Elf32_Ehdr *ehdr = (const Elf32_Ehdr *)base;
	const Elf32_Shdr *shdrs;
	unsigned long size = end - base;
	unsigned int i;

	if (size < sizeof(*ehdr) || memcmp(ehdr->e_ident, ELFMAG, SELFMAG) ||
	    ehdr->e_machine != EM_ARM || !ehdr->e_shoff ||
	    ehdr->e_shentsize != sizeof(Elf32_Shdr) ||
	    ehdr->e_shoff + (unsigned long)ehdr->e_shnum * sizeof(Elf32_Shdr) > size) {
		return false;
	}
	shdrs = (const Elf32_Shdr *)(base + ehdr->e_shoff);
	for (i = 0; i < ehdr->e_shnum; i++) {
		const Elf32_Sym *syms;
		const char *strs;
		unsigned long count;
		unsigned int j;

		if (shdrs[i].sh_type != SHT_DYNSYM ||
		    shdrs[i].sh_link >= ehdr->e_shnum ||
		    shdrs[i].sh_offset + shdrs[i].sh_size > size) {
			continue;
		}
		strs = (const char *)(base + shdrs[shdrs[i].sh_link].sh_offset);
		if (shdrs[shdrs[i].sh_link].sh_offset +
		    shdrs[shdrs[i].sh_link].sh_size > size) {
			continue;
		}
		syms = (const Elf32_Sym *)(base + shdrs[i].sh_offset);
		count = shdrs[i].sh_size / sizeof(*syms);
		for (j = 0; j < count; j++) {
			unsigned long off = syms[j].st_value & ~1UL;

			if (syms[j].st_name >= shdrs[shdrs[i].sh_link].sh_size) {
				continue;
			}
			if (!strcmp(strs + syms[j].st_name, target) &&
			    syms[j].st_size >= 6 &&
			    off + syms[j].st_size <= size) {
				*sym_start = base + off;
				*sym_end = *sym_start + syms[j].st_size;
				return true;
			}
		}
	}
	return false;
}

static bool mih_scan_arm64_coarse(unsigned long start, unsigned long end,
				  struct mih_vdso_patch *out)
{
	unsigned long addr;
	unsigned int matches = 0;

	for (addr = start; addr + 8 <= end; addr += 4) {
		u32 insn = READ_ONCE(*(const u32 *)addr);
		u32 next = READ_ONCE(*(const u32 *)(addr + 4));

		if ((insn & 0x7ffffc1fU) == 0x727b041fU &&
		    (next & 0xff00001fU) == 0x54000000U) {
			u32 rn = (insn >> 5) & 0x1fU;

			out->addr = (void *)addr;
			out->orig = insn;
			out->repl = (insn & 0x80000000U ? 0xeb00001fU : 0x6b00001fU) |
				    (rn << 16) | (rn << 5);
			matches++;
		}
	}
	return matches == 1;
}

static bool mih_scan_thumb_coarse(unsigned long start, unsigned long end,
				  struct mih_vdso_patch *out)
{
	unsigned long addr;
	unsigned int matches = 0;

	for (addr = start; addr + 6 <= end; addr += 2) {
		u16 hw0 = READ_ONCE(*(const u16 *)addr);
		u16 hw1 = READ_ONCE(*(const u16 *)(addr + 2));
		u16 hw2 = READ_ONCE(*(const u16 *)(addr + 4));

		if ((hw0 & 0xfff0U) == 0xf010U && hw1 == 0x0f60U &&
		    (hw2 & 0xff00U) == 0xd000U) {
			u32 rn = hw0 & 0x000fU;

			if ((addr & 3UL) != 0) {
				continue;
			}
			out->addr = (void *)addr;
			out->orig = ((u32)hw1 << 16) | hw0;
			out->repl = ((0x0f00U | rn) << 16) | (0xebb0U | rn);
			matches++;
		}
	}
	return matches == 1;
}

static int mih_gate_apply(bool enable)
{
	void *addrs[MIH_VDSO_PATCHES_MAX];
	u32 insns[MIH_VDSO_PATCHES_MAX];
	unsigned int i;
	int err;

	if (!mih_gate_patch_count) {
		return 0;
	}
	for (i = 0; i < mih_gate_patch_count; i++) {
		addrs[i] = mih_gate_patches[i].addr;
		insns[i] = enable ? mih_gate_patches[i].repl :
				    mih_gate_patches[i].orig;
	}
	err = mih_hook_patch_text(addrs, insns, mih_gate_patch_count);
	if (err) {
		return err;
	}
	for (i = 0; i < mih_gate_patch_count; i++) {
		if (READ_ONCE(*(const u32 *)mih_gate_patches[i].addr) != insns[i]) {
			return -EIO;
		}
	}
	mih_gate_active = enable;
	return 0;
}

static int mih_setup_vdso_gates(void)
{
	unsigned long native = mih_sym_addr(MIH_SYM_VDSO_START);
	unsigned long native_end = mih_sym_addr(MIH_SYM_VDSO_END);
	unsigned long compat = mih_sym_addr(MIH_SYM_VDSO32_START);
	unsigned long compat_end = mih_sym_addr(MIH_SYM_VDSO32_END);
	unsigned long fn_start = 0;
	unsigned long fn_end = 0;
	struct mih_vdso_patch patch;
	int err;

	mih_gate_patch_count = 0;
	if (!native || native_end <= native) {
		return -ELIBBAD;
	}
	if (mih_elf64_find_sym(native, native_end, "__kernel_clock_gettime",
			       &fn_start, &fn_end) &&
	    mih_scan_arm64_coarse(fn_start, fn_end, &patch)) {
		mih_gate_patches[mih_gate_patch_count++] = patch;
	} else {
		pr_warn("[madeinheaven] arm64 vdso coarse gate pattern not found\n");
	}

	if (compat && compat_end > compat) {
		if (mih_elf32_find_sym(compat, compat_end, "__vdso_clock_gettime",
				       &fn_start, &fn_end) &&
		    mih_scan_thumb_coarse(fn_start, fn_end, &patch)) {
			mih_gate_patches[mih_gate_patch_count++] = patch;
		}
		if (mih_elf32_find_sym(compat, compat_end, "__vdso_clock_gettime64",
				       &fn_start, &fn_end) &&
		    mih_scan_thumb_coarse(fn_start, fn_end, &patch)) {
			mih_gate_patches[mih_gate_patch_count++] = patch;
		}
	}

	if (!mih_gate_patch_count) {
		return 0;
	}
	err = mih_gate_apply(true);
	if (err) {
		int restore = mih_gate_apply(false);

		pr_err("[madeinheaven] vdso gate patch failed=%d rollback=%d\n",
		       err, restore);
		return err;
	}
	pr_info("[madeinheaven] vdso gates patched: %u\n", mih_gate_patch_count);
	return 0;
}

static const struct mih_hook_spec mih_vsyscall_specs[] = {
	MIH_HOOK_ENTRY_SPEC(MIH_SYM_UPDATE_VSYSCALL, mih_vsyscall_decide,
			    mih_vsyscall_enter, NULL, MIH_HOOK_F_SKIP_PAD),
};

static struct mih_hook_group mih_vsyscall_hook = MIH_HOOK_GROUP_INIT("vdso");

int mih_vdso_start(void)
{
	int err;

	err = mih_hook_install(&mih_vsyscall_hook, mih_vsyscall_specs,
			       ARRAY_SIZE(mih_vsyscall_specs));
	if (err) {
		return err;
	}

	err = mih_setup_vdso_gates();
	if (err) {
		mih_vdso_stop();
		return err;
	}
	return 0;
}

void mih_vdso_stop(void)
{
	struct clocksource *cs = READ_ONCE(mih_shared_cs);
	enum vdso_clock_mode *mode_ptr;

	if (mih_gate_active) {
		int err = mih_gate_apply(false);

		if (err) {
			pr_err("[madeinheaven] vdso gate restore failed: %d\n", err);
		}
	}
	mih_hook_remove(&mih_vsyscall_hook);
	if (cs && mih_layout_ok(MIH_F_CS_VDSO_MODE)) {
		mode_ptr = mih_layout_ptr(cs, MIH_F_CS_VDSO_MODE);
		if (mode_ptr) {
			WRITE_ONCE(*mode_ptr, mih_orig_mode);
		}
	}
}

bool mih_vdso_coarse_valid(void)
{
	return READ_ONCE(mih_coarse_ok);
}

bool mih_vdso_gate_active(void)
{
	return READ_ONCE(mih_gate_active);
}

struct clocksource *mih_vdso_shared_clocksource(void)
{
	return READ_ONCE(mih_shared_cs);
}

int mih_vdso_original_mode(void)
{
	return (int)mih_orig_mode;
}

int mih_vdso_current_mode(void)
{
	struct clocksource *cs = READ_ONCE(mih_shared_cs);
	enum vdso_clock_mode *mode_ptr;

	if (!cs || !mih_layout_ok(MIH_F_CS_VDSO_MODE)) {
		return -1;
	}
	mode_ptr = mih_layout_ptr(cs, MIH_F_CS_VDSO_MODE);
	return mode_ptr ? (int)READ_ONCE(*mode_ptr) : -1;
}

void *mih_vdso_live_tk(void)
{
	return READ_ONCE(mih_live_tk);
}

s64 mih_vdso_real_offset(void)
{
	return READ_ONCE(mih_off_real);
}

s64 mih_vdso_boot_offset(void)
{
	return READ_ONCE(mih_off_boot);
}

s64 mih_vdso_tai_offset(void)
{
	return READ_ONCE(mih_off_tai);
}

s64 mih_vdso_entries(void)
{
	return atomic64_read(&mih_entries);
}

s64 mih_vdso_mapped(void)
{
	return atomic64_read(&mih_mapped);
}

s64 mih_vdso_returns(void)
{
	return atomic64_read(&mih_returns);
}

unsigned long mih_vdso_missed(void)
{
	return mih_hook_missed(&mih_vsyscall_hook);
}
