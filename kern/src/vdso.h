// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_VDSO_H
#define MIH_VDSO_H

#include <linux/types.h>

int mih_vdso_start(void);
void mih_vdso_stop(void);

bool mih_vdso_coarse_valid(void);
bool mih_vdso_gate_active(void);
struct clocksource *mih_vdso_shared_clocksource(void);
int mih_vdso_original_mode(void);
int mih_vdso_current_mode(void);
void *mih_vdso_live_tk(void);

s64 mih_vdso_real_offset(void);
s64 mih_vdso_boot_offset(void);
s64 mih_vdso_tai_offset(void);

s64 mih_vdso_entries(void);
s64 mih_vdso_mapped(void);
s64 mih_vdso_returns(void);
unsigned long mih_vdso_missed(void);

#endif
