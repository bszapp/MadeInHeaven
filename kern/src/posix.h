// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_POSIX_H
#define MIH_POSIX_H

#include <linux/types.h>

int mih_posix_start(void);
void mih_posix_stop(void);
void mih_posix_futex_retime(void);

s64 mih_posix_reads(void);
s64 mih_posix_waits(void);
s64 mih_posix_rejected(void);
s64 mih_posix_wait_rejected(void);
s64 mih_posix_futex_retimed(void);
s64 mih_posix_futex_early(void);
unsigned long mih_posix_missed(void);

#endif
