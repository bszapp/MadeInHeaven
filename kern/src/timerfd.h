// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_TIMERFD_H
#define MIH_TIMERFD_H

#include <linux/fs.h>
#include <linux/types.h>

int mih_timerfd_start(void);
void mih_timerfd_stop(void);
void mih_timerfd_retime(void);
void mih_timerfd_reset_after_handoff(s64 now);

const struct file_operations *mih_timerfd_fops(void);
bool mih_timerfd_layout_valid(void);
int mih_timerfd_status(char *buffer, size_t size);
int mih_ipc_status(char *buffer, size_t size);

#endif
