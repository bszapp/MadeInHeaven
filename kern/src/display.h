// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_DISPLAY_H
#define MIH_DISPLAY_H

#include <linux/types.h>

int mih_display_start(void);
void mih_display_stop(void);
void mih_display_inc_native_call(void);
int mih_display_status(char *buffer, size_t size);

#endif
