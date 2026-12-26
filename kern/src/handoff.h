// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_HANDOFF_H
#define MIH_HANDOFF_H

#include <linux/types.h>

int mih_handoff_prepare(void);
int mih_handoff_run(bool apply);
int mih_handoff(void);
int mih_handoff_status(char *buffer, size_t size);

#endif
