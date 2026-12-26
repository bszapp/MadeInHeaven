// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_CONTROL_H
#define MIH_CONTROL_H

#include <linux/types.h>

#include "wire.h"

int mih_control_init(const char *ui_helper_path);
void mih_control_stop(void);

ssize_t mih_control_exec(char *command, size_t length);
int mih_control_status(char *status, size_t capacity);

int mih_control_audio_get(struct cm_audio_wire *wire);
int mih_control_audio_report(const struct cm_audio_wire *wire);
long mih_control_ui_ioctl(unsigned int command, unsigned long argument);

#endif
