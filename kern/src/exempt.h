// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_EXEMPT_H
#define MIH_EXEMPT_H

#include <linux/pid.h>
#include <linux/types.h>

#include "wire.h"

int mih_exempt_init(void);
void mih_exempt_exit(void);
void mih_exempt_release(void);

bool mih_exempt_ui_current(void);
bool mih_exempt_display_pid(const struct pid *pid);
bool mih_exempt_audio_pid(const struct pid *pid);
bool mih_exempt_physical_pid(const struct pid *pid);
bool mih_exempt_physical_current(void);

int mih_exempt_set_refresh(bool enabled);
bool mih_exempt_refresh_enabled(void);
struct pid *mih_exempt_display_sf(void);
struct pid *mih_exempt_display_hwc(void);
int mih_exempt_register_display(pid_t number, bool hwc);

int mih_exempt_set_audio(bool enabled);
bool mih_exempt_audio_enabled(void);
bool mih_exempt_audio_attached(void);
int mih_exempt_register_audio(pid_t number, bool backend);
bool mih_exempt_is_audio_service(const struct pid *tgid);
void mih_exempt_set_audio_report(const struct cm_audio_wire *report);
void mih_exempt_get_audio_report(struct cm_audio_wire *report,
				 unsigned int *backends,
				 pid_t *service_pid);

int mih_exempt_register_ui(pid_t number);
bool mih_exempt_is_ui_process(const struct pid *tgid);
int mih_exempt_add_ui_thread(void);
void mih_exempt_set_ui_report(const struct cm_ui_report *report);
void mih_exempt_get_ui_report(struct cm_ui_report *report, pid_t *ui_pid);
void mih_exempt_set_ui_helper_result(int result);
int mih_exempt_get_ui_helper_result(void);

int mih_exempt_audio_status(char *text, size_t size);
int mih_exempt_ui_status(char *text, size_t size);

#endif
