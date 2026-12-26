// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_WIRE_H
#define MIH_WIRE_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define CM_AUDIO_ABI 1
#define CM_AUDIO_ENABLED 1U
#define CM_AUDIO_ATTACHED 2U

struct cm_audio_wire {
	__u32 version;
	__u32 flags;
	__s64 numerator;
	__u64 denominator;
	__u64 generation;
	__s64 physical_ns;
	__s64 virtual_ns;
	__u64 calls;
	__u64 logical_frames;
	__u64 physical_frames;
	__u64 errors;
	__u64 unsupported;
	__u32 streams;
	__u32 reserved;
};

#define CM_AUDIO_GET _IOR('C', 0x50, struct cm_audio_wire)
#define CM_AUDIO_REPORT _IOW('C', 0x51, struct cm_audio_wire)

struct cm_ui_command {
	char text[96];
};

struct cm_ui_report {
	__s32 state;
	__s32 layer;
	char detail[160];
};

#define CM_UI_THREAD _IO('C', 0x60)
#define CM_UI_COMMAND _IOW('C', 0x61, struct cm_ui_command)
#define CM_UI_REPORT _IOW('C', 0x62, struct cm_ui_report)

#define MIH_SC_CMD_EXEC 0x2001
#define MIH_SC_CMD_STATUS 0x2002
#define MIH_SC_CMD_AUDIO_GET 0x2003
#define MIH_SC_CMD_AUDIO_REPORT 0x2004
#define MIH_SC_CMD_UI_THREAD 0x2005
#define MIH_SC_CMD_UI_REPORT 0x2006

#endif
