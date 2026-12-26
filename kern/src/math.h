// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#ifndef MIH_MATH_H
#define MIH_MATH_H

#include <linux/types.h>

u64 mih_magnitude(s64 value);
bool mih_divide_wide(unsigned __int128 value, u64 divisor, u64 *result);
bool mih_signed_scale(s64 value, u64 multiplier, u64 divisor,
		      bool reverse, s64 *result);
bool mih_rate_is_one(s64 numerator, u64 denominator);
bool mih_forward_delta(s64 value, s64 numerator, u64 denominator, s64 *result);

#endif
