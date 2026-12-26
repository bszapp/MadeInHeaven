// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include "math.h"

u64 mih_magnitude(s64 value)
{
	return value < 0 ? 0ULL - (u64)value : (u64)value;
}

/* Avoid compiler runtime helpers for 128 bit division in kernel module */
bool mih_divide_wide(unsigned __int128 value, u64 divisor, u64 *result)
{
	u64 high;
	u64 low;
	u64 quotient = 0;
	unsigned int bit;

	if (!divisor || !result) {
		return false;
	}
	high = (u64)(value >> 64);
	low = (u64)value;
	if (!high) {
		*result = low / divisor;
		return true;
	}
	if (high >= divisor) {
		return false;
	}
	for (bit = 64; bit--;) {
		bool carry = (high >> 63) != 0;

		high = (high << 1) | ((low >> bit) & 1ULL);
		if (carry || high >= divisor) {
			high -= divisor;
			quotient |= 1ULL << bit;
		}
	}
	*result = quotient;
	return true;
}

bool mih_signed_scale(s64 value, u64 multiplier, u64 divisor,
		      bool reverse, s64 *result)
{
	u64 magnitude = 0;
	bool negative;
	u64 limit;

	if (!result) {
		return false;
	}
	negative = (value < 0) != reverse;
	limit = negative ? (1ULL << 63) : ((1ULL << 63) - 1ULL);
	if (!mih_divide_wide((unsigned __int128)mih_magnitude(value) * multiplier,
			     divisor, &magnitude) ||
	    magnitude > limit) {
		return false;
	}
	*result = negative ? (s64)(0ULL - magnitude) : (s64)magnitude;
	return true;
}

bool mih_rate_is_one(s64 numerator, u64 denominator)
{
	return numerator > 0 && (u64)numerator == denominator;
}

bool mih_forward_delta(s64 value, s64 numerator, u64 denominator, s64 *result)
{
	return mih_signed_scale(value, mih_magnitude(numerator), denominator,
				numerator < 0, result);
}
