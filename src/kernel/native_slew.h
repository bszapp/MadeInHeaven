/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MADEINHEAVEN_NATIVE_SLEW_H
#define MADEINHEAVEN_NATIVE_SLEW_H

#include <linux/pm_wakeup.h>

/* Android 12 / 5.10 private timekeeping ABI, checked before any write.
 * Keep the source counter untouched. Mono and raw gain the same deficit;
 * realtime and TAI get that deficit back at each timekeeper publication. */
static struct {
    struct clocksource *clock;
    u64 mask, first, want_cycles, interval, calendar_ns;
    u32 shift, sub;
    int error;
    bool running;
    unsigned long second_overflow, ntp_get_next_leap, clock_was_set_delayed;
    int *suspended;
} cm_slew;
static struct wakeup_source *cm_slew_awake;
static s64 cm_slew_target_ns, cm_slew_applied_ns;

struct cm_slew_request {
    struct cm_shadow_segment *segment;
    s64 offset;
    bool check;
};

static void cm_slew_prepare(void)
{
    cm_slew.suspended = (void *)cm_lookup("timekeeping_suspended");
    cm_slew.second_overflow = cm_lookup("second_overflow");
    cm_slew.ntp_get_next_leap = cm_lookup("ntp_get_next_leap");
    cm_slew.clock_was_set_delayed = cm_lookup("clock_was_set_delayed");
}

static u64 cm_slew_cycles(u64 cycle)
{
    return (cycle - cm_slew.first) & cm_slew.mask;
}

static u64 cm_slew_deficit(u64 cycles)
{
    return ((unsigned __int128)cycles * cm_slew.sub) >> cm_slew.shift;
}

static bool cm_slew_has_bias(const struct timekeeper *tk)
{
    return tk->tkr_mono.clock == cm_slew.clock &&
           tk->tkr_raw.clock == cm_slew.clock &&
           tk->tkr_mono.shift == cm_slew.shift && tk->tkr_raw.shift == cm_slew.shift &&
           tk->tkr_raw.mult == cm_slew.clock->mult - cm_slew.sub &&
           tk->raw_interval == tk->tkr_raw.mult * tk->cycle_interval &&
           tk->xtime_interval == tk->tkr_mono.mult * tk->cycle_interval;
}

static void cm_slew_runtime_base(struct timekeeper *tk)
{
    u64 seconds = tk->xtime_sec + tk->wall_to_monotonic.tv_sec;
    u64 nsecs = tk->wall_to_monotonic.tv_nsec;

    tk->tkr_mono.base = seconds * NSEC_PER_SEC + nsecs;
    tk->ktime_sec = seconds + (nsecs + (tk->tkr_mono.xtime_nsec >> tk->tkr_mono.shift) >=
                               NSEC_PER_SEC);
    tk->tkr_raw.base = tk->raw_sec * NSEC_PER_SEC;
}

/* The timekeeper and its shadow are both protected by timekeeper_lock here.
 * Mirror accumulate_nsecs_to_secs, including its NTP/leap bookkeeping. */
static void __nocfi cm_slew_normalize_wall(struct timekeeper *tk)
{
    int (*second)(time64_t) = (void *)cm_slew.second_overflow;
    ktime_t (*next_leap)(void) = (void *)cm_slew.ntp_get_next_leap;
    void (*notify)(void) = (void *)cm_slew.clock_was_set_delayed;
    u64 limit = (u64)NSEC_PER_SEC << tk->tkr_mono.shift;

    while (tk->tkr_mono.xtime_nsec >= limit) {
        int leap;

        tk->tkr_mono.xtime_nsec -= limit;
        tk->xtime_sec++;
        if (tk->skip_second_overflow) {
            tk->skip_second_overflow = 0;
            continue;
        }
        leap = second(tk->xtime_sec);
        if (unlikely(leap)) {
            tk->xtime_sec += leap;
            tk->wall_to_monotonic.tv_sec -= leap;
            tk->offs_real += (s64)leap * NSEC_PER_SEC;
            tk->tai_offset -= leap;
            tk->clock_was_set_seq++;
            notify();
        }
    }
    tk->next_leap_ktime = next_leap();
    if (tk->next_leap_ktime != KTIME_MAX)
        tk->next_leap_ktime -= tk->offs_real;
}

static void cm_slew_calendar(struct timekeeper *tk, u64 ns)
{
    /* Usually only a fraction of a millisecond. Split seconds before shifting. */
    u32 rem;
    u64 secs = div_u64_rem(ns, NSEC_PER_SEC, &rem);

    while (secs--) {
        tk->tkr_mono.xtime_nsec += (u64)NSEC_PER_SEC << tk->tkr_mono.shift;
        cm_slew_normalize_wall(tk);
    }
    tk->tkr_mono.xtime_nsec += (u64)rem << tk->tkr_mono.shift;
    tk->wall_to_monotonic = timespec64_sub(tk->wall_to_monotonic, ns_to_timespec64(ns));
    tk->offs_real += ns;
    tk->offs_tai = tk->offs_real + (s64)tk->tai_offset * NSEC_PER_SEC;
    tk->clock_was_set_seq++;
    cm_slew_normalize_wall(tk);
    tk->offs_tai = tk->offs_real + (s64)tk->tai_offset * NSEC_PER_SEC;
    cm_slew_runtime_base(tk);
}

/* update_vsyscall entry: no sleeping, other clock reads, or shadow seq lock. */
static void cm_native_slew_tick(struct timekeeper *tk)
{
    u64 ns;

    if (likely(!READ_ONCE(cm_slew.running)))
        return;
    if (unlikely(!cm_slew_has_bias(tk) || READ_ONCE(*cm_slew.suspended))) {
        WRITE_ONCE(cm_slew.error, -EUCLEAN);
        return;
    }
    ns = cm_slew_deficit(cm_slew_cycles(tk->tkr_mono.cycle_last));
    if (unlikely(ns < cm_slew.calendar_ns || ns > S64_MAX)) {
        WRITE_ONCE(cm_slew.error, -EUCLEAN);
        return;
    }
    if (ns == cm_slew.calendar_ns)
        return;
    cm_slew_calendar(tk, ns - cm_slew.calendar_ns);
    WRITE_ONCE(cm_slew.calendar_ns, ns);
}
NOKPROBE_SYMBOL(cm_native_slew_tick);

static u64 __nocfi cm_slew_sample(const struct tk_read_base *base)
{
    return base->clock->read(base->clock) & base->mask;
}

/* Bind the old conversion to this exact sample before switching multipliers. */
static void cm_slew_forward(struct timekeeper *tk, u64 cycle, u64 elapsed)
{
    u64 rem, limit = (u64)NSEC_PER_SEC << tk->tkr_raw.shift;

    tk->tkr_mono.cycle_last = tk->tkr_raw.cycle_last = cycle;
    tk->tkr_mono.xtime_nsec += elapsed * tk->tkr_mono.mult;
    tk->raw_sec += div64_u64_rem(tk->tkr_raw.xtime_nsec + elapsed * tk->tkr_raw.mult,
                                 limit, &rem);
    tk->tkr_raw.xtime_nsec = rem;
    cm_slew_normalize_wall(tk);
}

/* Only under stop_machine, after the native seqcount write has finished. */
static void cm_slew_mapping(struct cm_shadow_segment *segment, s64 mono,
                            s64 offset, u32 num, u32 den, bool running)
{
    unsigned long flags;

    raw_spin_lock_irqsave(&cm_shadow_lock, flags);
    write_seqcount_begin(&cm_shadow_seq);
    segment->state = cm_shadow_state;
    cm_shadow_state.previous = segment;
    cm_shadow_state.anchor_ns = mono;
    cm_shadow_state.offset_ns = offset;
    cm_shadow_state.numerator = num;
    cm_shadow_state.denominator = den;
    cm_shadow_state.active = running || offset;
    cm_shadow_state.recovering = running;
    cm_shadow_state.generation++;
    write_seqcount_end(&cm_shadow_seq);
    raw_spin_unlock_irqrestore(&cm_shadow_lock, flags);
}

static int cm_slew_start(void *arg)
{
    struct cm_slew_request *request = arg;
    struct timekeeper *tk = &cm_native_core->tk;
    struct tk_read_base *mono = &tk->tkr_mono, *raw = &tk->tkr_raw;
    struct clocksource *clock = mono->clock;
    u64 now, cycles, interval, want, tick;
    u32 sub, normal;
    s64 anchor;
    unsigned long flags;

    if (!cm_slew.suspended || !cm_slew.second_overflow || !cm_slew.ntp_get_next_leap ||
        !cm_slew.clock_was_set_delayed || READ_ONCE(*cm_slew.suspended) ||
        IS_ENABLED(CONFIG_ARCH_USES_GETTIMEOFFSET) || !clock ||
        clock != cm_shared_clocksource || strcmp(clock->name, "arch_sys_counter") ||
        raw->clock != clock || raw->shift != mono->shift || raw->shift > 32 ||
        !raw->shift || raw->mult != clock->mult || raw->mask != mono->mask ||
        raw->cycle_last != mono->cycle_last || !tk->cycle_interval ||
        tk->xtime_interval != mono->mult * tk->cycle_interval ||
        tk->raw_interval != raw->mult * tk->cycle_interval || request->offset >= 0)
        return -EOPNOTSUPP;
    sub = raw->mult / 10;
    normal = mono->mult;
    interval = sub * tk->cycle_interval;
    tick = tk->ntp_tick >> tk->ntp_error_shift;
    if (!sub || normal <= sub || tick <= interval ||
        (__int128)tick <= (__int128)tk->xtime_remainder + interval ||
        !cm_divide_wide(((unsigned __int128)cm_magnitude(request->offset) << raw->shift) +
                        sub - 1, sub, &want) || !want || want > raw->mask / 4)
        return -ERANGE;
    if (request->check)
        return 0;

    raw_spin_lock_irqsave(cm_native_time_lock, flags);
    now = cm_slew_sample(mono);
    cycles = (now - mono->cycle_last) & mono->mask;
    if (unlikely(cycles > clock->max_cycles)) {
        raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
        return -ERANGE;
    }
    write_seqcount_begin(&cm_native_core->seq);
    cm_slew_forward(tk, now, cycles);
    cm_slew.clock = clock;
    cm_slew.mask = raw->mask;
    cm_slew.first = now;
    cm_slew.shift = raw->shift;
    cm_slew.sub = sub;
    cm_slew.interval = interval;
    cm_slew.want_cycles = want;
    cm_slew.calendar_ns = 0;
    cm_slew.error = 0;
    cm_slew_target_ns = request->offset;
    cm_slew_applied_ns = 0;
    mono->mult -= sub;
    raw->mult -= sub;
    tk->xtime_interval -= interval;
    tk->raw_interval -= interval;
    /* Hit the same NTP error and frequency update equations despite the bias. */
    tk->xtime_remainder += interval;
    WRITE_ONCE(cm_slew.running, true);
    cm_native_publish(tk);
    anchor = mono->base + (mono->xtime_nsec >> mono->shift);
    write_seqcount_end(&cm_native_core->seq);
    raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
    cm_slew_mapping(request->segment, anchor, request->offset, normal, normal - sub, true);
    return 0;
}

static int cm_slew_end(void *arg)
{
    struct cm_slew_request *request = arg;
    struct timekeeper *tk = &cm_native_core->tk;
    struct tk_read_base *mono = &tk->tkr_mono, *raw = &tk->tkr_raw;
    s64 anchor, remaining = 0;
    u64 now, cycles, deficit, elapsed, excess, rem;
    unsigned long flags;
    int result = READ_ONCE(cm_slew.error);

    raw_spin_lock_irqsave(cm_native_time_lock, flags);
    now = cm_slew_sample(mono);
    cycles = cm_slew_cycles(now);
    if (!cm_slew_has_bias(tk)) {
        /* A clocksource reinitialization has already dropped our rate change. */
        WRITE_ONCE(cm_slew.running, false);
        remaining = request->offset + (s64)cm_slew.calendar_ns;
        cm_slew_applied_ns = -(s64)cm_slew.calendar_ns;
        anchor = mono->base + ((mono->xtime_nsec +
            ((now - mono->cycle_last) & mono->mask) * mono->mult) >> mono->shift);
        result = -EUCLEAN;
        goto unmap;
    }
    if (cycles < cm_slew.want_cycles && !result) {
        raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
        return -EAGAIN;
    }
    elapsed = (now - mono->cycle_last) & mono->mask;
    if (elapsed > cm_slew.clock->max_cycles || READ_ONCE(*cm_slew.suspended)) {
        raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
        return -EAGAIN;
    }
    deficit = cm_slew_deficit(cycles);
    write_seqcount_begin(&cm_native_core->seq);
    cm_slew_forward(tk, now, elapsed);
    cm_native_slew_tick(tk);
    if (unlikely(READ_ONCE(cm_slew.error)))
        result = READ_ONCE(cm_slew.error);
    /* A late resumption has accumulated slightly too much delay. Skip only
     * forwards, by this excess, while keeping the date and TAI continuous. */
    excess = !result && deficit > cm_magnitude(request->offset) ?
        deficit - cm_magnitude(request->offset) : 0;
    if (excess) {
        tk->wall_to_monotonic = timespec64_add(tk->wall_to_monotonic, ns_to_timespec64(excess));
        tk->offs_real -= excess;
        tk->offs_tai -= excess;
        tk->raw_sec += div64_u64_rem(raw->xtime_nsec +
            ((excess % NSEC_PER_SEC) << raw->shift), (u64)NSEC_PER_SEC << raw->shift, &rem);
        tk->raw_sec += excess / NSEC_PER_SEC;
        raw->xtime_nsec = rem;
    }
    mono->mult += cm_slew.sub;
    raw->mult += cm_slew.sub;
    tk->xtime_interval += cm_slew.interval;
    tk->raw_interval += cm_slew.interval;
    tk->xtime_remainder -= cm_slew.interval;
    WRITE_ONCE(cm_slew.running, false);
    cm_native_publish(tk);
    anchor = mono->base + (mono->xtime_nsec >> mono->shift);
    cm_slew_applied_ns = (s64)excess - (s64)deficit;
    if (result)
        remaining = request->offset - cm_slew_applied_ns;
    write_seqcount_end(&cm_native_core->seq);
unmap:
    raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
    cm_slew_mapping(request->segment, anchor, min_t(s64, remaining, 0), 1, 1, false);
    return result;
}

/* The writer's module reference and wakeup source span the complete transition.
 * No control mutex spans a sleep, so device timer maintenance can continue. */
static int cm_native_slew_run(s64 offset, bool apply)
{
    struct cm_slew_request request = { .offset = offset, .check = !apply };
    struct cm_shadow_segment *end = NULL;
    int result;

    if (!apply)
        return stop_machine(cm_slew_start, &request, NULL);
    request.segment = kmalloc(sizeof(*request.segment), GFP_KERNEL);
    end = kmalloc(sizeof(*end), GFP_KERNEL);
    if (!request.segment || !end) {
        result = -ENOMEM;
        goto free;
    }
    cm_slew_awake = wakeup_source_register(NULL, "madeinheaven_handoff");
    if (!cm_slew_awake) {
        result = -ENOMEM;
        goto free;
    }
    __pm_stay_awake(cm_slew_awake);
    WRITE_ONCE(cm_slew_waiting, true);
    result = stop_machine(cm_slew_start, &request, NULL);
    if (result)
        goto relax;
    pr_info("madeinheaven: native slew started target_ns=%lld expected_ms=%llu\n", offset,
            div_u64(cm_magnitude(offset), 100000));
    request.segment = end;
    cm_device_retime();
    do {
        u64 elapsed = READ_ONCE(cm_slew.calendar_ns);
        u64 left = elapsed >= cm_magnitude(offset) ? 0 : cm_magnitude(offset) - elapsed;

        mutex_unlock(&cm_shadow_control);
        if (left > 20 * NSEC_PER_MSEC && !READ_ONCE(cm_slew.error))
            msleep(min_t(u64, 100, div_u64(left, NSEC_PER_MSEC) * 5));
        else
            usleep_range(1000, 2000);
        mutex_lock(&cm_shadow_control);
        if (left > 20 * NSEC_PER_MSEC && !READ_ONCE(cm_slew.error)) {
            result = -EAGAIN;
            continue;
        }
        result = stop_machine(cm_slew_end, &request, NULL);
    } while (result == -EAGAIN);
    request.segment = end = NULL;
    cm_device_retime();
    pr_info("madeinheaven: native slew finished result=%d target_ns=%lld applied_ns=%lld\n",
            result, offset, cm_slew_applied_ns);
relax:
    WRITE_ONCE(cm_slew_waiting, false);
    __pm_relax(cm_slew_awake);
    wakeup_source_unregister(cm_slew_awake);
    cm_slew_awake = NULL;
free:
    kfree(request.segment);
    kfree(end);
    return result;
}
#endif
