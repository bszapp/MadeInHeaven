/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MADEINHEAVEN_NATIVE_HANDOFF_H
#define MADEINHEAVEN_NATIVE_HANDOFF_H

#include <linux/clockchips.h>
#include <linux/hash.h>
#include <linux/posix-timers.h>
#include <linux/stop_machine.h>
#include <linux/vmalloc.h>
#if MIH_HAVE_MTK_WATCHDOG
#include <linux/kthread.h>
#include <linux/watchdog.h>
#endif

/* Private layouts are checked against this kernel's live symbol sizes. */
struct cm_native_core {
    seqcount_raw_spinlock_t seq;
    struct timekeeper tk;
};

struct cm_native_tick_device {
    struct clock_event_device *device;
    int mode;
};

struct cm_native_tick_sched {
    struct hrtimer timer;
    unsigned long check_clocks;
    int nohz_mode;
    unsigned int flags;
    ktime_t last_tick, next_tick;
    unsigned long idle_jiffies, idle_calls, idle_sleeps;
    ktime_t idle_entrytime, idle_waketime, idle_exittime;
    ktime_t idle_sleeptime, iowait_sleeptime;
    unsigned long last_jiffies;
    u64 timer_expires, timer_expires_base, next_timer;
    ktime_t idle_expires;
    atomic_t tick_dep_mask;
    unsigned long last_tick_jiffies;
    unsigned int stalled_jiffies;
};

struct cm_native_alarm_base {
    spinlock_t lock;
    struct timerqueue_head queue;
    ktime_t (*get_time)(void);
    void (*get_timespec)(struct timespec64 *);
    clockid_t clock;
};

struct cm_native_patch {
    u64 *address;
    u64 before, after;
};

#define CM_NATIVE_PATCH_BITS 16
#define CM_NATIVE_PATCH_COUNT (1U << CM_NATIVE_PATCH_BITS)
struct cm_native_transaction {
    struct cm_native_patch *patch;
    s64 delta;
    s64 mono_before_ns, mono_after_ns, sf_mono_ns, hwc_mono_ns;
    struct cm_vsync_sample vsync;
    unsigned int used, timers, alarms, timerfds;
    int wdt_result;
    unsigned int wdt_fields;
    bool apply;
};

static struct cm_native_core *cm_native_core;
static raw_spinlock_t *cm_native_time_lock;
static unsigned long *cm_native_percpu;
static unsigned long cm_native_hrtimers, cm_native_tick_sched, cm_native_tick_devices;
static struct cm_native_tick_device *cm_native_broadcast;
static struct cm_native_alarm_base *cm_native_alarms;
static ktime_t *cm_native_next_tick, *cm_native_last_jiffies;
static unsigned long cm_native_update_address, cm_native_size_address;
static unsigned long cm_native_restart_sleep, cm_native_restart_sleep_cfi;
static int cm_native_ready, cm_native_result = -EINPROGRESS;
static u64 cm_native_commits;
static s64 cm_native_last_delta;
static unsigned int cm_native_last_points, cm_native_last_timers, cm_native_last_alarms;
static unsigned int cm_native_last_timerfds;
static unsigned int cm_native_stage;
static int cm_wdt_symbols = -EOPNOTSUPP, cm_wdt_last_result = -EINPROGRESS;
static unsigned int cm_wdt_last_fields;

#if MIH_HAVE_MTK_WATCHDOG
/* Android 12 5.10 drivers/watchdog/watchdog_dev.c. Use the running kernel's
 * headers for the embedded types. Check both sides of the timestamps at runtime. */
struct cm_wdt_core {
    struct device dev;
    struct cdev cdev;
    struct watchdog_device *wdd;
    struct mutex lock;
    ktime_t last_keepalive, last_hw_keepalive, open_deadline;
    struct hrtimer timer;
    struct kthread_work work;
};

static struct cm_wdt_core **cm_wdt_slot;
static unsigned long cm_wdt_class, cm_wdt_ops, cm_wdt_info;
static unsigned long cm_wdt_timer, cm_wdt_timer_cfi, cm_wdt_work, cm_wdt_work_cfi;

static int cm_wdt_resolve(void)
{
    cm_wdt_slot = (void *)cm_lookup("old_wd_data");
    cm_wdt_class = cm_lookup("watchdog_class");
    cm_wdt_timer = cm_lookup("watchdog_timer_expired");
    cm_wdt_timer_cfi = cm_lookup("watchdog_timer_expired.cfi_jt");
    cm_wdt_work = cm_lookup("watchdog_ping_work");
    cm_wdt_work_cfi = cm_lookup("watchdog_ping_work.cfi_jt");
    cm_wdt_ops = cm_lookup("mtk_wdt_ops");
    cm_wdt_info = cm_lookup("mtk_wdt_info");
    if (!cm_wdt_slot || !cm_wdt_class || !cm_wdt_ops || !cm_wdt_info ||
        !(cm_wdt_timer || cm_wdt_timer_cfi) || !(cm_wdt_work || cm_wdt_work_cfi))
        return -ENOENT;
    return 0;
}

static bool cm_wdt_matches(const void *slot, unsigned long expected, unsigned long alias)
{
    unsigned long value;

    return !copy_from_kernel_nofault(&value, slot, sizeof(value)) && value &&
           (value == expected || value == alias);
}
#endif

static bool __nocfi cm_native_size(const char *name, size_t size)
{
    int (*lookup)(unsigned long, unsigned long *, unsigned long *) =
        (void *)cm_native_size_address;
    unsigned long address = cm_lookup(name), actual = 0, offset = 0;

    return address && lookup(address, &actual, &offset) && !offset && actual == size;
}

static void __nocfi cm_native_publish(struct timekeeper *tk)
{
    void (*update)(struct timekeeper *, unsigned int) = (void *)cm_native_update_address;

    /* TK_MIRROR | TK_CLOCK_WAS_SET; leave NTP state and the date untouched. */
    update(tk, 2U | 4U);
}

static int cm_native_prepare(void)
{
#if MIH_HAVE_MTK_WATCHDOG
    cm_wdt_symbols = cm_wdt_resolve();
#endif
    pr_info("madeinheaven: mtk_wdt symbols=%d (%s)\n", cm_wdt_symbols,
            cm_wdt_symbols ? "skip" : "found, verify at handoff");
    cm_native_size_address = cm_lookup("kallsyms_lookup_size_offset");
    cm_native_core = (void *)cm_lookup("tk_core");
    cm_native_time_lock = (void *)cm_lookup("timekeeper_lock");
    cm_native_percpu = (void *)cm_lookup("__per_cpu_offset");
    cm_native_hrtimers = cm_lookup("hrtimer_bases");
    cm_native_tick_sched = cm_lookup("tick_cpu_sched");
    cm_native_tick_devices = cm_lookup("tick_cpu_device");
    cm_native_broadcast = (void *)cm_lookup("tick_broadcast_device");
    cm_native_alarms = (void *)cm_lookup("alarm_bases");
    cm_native_next_tick = (void *)cm_lookup("tick_next_period");
    cm_native_last_jiffies = (void *)cm_lookup("last_jiffies_update");
    cm_native_update_address = cm_lookup("timekeeping_update");
    cm_native_restart_sleep = cm_lookup("hrtimer_nanosleep_restart");
    cm_native_restart_sleep_cfi = cm_lookup("hrtimer_nanosleep_restart.cfi_jt");
    if (!cm_native_size_address || !cm_native_time_lock || !cm_native_percpu ||
        !cm_native_core || !cm_native_hrtimers || !cm_native_tick_sched ||
        !cm_native_tick_devices || !cm_native_broadcast || !cm_native_alarms ||
        !cm_native_next_tick || !cm_native_last_jiffies || !cm_native_update_address)
        return -ENOENT;
    if (!cm_native_size("tk_core", sizeof(*cm_native_core)) ||
        !cm_native_size("hrtimer_bases", sizeof(struct hrtimer_cpu_base)) ||
        !cm_native_size("tick_cpu_sched", sizeof(struct cm_native_tick_sched)) ||
        !cm_native_size("tick_cpu_device", sizeof(struct cm_native_tick_device)) ||
        !cm_native_size("alarm_bases", ALARM_NUMTYPE * sizeof(*cm_native_alarms))) {
        pr_err("madeinheaven: native layout mismatch core=%zu hrtimer=%zu tick=%zu device=%zu alarm=%zu\n",
               sizeof(*cm_native_core), sizeof(struct hrtimer_cpu_base),
               sizeof(struct cm_native_tick_sched), sizeof(struct cm_native_tick_device),
               ALARM_NUMTYPE * sizeof(*cm_native_alarms));
        return -ELIBBAD;
    }
    return 0;
}

/* Collect first, then apply. Shared timerfds and queued timers are patched once. */
static int cm_native_set(struct cm_native_transaction *tx, void *address, u64 value)
{
    unsigned int at = hash_long((unsigned long)address, CM_NATIVE_PATCH_BITS);
    unsigned int count;

    for (count = 0; count < CM_NATIVE_PATCH_COUNT; count++) {
        struct cm_native_patch *patch = &tx->patch[at];

        if (patch->address == address)
            return patch->after == value ? 0 : -EUCLEAN;
        if (!patch->address) {
            patch->address = address;
            patch->before = READ_ONCE(*(u64 *)address);
            patch->after = value;
            tx->used++;
            return 0;
        }
        at = (at + 1) & (CM_NATIVE_PATCH_COUNT - 1);
    }
    return -ENOSPC;
}

static int cm_native_shift(struct cm_native_transaction *tx, void *address,
                           s64 delta, bool empty_zero)
{
    s64 value = READ_ONCE(*(s64 *)address), result;

    if (value == KTIME_MAX || (empty_zero && !value))
        return 0;
    if (check_add_overflow(value, delta, &result))
        return -ERANGE;
    return cm_native_set(tx, address, result);
}

static bool cm_native_runtime(clockid_t clock)
{
    return clock == CLOCK_MONOTONIC || clock == CLOCK_BOOTTIME;
}

/* Called inside stop_machine, before any patch is committed. The queued hrtimer
 * already participates in the normal timer walk. Never change hardware policy,
 * issue a ping, or carry a watchdog object pointer across transactions. */
static int cm_native_collect_wdt(struct cm_native_transaction *tx)
{
#if MIH_HAVE_MTK_WATCHDOG
    struct cm_wdt_core *data;
    struct watchdog_device *wdd;
    unsigned int before;
    int result;

    tx->wdt_result = cm_wdt_symbols;
    if (tx->wdt_result)
        return 0;
    tx->wdt_result = -ENODEV;
    if (copy_from_kernel_nofault(&data, cm_wdt_slot, sizeof(data)) || !data ||
        !IS_ALIGNED((unsigned long)data, __alignof__(*data)))
        return 0;
    tx->wdt_result = -ELIBBAD;
    if (!cm_wdt_matches(&data->dev.class, cm_wdt_class, 0) ||
        !cm_wdt_matches(&data->timer.function, cm_wdt_timer, cm_wdt_timer_cfi) ||
        !cm_wdt_matches(&data->work.func, cm_wdt_work, cm_wdt_work_cfi) ||
        copy_from_kernel_nofault(&wdd, &data->wdd, sizeof(wdd)) || !wdd ||
        !cm_wdt_matches(&data->dev.driver_data, (unsigned long)wdd, 0) ||
        !cm_wdt_matches(&wdd->wd_data, (unsigned long)data, 0))
        return 0;
    tx->wdt_result = -ENODEV;
    if (!cm_wdt_matches(&wdd->ops, cm_wdt_ops, 0) ||
        !cm_wdt_matches(&wdd->info, cm_wdt_info, 0))
        return 0;
    /* A preempted ping could otherwise store its old 'now' after the handoff. */
    if (mutex_is_locked(&data->lock)) {
        tx->wdt_result = -EBUSY;
        return -EBUSY;
    }
    before = tx->used;
    result = cm_native_shift(tx, &data->last_keepalive, tx->delta, true);
    if (!result)
        result = cm_native_shift(tx, &data->last_hw_keepalive, tx->delta, false);
    if (!result)
        result = cm_native_shift(tx, &data->open_deadline, tx->delta, true);
    tx->wdt_result = result;
    if (!result)
        tx->wdt_fields = tx->used - before;
    return result;
#else
    tx->wdt_result = -EOPNOTSUPP;
    return 0;
#endif
}

static int cm_native_timer(struct cm_native_transaction *tx, struct hrtimer *timer)
{
    int result;

    if (!timer->base || !cm_native_runtime(timer->base->clockid))
        return 0;
    result = cm_native_shift(tx, &timer->node.expires, tx->delta, !hrtimer_is_queued(timer));
    if (!result)
        result = cm_native_shift(tx, &timer->_softexpires, tx->delta, !hrtimer_is_queued(timer));
    return result;
}

static int cm_native_collect(struct cm_native_transaction *tx)
{
    struct task_struct *task, *thread;
    struct rb_node *node;
    unsigned int cpu, i;
    int result;

#define CM_NATIVE_TRY(expression) do { result = (expression); if (result) return result; } while (0)
#define CM_NATIVE_MOVE(address, zero) CM_NATIVE_TRY(cm_native_shift(tx, address, tx->delta, zero))
    CM_NATIVE_MOVE(cm_native_next_tick, false);
    CM_NATIVE_MOVE(cm_native_last_jiffies, false);
    for_each_possible_cpu(cpu) {
        struct hrtimer_cpu_base *base = (void *)(cm_native_hrtimers + cm_native_percpu[cpu]);
        struct cm_native_tick_sched *tick = (void *)(cm_native_tick_sched + cm_native_percpu[cpu]);
        struct cm_native_tick_device *device = (void *)(cm_native_tick_devices + cm_native_percpu[cpu]);

        cm_native_stage = 100 + cpu;
        if (base->cpu != cpu)
            return -ELIBBAD;
        for (i = 0; i < HRTIMER_MAX_CLOCK_BASES; i++) {
            struct hrtimer_clock_base *clock = &base->clock_base[i];

            cm_native_stage = 1000 + cpu * HRTIMER_MAX_CLOCK_BASES + i;
            if (clock->cpu_base != base || clock->index != i || clock->running)
                return -EBUSY;
            if (clock->clockid == CLOCK_REALTIME || clock->clockid == CLOCK_TAI)
                CM_NATIVE_TRY(cm_native_shift(tx, &clock->offset, -tx->delta, false));
            for (node = rb_first_cached(&clock->active.rb_root); node; node = rb_next(node)) {
                struct hrtimer *timer = rb_entry(node, struct hrtimer, node.node);

                if (timer->base != clock || !hrtimer_is_queued(timer))
                    return -EUCLEAN;
                CM_NATIVE_TRY(cm_native_timer(tx, timer));
                tx->timers++;
            }
        }
        CM_NATIVE_MOVE(&base->expires_next, true);
        CM_NATIVE_MOVE(&base->softirq_expires_next, true);
        CM_NATIVE_TRY(cm_native_timer(tx, &tick->timer));
        CM_NATIVE_MOVE(&tick->last_tick, true);
        CM_NATIVE_MOVE(&tick->next_tick, true);
        CM_NATIVE_MOVE(&tick->idle_entrytime, true);
        CM_NATIVE_MOVE(&tick->idle_waketime, true);
        CM_NATIVE_MOVE(&tick->idle_exittime, true);
        CM_NATIVE_MOVE(&tick->timer_expires, true);
        CM_NATIVE_MOVE(&tick->timer_expires_base, true);
        CM_NATIVE_MOVE(&tick->idle_expires, true);
        if (device->device)
            CM_NATIVE_MOVE(&device->device->next_event, true);
    }
    if (cm_native_broadcast->device)
        CM_NATIVE_MOVE(&cm_native_broadcast->device->next_event, true);
    cm_native_stage = 2000;
    if (cm_native_alarms[ALARM_BOOTTIME].clock != CLOCK_BOOTTIME)
        return -ELIBBAD;
    for (node = rb_first_cached(&cm_native_alarms[ALARM_BOOTTIME].queue.rb_root);
         node; node = rb_next(node)) {
        struct alarm *alarm = rb_entry(node, struct alarm, node.node);

        if (alarm->type != ALARM_BOOTTIME)
            return -EUCLEAN;
        CM_NATIVE_MOVE(&alarm->node.expires, false);
        CM_NATIVE_TRY(cm_native_timer(tx, &alarm->timer));
        tx->alarms++;
    }
    /* All CPUs are stopped, so descriptor tables and process lists are stable. */
    for_each_process(task) {
        struct files_struct *files = task->files;
        struct k_itimer *posix;

        cm_native_stage = 3000;
        if (task->signal) {
            CM_NATIVE_TRY(cm_native_timer(tx, &task->signal->real_timer));
            list_for_each_entry(posix, &task->signal->posix_timers, list) {
                if (posix->it_clock == CLOCK_REALTIME || cm_native_runtime(posix->it_clock) ||
                    posix->it_clock == CLOCK_TAI) {
                    CM_NATIVE_TRY(cm_native_timer(tx, &posix->it.real.timer));
                } else if (posix->it_clock == CLOCK_BOOTTIME_ALARM) {
                    CM_NATIVE_MOVE(&posix->it.alarm.alarmtimer.node.expires, true);
                    CM_NATIVE_TRY(cm_native_timer(tx, &posix->it.alarm.alarmtimer.timer));
                }
            }
        }
        for_each_thread(task, thread) {
            unsigned long restart = (unsigned long)thread->restart_block.fn;

            if ((restart == cm_native_restart_sleep || restart == cm_native_restart_sleep_cfi) &&
                cm_native_runtime(thread->restart_block.nanosleep.clockid))
                CM_NATIVE_MOVE(&thread->restart_block.nanosleep.expires, true);
        }
        if (files) {
            struct fdtable *table = files_fdtable(files);
            unsigned int fd;

            for_each_set_bit(fd, table->open_fds, table->max_fds) {
                struct file *file = rcu_dereference_raw(table->fd[fd]);
                struct cm_timerfd_ctx *ctx;

                if (!file || file->f_op != cm_timerfd_fops)
                    continue;
                ctx = file->private_data;
                if (cm_timerfd_alarm(ctx)) {
                    if (ctx->clockid == CLOCK_BOOTTIME_ALARM)
                        CM_NATIVE_MOVE(&ctx->t.alarm.node.expires, true);
                    CM_NATIVE_TRY(cm_native_timer(tx, &ctx->t.alarm.timer));
                } else
                    CM_NATIVE_TRY(cm_native_timer(tx, &ctx->t.tmr));
                CM_NATIVE_TRY(cm_native_shift(tx, &ctx->moffs, -tx->delta, true));
                tx->timerfds++;
            }
        }
    }
#undef CM_NATIVE_MOVE
#undef CM_NATIVE_TRY
    cm_native_stage = 4000;
    return cm_native_collect_wdt(tx);
}

static int cm_native_commit(void *argument)
{
    struct cm_native_transaction *tx = argument;
    struct timekeeper *tk = &cm_native_core->tk;
    struct timespec64 wtm, delta;
    struct cm_shadow_state old = cm_shadow_snapshot();
    unsigned long flags;
    unsigned int i, bucket;
    s64 now = ktime_get(), remainder, raw_nsec, raw_seconds;
    s32 delta_remainder;
    struct cm_timerfd_record *record;
    int result;

    /* Sample before the clock changes and before other CPUs can resume. */
    tx->mono_before_ns = now;
    tx->sf_mono_ns = READ_ONCE(cm_sf_mono_ns);
    tx->hwc_mono_ns = READ_ONCE(cm_hwc_mono_ns);
    tx->vsync.receiver = 0;
    if (!atomic_cmpxchg(&cm_vsync_busy, 0, 1)) {
        tx->vsync = cm_last_vsync;
        atomic_set_release(&cm_vsync_busy, 0);
    }
    if (!cm_shadow_offset(&old, now, &tx->delta) || tx->delta == S64_MIN ||
        check_add_overflow(now, tx->delta, &now) || now < 0)
        return -ERANGE;
    cm_native_stage = 1;
    if (tk->tkr_raw.shift > 32)
        return -ELIBBAD;
    cm_native_stage = 2;
    /* timespec64_to_ns saturates negative seconds in this Android kernel. */
    if ((__int128)tk->offs_real + (__int128)tk->wall_to_monotonic.tv_sec * NSEC_PER_SEC +
        tk->wall_to_monotonic.tv_nsec != 0)
        return -ELIBBAD;
    cm_native_stage = 3;
    if (tk->tkr_mono.clock != cm_shared_clocksource)
        return -ELIBBAD;
    if (tx->apply) {
        /* An in-flight settime may still have the old rate in its call frame. */
        cm_native_stage = 4;
        hash_for_each(cm_timerfds, bucket, record, node)
            if (record->busy || record->numerator != 1 || record->denominator != 1)
                return -EBUSY;
    }
    result = cm_native_collect(tx);
    if (result)
        return result;
    delta = ns_to_timespec64(tx->delta);
    wtm = timespec64_add(tk->wall_to_monotonic, delta);
    raw_seconds = div_s64_rem(tx->delta, NSEC_PER_SEC, &delta_remainder);
    raw_nsec = (s64)tk->tkr_raw.xtime_nsec + (s64)delta_remainder * (1LL << tk->tkr_raw.shift);
    remainder = (s64)NSEC_PER_SEC << tk->tkr_raw.shift;
    if (raw_nsec < 0) { raw_nsec += remainder; raw_seconds--; }
    else if (raw_nsec >= remainder) { raw_nsec -= remainder; raw_seconds++; }
    if ((__int128)tk->raw_sec + raw_seconds < 0 ||
        (__int128)tk->raw_sec + raw_seconds > KTIME_SEC_MAX)
        return -ERANGE;
    if (check_sub_overflow(tk->offs_real, tx->delta, &remainder))
        return -ERANGE;
    if (!tx->apply)
        return 0;
    /* No mutation occurs until every candidate deadline has passed validation. */
    raw_spin_lock_irqsave(cm_native_time_lock, flags);
    write_seqcount_begin(&cm_native_core->seq);
    for (i = 0; i < CM_NATIVE_PATCH_COUNT; i++)
        if (tx->patch[i].address)
            WRITE_ONCE(*tx->patch[i].address, tx->patch[i].after);
    tk->wall_to_monotonic = wtm;
    tk->offs_real -= tx->delta;
    tk->offs_tai -= tx->delta;
    tk->raw_sec += raw_seconds;
    tk->tkr_raw.xtime_nsec = raw_nsec;
    cm_native_publish(tk);
    write_seqcount_end(&cm_native_core->seq);
    raw_spin_unlock_irqrestore(cm_native_time_lock, flags);
    raw_spin_lock_irqsave(&cm_shadow_lock, flags);
    write_seqcount_begin(&cm_shadow_seq);
    cm_shadow_state.anchor_ns = now;
    cm_shadow_state.offset_ns = 0;
    cm_shadow_state.active = false;
    cm_shadow_state.wallclock_anchor_ns = now;
    cm_shadow_state.wallclock_offset_ns = 0;
    cm_shadow_state.wallclock_epoch_ns = now;
    cm_shadow_state.generation++;
    cm_shadow_state.wallclock_generation++;
    write_seqcount_end(&cm_shadow_seq);
    raw_spin_unlock_irqrestore(&cm_shadow_lock, flags);
    hash_for_each(cm_timerfds, bucket, record, node) {
        record->mapping_anchor_ns = now;
        record->mapping_offset_ns = 0;
        record->numerator = record->denominator = 1;
        record->real_deadline = cm_wallclock(record->ctx->clockid) &&
            (record->ctx->settime_flags & TFD_TIMER_ABSTIME);
    }
    cm_wallclock_last_notify = now;
    tx->mono_after_ns = ktime_get();
    return 0;
}

/* Called before unregistering hooks; the hardware clock and date stay intact. */
static int cm_native_run(bool apply)
{
    struct cm_native_transaction tx = {
        .apply = apply, .mono_before_ns = -1, .mono_after_ns = -1,
        .sf_mono_ns = -1, .hwc_mono_ns = -1,
    };
    int result, attempt;

    mutex_lock(&cm_shadow_control);
    pr_info("madeinheaven: display handoff begin apply=%u refresh=%u sf_pid=%d hwc_pid=%d mono_ns=%lld wall_ns=%lld\n",
            apply, READ_ONCE(cm_refresh_enabled), pid_nr(cm_display_sf), pid_nr(cm_display_hwc),
            ktime_get(), ktime_get_real());
    if (!READ_ONCE(cm_native_unload_guard)) {
        result = 0;
        goto done;
    }
    result = cm_native_ready;
    if (result)
        goto done;
    if (apply) {
        result = cm_shadow_change(1, 1);
        if (result)
            goto done;
        result = cm_wallclock_change(true, false);
        if (!result)
            result = cm_wallclock_change(true, true);
        if (result)
            goto done;
    }
    tx.patch = vzalloc(array_size(CM_NATIVE_PATCH_COUNT, sizeof(*tx.patch)));
    if (!tx.patch) {
        result = -ENOMEM;
        goto done;
    }
    for (attempt = 0; attempt < 8; attempt++) {
        memset(tx.patch, 0, array_size(CM_NATIVE_PATCH_COUNT, sizeof(*tx.patch)));
        tx.used = tx.timers = tx.alarms = tx.timerfds = 0;
        tx.wdt_fields = 0;
        tx.wdt_result = -EINPROGRESS;
        result = stop_machine(cm_native_commit, &tx, NULL);
        if (result != -EBUSY)
            break;
        if (apply)
            cm_device_retime();
        usleep_range(1000, 2000);
    }
    cm_native_last_delta = tx.delta;
    cm_native_last_points = tx.used;
    cm_native_last_timers = tx.timers;
    cm_native_last_alarms = tx.alarms;
    cm_native_last_timerfds = tx.timerfds;
    cm_wdt_last_result = tx.wdt_result;
    cm_wdt_last_fields = tx.wdt_fields;
    if (!result && apply)
        cm_native_commits++;
    vfree(tx.patch);
done:
    cm_native_result = result;
    if (!result && apply)
        cm_native_unpin();
    mutex_unlock(&cm_shadow_control);
    pr_info("madeinheaven: display handoff end apply=%u result=%d delta_ns=%lld mono_before_ns=%lld mono_after_ns=%lld sf_last_mono_ns=%lld hwc_last_mono_ns=%lld wall_ns=%lld\n",
            apply, result, tx.delta, tx.mono_before_ns, tx.mono_after_ns,
            tx.sf_mono_ns, tx.hwc_mono_ns, ktime_get_real());
    pr_info("madeinheaven: display vsync valid=%u receiver_pid=%d source_ns=%lld mapped_ns=%lld deadline_ns=%lld presentation_ns=%lld events=%lld fences=%lld rejected=%lld\n",
            !!tx.vsync.receiver, tx.vsync.receiver, tx.vsync.source_ns, tx.vsync.mapped_ns,
            tx.vsync.deadline_ns, tx.vsync.presentation_ns, atomic64_read(&cm_display_events),
            atomic64_read(&cm_display_fences), atomic64_read(&cm_display_rejected));
    pr_info("madeinheaven: mtk_wdt %s result=%d fields=%u delta=%lld\n",
            !tx.wdt_fields ? "skipped" : result ? "aborted" : apply ? "applied" : "checked",
            tx.wdt_result, tx.wdt_fields, tx.delta);
    pr_info("madeinheaven: native handoff apply=%u result=%d delta=%lld points=%u timers=%u alarms=%u timerfds=%u stage=%u\n",
            apply, result, cm_native_last_delta, cm_native_last_points, cm_native_last_timers,
            cm_native_last_alarms, cm_native_last_timerfds, cm_native_stage);
    return result;
}

static int cm_native_handoff(void)
{
    return cm_native_run(true);
}

static int cm_native_status(char *buffer, size_t size)
{
    return scnprintf(buffer, size,
        "native_handoff_ready=%u\nnative_handoff_result=%d\nnative_handoff_commits=%llu\n"
        "native_handoff_delta_ns=%lld\nnative_handoff_points=%u\nnative_handoff_timers=%u\n"
        "native_handoff_alarms=%u\nnative_handoff_timerfds=%u\nnative_handoff_stage=%u\n"
        "mtk_wdt_symbols=%d\nmtk_wdt_result=%d\nmtk_wdt_fields=%u\n",
        !cm_native_ready, cm_native_result, cm_native_commits, cm_native_last_delta,
        cm_native_last_points, cm_native_last_timers, cm_native_last_alarms, cm_native_last_timerfds,
        cm_native_stage, cm_wdt_symbols, cm_wdt_last_result, cm_wdt_last_fields);
}
#endif
