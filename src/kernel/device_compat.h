/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MADEINHEAVEN_DEVICE_COMPAT_H
#define MADEINHEAVEN_DEVICE_COMPAT_H

#include <linux/alarmtimer.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/eventpoll.h>
#include <linux/hashtable.h>
#include <linux/input.h>
#include <linux/timerfd.h>

static atomic64_t cm_input_mapped = ATOMIC64_INIT(0);
static atomic64_t cm_device_rejected = ATOMIC64_INIT(0);
static atomic64_t cm_timerfd_mapped = ATOMIC64_INIT(0);
static atomic64_t cm_timerfd_retimed = ATOMIC64_INIT(0);
static atomic64_t cm_timerfd_retry = ATOMIC64_INIT(0);
static atomic64_t cm_wallclock_notifications = ATOMIC64_INIT(0);
static s64 cm_wallclock_last_notify;
static unsigned int cm_wallclock_notification_sources;

struct cm_input_call {
    ktime_t timestamp[INPUT_CLK_MAX];
};

static int cm_input_enter(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    struct cm_input_call *call = (void *)instance->data;
    const ktime_t *physical = (void *)regs->regs[3];
    struct cm_shadow_state state = cm_shadow_snapshot();
    s64 offset, calendar_offset;
    unsigned int i;

    if (!physical || !cm_shadow_offset_at(state, physical[INPUT_CLK_MONO], &offset) ||
        !cm_wallclock_offset_at(state, physical[INPUT_CLK_MONO], &calendar_offset))
        return 1;
    if (!offset && !calendar_offset)
        return 1;
    for (i = 0; i < INPUT_CLK_MAX; i++) {
        s64 selected = i == INPUT_CLK_REAL ? calendar_offset : offset;

        if (check_add_overflow(physical[i], selected, &call->timestamp[i])) {
            atomic64_inc(&cm_device_rejected);
            return 1;
        }
    }
    regs->regs[3] = (unsigned long)call->timestamp;
    atomic64_inc(&cm_input_mapped);
    return 0;
}
NOKPROBE_SYMBOL(cm_input_enter);

static int cm_device_return_noop(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    return 0;
}
NOKPROBE_SYMBOL(cm_device_return_noop);

static struct kretprobe cm_input_probe = {
    .kp = { .symbol_name = "evdev_pass_values" },
    .entry_handler = cm_input_enter,
    .handler = cm_device_return_noop,
    .maxactive = 128,
    .data_size = sizeof(struct cm_input_call),
};

/* AOSP timerfd_ctx. BTF profiles check the target size and member offsets. */
struct cm_timerfd_ctx {
    union { struct hrtimer tmr; struct alarm alarm; } t;
    ktime_t tintv;
    ktime_t moffs;
    wait_queue_head_t wqh;
    u64 ticks;
    int clockid;
    unsigned short expired;
    unsigned short settime_flags;
    struct rcu_head rcu;
    struct list_head clist;
    spinlock_t cancel_lock;
    bool might_cancel;
};

struct cm_timerfd_record {
    struct hlist_node node;
    struct cm_timerfd_ctx *ctx;
    struct pid *owner;
    s64 numerator;
    u64 denominator;
    s64 mapping_anchor_ns, mapping_offset_ns;
    u64 wallclock_generation;
    s64 frozen_remaining, frozen_interval;
    bool real_deadline;
    unsigned int busy;
};

static DEFINE_HASHTABLE(cm_timerfds, 8);
static DEFINE_SPINLOCK(cm_timerfd_lock);
static const struct file_operations *cm_timerfd_fops;
static unsigned int cm_timerfd_count;
static bool cm_timerfd_layout_valid;

static struct cm_timerfd_record *cm_timerfd_find(struct cm_timerfd_ctx *ctx)
{
    struct cm_timerfd_record *record;

    hash_for_each_possible(cm_timerfds, record, node, (unsigned long)ctx)
        if (record->ctx == ctx)
            return record;
    return NULL;
}

/* Caller holds cm_timerfd_lock. No permanent file reference prevents close. */
static struct cm_timerfd_record *cm_timerfd_track(struct file *file)
{
    struct cm_timerfd_record *record;

    if (!cm_timerfd_fops || file->f_op != cm_timerfd_fops)
        return NULL;
    record = cm_timerfd_find(file->private_data);
    if (record)
        return record;
    record = kzalloc(sizeof(*record), GFP_ATOMIC);
    if (!record) {
        atomic64_inc(&cm_device_rejected);
        return NULL;
    }
    record->ctx = file->private_data;
    record->numerator = record->denominator = 1;
    /* A newly discovered native timer has not yet had either mapping applied. */
    record->real_deadline = cm_wallclock(record->ctx->clockid) &&
        (record->ctx->settime_flags & TFD_TIMER_ABSTIME);
    hash_add(cm_timerfds, &record->node, (unsigned long)record->ctx);
    cm_timerfd_count++;
    return record;
}

static s64 cm_timerfd_now(int clock)
{
    if (clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_ALARM)
        return ktime_get_real();
    if (clock == CLOCK_BOOTTIME || clock == CLOCK_BOOTTIME_ALARM)
        return ktime_get_boottime();
    return ktime_get();
}

static bool cm_timerfd_alarm(struct cm_timerfd_ctx *ctx)
{
    return ctx->clockid == CLOCK_REALTIME_ALARM || ctx->clockid == CLOCK_BOOTTIME_ALARM;
}

static s64 cm_timerfd_base_now(struct cm_timerfd_ctx *ctx)
{
    /* hrtimer_init changes relative CLOCK_REALTIME timers to MONOTONIC. */
    return cm_timerfd_now(cm_timerfd_alarm(ctx) ? ctx->clockid : ctx->t.tmr.base->clockid);
}

static s64 cm_scale_duration(s64 value, s64 num, u64 den)
{
    s64 result;

    if (!cm_forward_delta(value, num, den, &result)) {
        result = ((value < 0) != (num < 0)) ? -KTIME_MAX : KTIME_MAX;
        atomic64_inc(&cm_wait_saturated);
    }
    return result;
}

/* Same lock order as do_timerfd_settime: wqh.lock, then timer base lock. */
static void cm_timerfd_rebase(struct cm_timerfd_record *record,
                             const struct cm_shadow_state *state)
{
    struct cm_shadow_state adjusted = *state;
    struct cm_shadow_state previous = {
        .anchor_ns = record->mapping_anchor_ns,
        .offset_ns = record->mapping_offset_ns,
        .numerator = record->numerator,
        .denominator = record->denominator,
    };
    struct cm_timerfd_ctx *ctx = record->ctx;
    s64 now, expires, remaining, interval, offset = 0, old_offset = 0;
    __int128 corrected;
    unsigned long flags;
    int pending;
    bool alarm = cm_timerfd_alarm(ctx);
    bool physical = cm_display_physical_pid(record->owner) ||
                    cm_audio_physical_pid(record->owner);
    bool calendar = cm_wallclock(ctx->clockid) &&
                    (ctx->settime_flags & TFD_TIMER_ABSTIME);
    bool real_deadline = calendar && (physical ||
        (state->wallclock_real && !state->wallclock_offset_ns));

    if (physical)
        adjusted = cm_physical_state(adjusted);
    else if (calendar)
        adjusted = cm_wallclock_state(adjusted);
    state = &adjusted;
    if (record->busy || (record->numerator == state->numerator &&
                        record->denominator == state->denominator &&
                        record->real_deadline == real_deadline &&
                        (!calendar || real_deadline ||
                         record->wallclock_generation == state->wallclock_generation)))
        return;
    if (calendar && !physical) {
        s64 mono = ktime_get();

        if (!cm_shadow_offset(&previous, mono, &old_offset) ||
            !cm_shadow_offset(state, mono, &offset)) {
            atomic64_inc(&cm_device_rejected);
            return;
        }
    }
    spin_lock_irqsave(&ctx->wqh.lock, flags);
    pending = alarm ? alarm_try_to_cancel(&ctx->t.alarm) : hrtimer_try_to_cancel(&ctx->t.tmr);
    if (pending < 0) {
        atomic64_inc(&cm_timerfd_retry);
        goto out;
    }
    now = cm_timerfd_base_now(ctx);
    expires = alarm ? ctx->t.alarm.node.expires : hrtimer_get_expires(&ctx->t.tmr);
    /* Transform past periodic deadlines too, preserving outstanding tick counts. */
    remaining = record->numerator ?
        cm_scale_duration(expires - now, record->numerator, record->denominator) :
        record->frozen_remaining;
    interval = record->numerator ?
        cm_scale_duration(ctx->tintv, record->numerator, record->denominator) :
        record->frozen_interval;
    /* Preserve the numeric calendar deadline across date enable/disable/reset.
     * Relative durations and runtime deadlines keep their own mapping. */
    if (calendar && !physical && expires) {
        corrected = (__int128)remaining + old_offset - offset;
        if (corrected < -KTIME_MAX || corrected > KTIME_MAX) {
            remaining = corrected < 0 ? -KTIME_MAX : KTIME_MAX;
            atomic64_inc(&cm_wait_saturated);
        } else
            remaining = corrected;
    }
    if (!state->numerator) {
        record->frozen_remaining = remaining;
        record->frozen_interval = interval;
    }
    cm_inverse_delta(state, remaining, &remaining);
    if (check_add_overflow(now, remaining, &expires)) {
        expires = remaining < 0 ? -KTIME_MAX : KTIME_MAX;
        atomic64_inc(&cm_wait_saturated);
    }
    cm_inverse_duration(state, interval, &interval);
    if (ctx->tintv && !interval)
        interval = 1;
    ctx->tintv = interval;
    if (alarm) {
        ctx->t.alarm.node.expires = expires;
        hrtimer_set_expires(&ctx->t.alarm.timer, expires);
        if (pending)
            alarm_start(&ctx->t.alarm, expires);
    } else {
        hrtimer_set_expires(&ctx->t.tmr, expires);
        if (pending)
            hrtimer_start(&ctx->t.tmr, expires, HRTIMER_MODE_ABS);
    }
    record->numerator = state->numerator;
    record->denominator = state->denominator;
    record->mapping_anchor_ns = state->anchor_ns;
    record->mapping_offset_ns = state->offset_ns;
    record->wallclock_generation = state->wallclock_generation;
    record->real_deadline = real_deadline;
    atomic64_inc(&cm_timerfd_retimed);
out:
    spin_unlock_irqrestore(&ctx->wqh.lock, flags);
}

static void cm_device_retime(void)
{
    struct cm_timerfd_record *record;
    struct cm_shadow_state state = cm_shadow_snapshot();
    unsigned int bucket;
    unsigned long flags;
    s64 now = ktime_get();
    bool notify = READ_ONCE(cm_timerfd_layout_valid) &&
        (READ_ONCE(cm_wallclock_notify_pending) ||
         (state.wallclock_real && !state.recovering &&
          !cm_rate_is_one(state.numerator, state.denominator) &&
          now - cm_wallclock_last_notify >= NSEC_PER_SEC));
    unsigned int notified = 0;

    cm_futex_retime();
    spin_lock_irqsave(&cm_timerfd_lock, flags);
    hash_for_each(cm_timerfds, bucket, record, node) {
        struct cm_timerfd_ctx *ctx = record->ctx;

        cm_timerfd_rebase(record, &state);
        if (!notify || record->busy || !cm_wallclock(ctx->clockid))
            continue;
        spin_lock(&ctx->wqh.lock);
        if (READ_ONCE(ctx->might_cancel) &&
            (ctx->settime_flags & (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) ==
                (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) {
            /* Match timerfd_clock_was_set's cancellation, without touching the
             * real clock offset or any hardware clock. Android's alarm loop
             * receives ECANCELED and refreshes its wall-clock caches. */
            if (ctx->moffs != KTIME_MAX) {
                ctx->moffs = KTIME_MAX;
                ctx->ticks++;
                wake_up_locked_poll(&ctx->wqh, EPOLLIN);
                atomic64_inc(&cm_wallclock_notifications);
            }
            notified++;
        }
        spin_unlock(&ctx->wqh.lock);
    }
    spin_unlock_irqrestore(&cm_timerfd_lock, flags);
    if (notify) {
        cm_wallclock_last_notify = now;
        WRITE_ONCE(cm_wallclock_notification_sources, notified);
        if (notified)
            WRITE_ONCE(cm_wallclock_notify_pending, false);
    }
}

#ifndef MIH_CLOCK_ABI
static void cm_timerfd_discover_system(void)
{
    struct task_struct *task;
    unsigned long flags;

    rcu_read_lock();
    for_each_process(task) {
        struct files_struct *files;
        struct fdtable *table;
        unsigned int fd;

        if (strncmp(task->comm, "system_server", TASK_COMM_LEN))
            continue;
        task_lock(task);
        files = task->files;
        if (!files) {
            task_unlock(task);
            continue;
        }
        spin_lock_irqsave(&files->file_lock, flags);
        table = files_fdtable(files);
        for_each_set_bit(fd, table->open_fds, table->max_fds) {
            struct file *file = rcu_dereference_raw(table->fd[fd]);
            struct cm_timerfd_record *record;

            if (!file || !file->f_path.dentry ||
                strcmp(file->f_path.dentry->d_name.name, "[timerfd]"))
                continue;
            spin_lock(&cm_timerfd_lock);
            if (!cm_timerfd_fops)
                cm_timerfd_fops = file->f_op;
            record = cm_timerfd_track(file);
            if (record && !record->owner)
                record->owner = get_pid(task_tgid(task));
            spin_unlock(&cm_timerfd_lock);
        }
        spin_unlock_irqrestore(&files->file_lock, flags);
        task_unlock(task);
    }
    rcu_read_unlock();
}

#endif
static int cm_timerfd_show_enter(struct kprobe *probe, struct pt_regs *regs)
{
    struct file *file = (void *)regs->regs[1];
    unsigned long flags;

    spin_lock_irqsave(&cm_timerfd_lock, flags);
    if (!cm_timerfd_fops)
        cm_timerfd_fops = file->f_op;
    cm_timerfd_track(file);
    spin_unlock_irqrestore(&cm_timerfd_lock, flags);
    return 0;
}
NOKPROBE_SYMBOL(cm_timerfd_show_enter);

static int cm_timerfd_release_enter(struct kprobe *probe, struct pt_regs *regs)
{
    struct file *file = (void *)regs->regs[1];
    struct cm_timerfd_record *record;
    unsigned long flags;

    spin_lock_irqsave(&cm_timerfd_lock, flags);
    record = cm_timerfd_find(file->private_data);
    if (record) {
        hash_del(&record->node);
        cm_timerfd_count--;
        put_pid(record->owner);
        kfree(record);
    }
    spin_unlock_irqrestore(&cm_timerfd_lock, flags);
    return 0;
}
NOKPROBE_SYMBOL(cm_timerfd_release_enter);

struct cm_timerfd_call {
    struct file *file;
    struct itimerspec64 replacement;
    struct itimerspec64 *output;
    s64 old_num;
    u64 old_den;
    s64 frozen_remaining, frozen_interval;
    s64 new_remaining, new_interval;
    struct cm_shadow_state state;
    bool set, real_deadline;
};

static int cm_timerfd_enter(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    struct cm_timerfd_call *call = (void *)instance->data;
    struct cm_timerfd_record *record;
    unsigned long flags;
    s64 now, mono, value, scaled;
    int options = regs->regs[1];
    struct cm_timerfd_ctx *ctx;
    bool calendar;

    call->file = fget(regs->regs[0]);
    if (!call->file)
        return 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
    call->set = !strcmp(get_kretprobe(instance)->kp.symbol_name, "do_timerfd_settime");
#else
    call->set = !strcmp(instance->rp->kp.symbol_name, "do_timerfd_settime");
#endif
    call->output = (void *)regs->regs[call->set ? 3 : 1];
    spin_lock_irqsave(&cm_timerfd_lock, flags);
    record = cm_timerfd_track(call->file);
    if (!record) {
        spin_unlock_irqrestore(&cm_timerfd_lock, flags);
        fput(call->file);
        call->file = NULL;
        return 1;
    }
    call->old_num = record->numerator;
    call->old_den = record->denominator;
    call->frozen_remaining = record->frozen_remaining;
    call->frozen_interval = record->frozen_interval;
    if (!record->owner || (call->set && record->owner != task_tgid(current))) {
        put_pid(record->owner);
        record->owner = get_pid(task_tgid(current));
    }
    record->busy++;
    spin_unlock_irqrestore(&cm_timerfd_lock, flags);
    call->state = cm_current_shadow_state();
    ctx = call->file->private_data;
    calendar = cm_wallclock(ctx->clockid) &&
        ((call->set ? options : ctx->settime_flags) & TFD_TIMER_ABSTIME);
    call->real_deadline = ((call->state.wallclock_real &&
        !call->state.wallclock_offset_ns)
        ||
        cm_display_physical_pid(task_tgid(current)) ||
        cm_audio_physical_pid(task_tgid(current))
        ) && calendar;
    if (calendar)
        call->state = cm_wallclock_state(call->state);
    if (!call->set)
        return 0;
    call->replacement = *(const struct itimerspec64 *)regs->regs[2];
    if (!itimerspec64_valid(&call->replacement) || (options & ~TFD_SETTIME_FLAGS))
        return 0;
    if (!call->state.active)
        return 0;
    mono = ktime_get();
    now = cm_timerfd_now(ctx->clockid);
    value = timespec64_to_ns(&call->replacement.it_value);
    call->new_remaining = value;
    call->new_interval = timespec64_to_ns(&call->replacement.it_interval);
    if (value) {
        if (options & TFD_TIMER_ABSTIME) {
            s64 offset;

            if (!cm_shadow_offset(&call->state, mono, &offset) ||
                check_sub_overflow(value, now, &call->new_remaining) ||
                check_sub_overflow(call->new_remaining, offset, &call->new_remaining))
                goto rejected;
            if (!cm_inverse_deadline(&call->state, value, now, mono, true, &scaled))
                goto rejected;
        } else {
            cm_inverse_duration(&call->state, value, &scaled);
            if (!scaled)
                scaled = 1;
        }
        call->replacement.it_value = ns_to_timespec64(scaled);
    }
    value = timespec64_to_ns(&call->replacement.it_interval);
    cm_inverse_duration(&call->state, value, &scaled);
    if (value && !scaled)
        scaled = 1;
    call->replacement.it_interval = ns_to_timespec64(scaled);
    regs->regs[2] = (unsigned long)&call->replacement;
    atomic64_inc(&cm_timerfd_mapped);
    return 0;
rejected:
    atomic64_inc(&cm_device_rejected);
    return 0;
}
NOKPROBE_SYMBOL(cm_timerfd_enter);

static int cm_timerfd_return(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    struct cm_timerfd_call *call = (void *)instance->data;
    struct cm_timerfd_record *record;
    struct cm_shadow_state state = cm_shadow_snapshot();
    unsigned long flags;
    s64 value;

    if (!(int)regs->regs[0] && call->output) {
        if (!call->set && !call->state.active &&
            timespec64_to_ns(&call->output->it_interval) > 0) {
            struct cm_timerfd_ctx *ctx = call->file->private_data;
            s64 expected = timespec64_to_ns(&call->output->it_interval);
            s64 remaining = cm_timerfd_alarm(ctx) ?
                ctx->t.alarm.node.expires : hrtimer_get_expires(&ctx->t.tmr);

            remaining -= cm_timerfd_base_now(ctx);
            if (remaining < 0)
                remaining = 0;
            remaining -= timespec64_to_ns(&call->output->it_value);
            if (ctx->tintv == expected &&
                remaining > -NSEC_PER_MSEC && remaining < NSEC_PER_MSEC)
                WRITE_ONCE(cm_timerfd_layout_valid, true);
            else
                atomic64_inc(&cm_device_rejected);
        }
        value = call->old_num ?
            cm_scale_duration(timespec64_to_ns(&call->output->it_value),
                               call->old_num, call->old_den) :
            max_t(s64, call->frozen_remaining, 0);
        call->output->it_value = ns_to_timespec64(value);
        value = call->old_num ?
            cm_scale_duration(timespec64_to_ns(&call->output->it_interval),
                               call->old_num, call->old_den) :
            max_t(s64, call->frozen_interval, 0);
        call->output->it_interval = ns_to_timespec64(value);
    }
    spin_lock_irqsave(&cm_timerfd_lock, flags);
    record = cm_timerfd_find(call->file->private_data);
    if (record) {
        if (call->set && (!(int)regs->regs[0] || (int)regs->regs[0] == -ECANCELED)) {
            record->numerator = call->state.numerator;
            record->denominator = call->state.denominator;
            record->mapping_anchor_ns = call->state.anchor_ns;
            record->mapping_offset_ns = call->state.offset_ns;
            record->wallclock_generation = call->state.wallclock_generation;
            record->real_deadline = call->real_deadline;
            if (!call->state.numerator) {
                record->frozen_remaining = call->new_remaining;
                record->frozen_interval = call->new_interval;
            }
        }
        record->busy--;
        cm_timerfd_rebase(record, &state);
    }
    spin_unlock_irqrestore(&cm_timerfd_lock, flags);
    fput(call->file);
    return 0;
}
NOKPROBE_SYMBOL(cm_timerfd_return);

static struct kprobe cm_device_probes[] = {
    { .symbol_name = "timerfd_show", .pre_handler = cm_timerfd_show_enter },
    { .symbol_name = "timerfd_release", .pre_handler = cm_timerfd_release_enter },
};

#define CM_TIMERFD_PROBE(name) { .kp = { .symbol_name = name }, \
    .entry_handler = cm_timerfd_enter, .handler = cm_timerfd_return, \
    .maxactive = 128, .data_size = sizeof(struct cm_timerfd_call) }
static struct kretprobe cm_timerfd_probes[] = {
    CM_TIMERFD_PROBE("do_timerfd_settime"),
    CM_TIMERFD_PROBE("do_timerfd_gettime"),
};
static unsigned int cm_device_count, cm_timerfd_probe_count;
static bool cm_input_registered;

static void cm_device_stop(void)
{
    struct cm_timerfd_record *record;
    struct hlist_node *next;
    unsigned int bucket;

    while (cm_timerfd_probe_count)
        unregister_kretprobe(&cm_timerfd_probes[--cm_timerfd_probe_count]);
    while (cm_device_count)
        unregister_kprobe(&cm_device_probes[--cm_device_count]);
    if (cm_input_registered) {
        unregister_kretprobe(&cm_input_probe);
        cm_input_registered = false;
    }
    hash_for_each_safe(cm_timerfds, bucket, next, record, node) {
        hash_del(&record->node);
        put_pid(record->owner);
        kfree(record);
    }
    cm_timerfd_count = 0;
}

static int cm_device_start(void)
{
    const char *name __maybe_unused = cm_input_probe.kp.symbol_name;
    int result = register_kretprobe(&cm_input_probe);

    if (result) {
#ifdef MIH_CLOCK_ABI
        pr_err("madeinheaven: cannot register %s: %d\n", name, result);
#endif
        return result;
    }
    cm_input_registered = true;
    while (cm_device_count < ARRAY_SIZE(cm_device_probes)) {
        name = cm_device_probes[cm_device_count].symbol_name;
        result = register_kprobe(&cm_device_probes[cm_device_count]);
        if (result)
            goto failed;
        cm_device_count++;
    }
    while (cm_timerfd_probe_count < ARRAY_SIZE(cm_timerfd_probes)) {
        name = cm_timerfd_probes[cm_timerfd_probe_count].kp.symbol_name;
        result = register_kretprobe(&cm_timerfd_probes[cm_timerfd_probe_count]);
        if (result)
            goto failed;
        cm_timerfd_probe_count++;
    }
#ifndef MIH_CLOCK_ABI
    cm_timerfd_discover_system();
#endif
    return 0;
failed:
#ifdef MIH_CLOCK_ABI
    pr_err("madeinheaven: cannot register %s: %d\n", name, result);
#endif
    cm_device_stop();
    return result;
}

static int cm_device_status(char *buffer, size_t size)
{
    unsigned long missed = READ_ONCE(cm_input_probe.nmissed);
    unsigned int i;
    int length;

    for (i = 0; i < cm_timerfd_probe_count; i++)
        missed += READ_ONCE(cm_timerfd_probes[i].nmissed) +
                  READ_ONCE(cm_timerfd_probes[i].kp.nmissed);
    for (i = 0; i < cm_device_count; i++)
        missed += READ_ONCE(cm_device_probes[i].nmissed);
    length = scnprintf(buffer, size,
                     "input_mapped=%lld\ndevice_rejected=%lld\ndevice_missed=%lu\n"
                     "timerfd_ready=%u\ntimerfd_layout_valid=%u\ntimerfd_tracked=%u\ntimerfd_mapped=%lld\n"
                     "timerfd_retimed=%lld\ntimerfd_retry=%lld\n",
                     atomic64_read(&cm_input_mapped), atomic64_read(&cm_device_rejected),
                     missed, !!READ_ONCE(cm_timerfd_fops), READ_ONCE(cm_timerfd_layout_valid),
                     READ_ONCE(cm_timerfd_count),
                     atomic64_read(&cm_timerfd_mapped), atomic64_read(&cm_timerfd_retimed),
                     atomic64_read(&cm_timerfd_retry));
    length += scnprintf(buffer + length, size - length,
                  "wallclock_notifications=%lld\nwallclock_notification_sources=%u\n"
                  "futex_retimed=%lld\nfutex_early_retried=%lld\n",
                  atomic64_read(&cm_wallclock_notifications),
                  READ_ONCE(cm_wallclock_notification_sources),
                  atomic64_read(&cm_futex_retimed), atomic64_read(&cm_futex_early));
    return length;
}

#endif
