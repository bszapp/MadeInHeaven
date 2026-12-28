/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MADEINHEAVEN_DISPLAY_HANDOFF_H
#define MADEINHEAVEN_DISPLAY_HANDOFF_H
#include <poll.h>
#include <stddef.h>
#include <sys/system_properties.h>
#include <time.h>

/* Android 15 arm64, frameworks/native/services/surfaceflinger/Scheduler.
 * The three callback owners cache the same vsync that their dispatch entries
 * last executed. A negative clock step must move both copies together. Never
 * infer a timestamp from its numeric proximity to the current time alone. */
struct cm_sf_registration {
    uintptr_t dispatch, control;
    int64_t token;
    uint8_t valid, pad[7];
};
struct cm_sf_vsync {
    uintptr_t reg;
    uint64_t label[7];
    int64_t work, last, callback, vsync;
    uint8_t scheduled, pad[7];
    char name[24];
};
struct cm_sf_event_thread {
    char name[24];
    uint64_t traced[11];
    int64_t work, ready;
    uintptr_t schedule, control;
    int64_t last;
    struct cm_sf_registration registration;
};
struct cm_sf_timing { int64_t work, ready, previous; };
struct cm_sf_entry {
    char name[24];
    uint64_t callback[7];
    struct cm_sf_timing timing;
    int64_t min_distance;
    int64_t wake, target, ready;
    uint8_t armed, pad1[7];
    int64_t last;
    uint8_t dispatched, pad2[7];
    struct cm_sf_timing update;
    uint8_t pending, pad3[7];
    uint64_t mutex[5], condition[6];
    uint8_t running;
};
struct cm_sf_queue {
    uintptr_t vptr;
    uint64_t mutex[5];
    uint8_t running, pad[7];
    uintptr_t keeper, tracker, tracker_control;
    int64_t slack, min_distance, token, reserved, count;
    struct { int64_t token; uintptr_t entry, control; } callbacks[5];
    int64_t storage, alarm, last_callback, last_schedule;
};
struct cm_sf_predictor {
    uintptr_t vptr, clock;
    uint64_t display_id, trace, history, minimum, tolerance, mutex[5];
    int64_t known;
    uint8_t has_known, pad[7];
    uint64_t rates[5], index;
    uintptr_t begin, end, capacity;
};
struct cm_sf {
    pid_t pid;
    int pidfd;
    uintptr_t trace[3];
    uintptr_t last_commit;
};
struct cm_sf_clocks {
    struct iovec locations[48];
    int64_t times[48];
    size_t count;
};
static const char *const cm_sf_name[] = { "sf", "app", "appSf" };
static const char *const cm_sf_trace[] = { "VSYNC-sf", "VSYNC-app", "VSYNC-appSf" };

static uintptr_t cm_sf_untag(uintptr_t value)
{
    return value & UINT64_C(0x00ffffffffffffff);
}

static bool cm_sf_name_is(const char *s, const char *name)
{
    size_t n = strlen(name);
    return (unsigned char)*s == 2 * n && !memcmp(s + 1, name, n + 1);
}

static bool cm_sf_read(const struct cm_sf *sf, uintptr_t at, void *object, size_t size)
{
    struct iovec local = {object, size}, remote = {(void *)at, size};
    return at && !(at & 7) && process_vm_readv(sf->pid, &local, 1, &remote, 1, 0) == (ssize_t)size;
}

/* The pearl Android 15 compositor also keeps a monotonic timestamp outside
 * the scheduler. SurfaceFlinger::commit compares systemTime(MONOTONIC) to it
 * before accepting any buffers. Match this build and both references to the
 * timestamp in its writable segment. Leave the vendor threshold untouched. */
static bool cm_sf_commit_clock(struct cm_sf *sf, FILE *maps)
{
    char device[PROP_VALUE_MAX], line[512];
    if (__system_property_get("ro.product.device", device) <= 0) return false;
    if (strcmp(device, "pearl")) return true;
    static const uint8_t build_id[16] = {
        0x57, 0x73, 0x15, 0x89, 0x14, 0x23, 0xc7, 0x46,
        0xbd, 0xec, 0x0d, 0xb3, 0x82, 0x93, 0x78, 0x10
    };
    static const uint32_t compare[] = {
        0x94172434, 0xaa0003f5, 0x94173e2e, 0xf00031f4, 0xf9451a88,
        0xf9400817, 0xcb0802a8, 0xeb17011f, 0x5400064a
    };
    uintptr_t base = 0, start, end, offset;
    unsigned long file_id = 0, inode;
    bool verified = false;
    while (fgets(line, sizeof(line), maps)) {
        char perm[5], path[128];
        if (sscanf(line, "%lx-%lx %4s %lx %*s %lu %127s", &start, &end, perm, &offset,
                   &inode, path) != 6 || !inode || end <= start ||
            strcmp(path, "/system_ext/lib64/libsurfaceflinger.so")) continue;
        if (!offset && !strcmp(perm, "r--p") && end - start >= 0x2f8) {
            uint8_t id[sizeof(build_id)];
            if (base || !cm_sf_read(sf, start + 0x2e8, id, sizeof(id)) ||
                memcmp(id, build_id, sizeof(id))) return false;
            base = start;
            file_id = inode;
        } else if (base && inode == file_id && start - base == offset) {
            if (offset == 0x360000 && !strcmp(perm, "r-xp") && end - base >= 0x491550) {
                uint32_t code[sizeof(compare) / sizeof(*compare)], pair[2];
                verified = cm_sf_read(sf, base + 0x491460, code, sizeof(code)) &&
                           !memcmp(code, compare, sizeof(code)) &&
                           cm_sf_read(sf, base + 0x491548, pair, sizeof(pair)) &&
                           pair[1] == 0xf9051a95;
            } else if (verified && offset == 0xacc000 && !strcmp(perm, "rw-p") &&
                       end - base >= 0xad0a38) {
                sf->last_commit = base + 0xad0a30;
                return true;
            }
        }
    }
    return false;
}

/* Only look for the three libc++ inline trace labels in the compositor's
 * primary allocator. No memory contents are logged or saved between runs. */
static bool cm_sf_identify(struct cm_sf *sf, const char *status)
{
    char path[96], line[512], sdk[PROP_VALUE_MAX];
    const char *id = strstr(status, "\ndisplay_surfaceflinger_pid=");
    if (!id || sscanf(id, "\ndisplay_surfaceflinger_pid=%d", &sf->pid) != 1 || sf->pid <= 1 ||
        __system_property_get("ro.build.version.sdk", sdk) <= 0 || strcmp(sdk, "35")) return false;
    sf->pidfd = syscall(__NR_pidfd_open, sf->pid, 0);
    if (sf->pidfd < 0) return false;
    snprintf(path, sizeof(path), "/proc/%d/exe", sf->pid);
    ssize_t n = readlink(path, line, sizeof(line) - 1);
    if (n < 0) return false;
    line[n] = 0;
    if (strcmp(line, "/system/bin/surfaceflinger")) return false;
    snprintf(path, sizeof(path), "/proc/%d/maps", sf->pid);
    FILE *maps = fopen(path, "re");
    if (!maps) return false;
    if (!cm_sf_commit_clock(sf, maps)) {
        fclose(maps);
        fprintf(stderr, "display commit clock unavailable for this build\n");
        return false;
    }
    rewind(maps);
    const size_t block = 256 * 1024;
    char *buffer = malloc(block + 16);
    unsigned found = 0;
    while (buffer && found < 3 && fgets(line, sizeof(line), maps)) {
        uintptr_t start, end;
        if (!strstr(line, "rw-p") || !strstr(line, "[anon:scudo:primary]") ||
            sscanf(line, "%lx-%lx", &start, &end) != 2 || end <= start || end - start > (16U << 20))
            continue;
        for (uintptr_t p = start; p < end && found < 3; p += block) {
            size_t size = end - p < block + 16 ? end - p : block + 16;
            if (!cm_sf_read(sf, p, buffer, size)) break;
            for (size_t i = 0; i + 16 <= size && i < block; i += 8) {
                if (buffer[i + 1] != 'V' || buffer[i + 2] != 'S') continue;
                for (int k = 0; k < 3; k++) {
                    if (sf->trace[k] || !cm_sf_name_is(buffer + i, cm_sf_trace[k])) continue;
                    sf->trace[k] = p + i;
                    found++;
                }
            }
        }
    }
    free(buffer);
    fclose(maps);
    return found == 3;
}

static bool cm_sf_time(struct cm_sf_clocks *clocks, uintptr_t address, int64_t stamp,
                       int64_t now, int64_t delta)
{
    if (stamp <= 0 || stamp > now + 500000000LL || (address & 7)) return false;
    if (stamp <= -delta) return true; /* An old, already expired sample. */
    size_t i = clocks->count;
    if (i >= sizeof(clocks->times) / sizeof(clocks->times[0])) return false;
    for (size_t j = 0; j < i; j++)
        if (clocks->locations[j].iov_base == (void *)address) return false;
    clocks->locations[i] = (struct iovec){(void *)address, sizeof(stamp)};
    clocks->times[i] = stamp + delta;
    clocks->count++;
    return true;
}

/* snapToVsync rounds toward zero. A history still in the future can therefore
 * skip an additional period on every frame, even after dispatch has resumed. */
static bool cm_sf_history(const struct cm_sf *sf, struct cm_sf_clocks *clocks,
                          const struct cm_sf_queue *queue, int64_t now, int64_t delta)
{
    struct cm_sf_predictor p;
    uintptr_t predictor = cm_sf_untag(queue->tracker);
    int64_t samples[20];
    if (!cm_sf_read(sf, predictor, &p, sizeof(p)) || p.history != 20 || p.minimum != 6 ||
        p.tolerance != 20 || (uint32_t)p.mutex[0] || p.has_known > 1 || p.index >= p.history ||
        p.begin > p.end || p.end > p.capacity || p.capacity - p.begin > 32 * sizeof(int64_t) ||
        (p.end - p.begin) % sizeof(int64_t)) return false;
    if (p.has_known && !cm_sf_time(clocks, predictor + offsetof(struct cm_sf_predictor, known),
                                   p.known, now, delta)) return false;
    size_t count = (p.end - p.begin) / sizeof(int64_t);
    if (!count) return true;
    uintptr_t data = cm_sf_untag(p.begin);
    if (count > p.history || p.index >= count ||
        !cm_sf_read(sf, data, samples, count * sizeof(int64_t))) return false;
    for (size_t i = 0; i < count; i++) {
        if (!cm_sf_time(clocks, data + i * sizeof(int64_t), samples[i], now, delta)) return false;
    }
    return true;
}

/* Follow the active registrations back to one queue, then verify each token,
 * callback name, period, arming state and duplicated target before a handoff. */
static bool cm_sf_snapshot(const struct cm_sf *sf, struct cm_sf_clocks *clocks, int64_t delta)
{
    struct timespec ts;
    if (delta > 0 || delta == INT64_MIN || clock_gettime(CLOCK_MONOTONIC, &ts)) return false;
    int64_t now;
    if (__builtin_sub_overflow(ts.tv_sec * 1000000000LL + ts.tv_nsec, delta, &now) ||
        now > INT64_MAX - 500000000LL) return false;
    struct cm_sf_queue q;
    uintptr_t queue = 0;
    int64_t earliest = INT64_MAX;
    clocks->count = 0;
    if (sf->last_commit) {
        int64_t last;
        if (!cm_sf_read(sf, sf->last_commit, &last, sizeof(last)) || last <= 0 ||
            last > now + 10000000LL ||
            !cm_sf_time(clocks, sf->last_commit, last, now, delta)) return false;
    }
    for (int k = 0; k < 3; ++k) {
        uintptr_t trace = sf->trace[k], owner_time;
        struct cm_sf_registration reg;
        int64_t value, work, ready;
        if (k == 0) {
            struct cm_sf_vsync owner;
            uintptr_t base = trace - offsetof(struct cm_sf_vsync, name);
            if (!cm_sf_read(sf, base, &owner, sizeof(owner)) ||
                !cm_sf_name_is(owner.name, cm_sf_trace[k]) ||
                !cm_sf_name_is((const char *)owner.label, "VsyncWorkDuration-sf") ||
                !cm_sf_read(sf, cm_sf_untag(owner.reg), &reg, sizeof(reg)) || owner.scheduled > 1)
                return false;
            owner_time = base + offsetof(struct cm_sf_vsync, last);
            value = owner.last;
            work = owner.work;
            ready = 0;
            if (owner.scheduled &&
                (!cm_sf_time(clocks, base + offsetof(struct cm_sf_vsync, callback),
                             owner.callback, now, delta) ||
                 !cm_sf_time(clocks, base + offsetof(struct cm_sf_vsync, vsync),
                             owner.vsync, now, delta) || owner.vsync - owner.callback != work))
                return false;
        } else {
            struct cm_sf_event_thread owner;
            if (!cm_sf_read(sf, trace, &owner, sizeof(owner)) ||
                !cm_sf_name_is(owner.name, cm_sf_trace[k])) return false;
            reg = owner.registration;
            owner_time = trace + offsetof(struct cm_sf_event_thread, last);
            value = owner.last;
            work = owner.work;
            ready = owner.ready;
        }
        if (reg.valid != 1 || !reg.control || reg.token <= 0) return false;
        if (!k) {
            queue = cm_sf_untag(reg.dispatch);
            if (!cm_sf_read(sf, queue, &q, sizeof(q)) || q.running != 1 || q.count != 3 ||
                q.min_distance != 3000000 || q.slack != 500000 || (uint32_t)q.mutex[0]) return false;
        } else if (queue != cm_sf_untag(reg.dispatch)) return false;
        uintptr_t address = 0;
        for (int j = 0; j < 3; j++)
            if (q.callbacks[j].token == reg.token) address = cm_sf_untag(q.callbacks[j].entry);
        struct cm_sf_entry entry;
        if (!cm_sf_read(sf, address, &entry, sizeof(entry)) ||
            !cm_sf_name_is(entry.name, cm_sf_name[k]) || entry.min_distance != q.min_distance ||
            entry.running || entry.armed > 1 || entry.pending || entry.dispatched != 1 ||
            entry.last != value || work <= 0 || work > 100000000 || ready < 0 || ready > 100000000 ||
            entry.timing.work != work || entry.timing.ready != ready) return false;
#define CM_SF_ENTRY_TIME(field) cm_sf_time(clocks, address + offsetof(struct cm_sf_entry, field), \
                                          entry.field, now, delta)
        if (!cm_sf_time(clocks, owner_time, value, now, delta) ||
            !CM_SF_ENTRY_TIME(last) || !CM_SF_ENTRY_TIME(timing.previous)) return false;
        if (entry.armed) {
            if (!CM_SF_ENTRY_TIME(wake) || !CM_SF_ENTRY_TIME(target) || !CM_SF_ENTRY_TIME(ready) ||
                entry.target - entry.ready != ready || entry.wake > entry.ready) return false;
            if (entry.wake < earliest) earliest = entry.wake;
        }
#undef CM_SF_ENTRY_TIME
    }
    if (q.alarm != earliest) return false;
    if (q.alarm != INT64_MAX && !cm_sf_time(clocks, queue + offsetof(struct cm_sf_queue, alarm),
                                            q.alarm, now, delta)) return false;
    return cm_sf_history(sf, clocks, &q, now, delta);
}

static bool cm_sf_ready(const char *status)
{
    struct cm_sf sf = {.pidfd = -1};
    struct cm_sf_clocks sample;
    bool ok = false;
    if (cm_sf_identify(&sf, status) && !syscall(__NR_pidfd_send_signal, sf.pidfd, 0, NULL, 0)) {
        for (int i = 0; i < 10 && !ok; i++) {
            ok = cm_sf_snapshot(&sf, &sample, 0);
            if (!ok) usleep(1200);
        }
    }
    if (sf.pidfd >= 0) close(sf.pidfd);
    printf("display clock check: sf/app/appSf %s\n", ok ? "verified" : "unavailable");
    if (ok && sf.last_commit) puts("display commit clock: pearl verified");
    return ok;
}

/* A frame in progress can still submit its old target to the hardware
 * composer after the clock changes. On pearl, wait for the main looper to
 * return to epoll before taking the final snapshot. */
static bool cm_sf_idle(const struct cm_sf *sf)
{
    if (!sf->last_commit) return true;
    char path[64], wait[64];
    snprintf(path, sizeof(path), "/proc/%d/wchan", sf->pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, wait, sizeof(wait) - 1);
    close(fd);
    if (n <= 0) return false;
    wait[n] = 0;
    wait[strcspn(wait, "\r\n")] = 0;
    return !strcmp(wait, "do_epoll_wait");
}

static bool cm_sf_stopped(pid_t pid)
{
    char path[96], state[256];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *dir = opendir(path);
    if (!dir) return false;
    struct dirent *e;
    bool all = true, leader = false;
    while ((e = readdir(dir))) {
        int tid = atoi(e->d_name);
        if (tid <= 0) continue;
        snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, tid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) { all = false; break; }
        ssize_t n = read(fd, state, sizeof(state) - 1);
        close(fd);
        if (n <= 0) { all = false; break; }
        state[n] = 0;
        char *end = strrchr(state, ')');
        if (!end || strncmp(end, ") T ", 4)) { all = false; break; }
        if (tid == pid) leader = true;
    }
    closedir(dir);
    return all && leader;
}

/* Keep the compositor quiescent only across the final clock commit. A separate
 * child holds the same pidfd and resumes it even if the loader dies or stalls.
 * This does not depend on a system-server callback, Binder, or a virtual sleep. */
static int cm_sf_handoff(void)
{
    char status[4096];
    if (cm_read_node_status(status, sizeof(status))) return -1;
    const char *field = strstr(status, "\noffset_ns=");
    if (!field || !strstr(status, "\nrate=1/1\n")) return -1;
    int64_t delta = strtoll(field + strlen("\noffset_ns="), NULL, 10);
    if (delta >= 0 || !strstr(status, "\nrefresh_compensation=1\n"))
        return cm_node_command("handoff");
    struct cm_sf sf = {.pidfd = -1};
    struct cm_sf_clocks clocks;
    int result = -1, ends[2];
    bool attempted = false;
    if (!cm_sf_identify(&sf, status) || cm_sf_stopped(sf.pid) || pipe2(ends, O_CLOEXEC)) goto done;
    uint64_t start = cm_physical_ns();
    pid_t guard = fork();
    if (!guard) {
        close(ends[1]);
        struct pollfd p = {ends[0], POLLIN, 0};
        poll(&p, 1, 300);
        syscall(__NR_pidfd_send_signal, sf.pidfd, SIGCONT, NULL, 0);
        _exit(0);
    }
    close(ends[0]);
    if (guard < 0) { close(ends[1]); goto done; }
    int busy = 0;
    for (int i = 0; i < 32 && cm_physical_ns() - start < 100000000; ++i) {
        if (!cm_sf_snapshot(&sf, &clocks, delta)) { usleep(1400); continue; }
        if (!cm_sf_idle(&sf)) { ++busy; usleep(900); continue; }
        int64_t commit = sf.last_commit ? clocks.times[0] : 0;
        if (cm_physical_ns() - start >= 100000000) break;
        if (syscall(__NR_pidfd_send_signal, sf.pidfd, SIGSTOP, NULL, 0)) break;
        uint64_t until = cm_physical_ns() + 12000000;
        bool paused;
        while (!(paused = cm_sf_stopped(sf.pid)) && cm_physical_ns() < until) usleep(200);
        if (paused && cm_sf_snapshot(&sf, &clocks, delta) &&
            (!sf.last_commit || clocks.times[0] == commit)) {
            attempted = true;
            result = cm_node_command("handoff");
            if (!result) {
                size_t bytes = clocks.count * sizeof(int64_t);
                struct iovec values = {clocks.times, bytes};
                ssize_t written = -1;
                if (cm_physical_ns() - start < 240000000 && cm_sf_stopped(sf.pid))
                    written = process_vm_writev(sf.pid, &values, 1, clocks.locations, clocks.count, 0);
                printf("display clock handoff: delta_ns=%lld timestamps=%zu written=%zd errno=%d\n",
                       (long long)delta, clocks.count, written, written < 0 ? errno : 0);
                if (sf.last_commit && written >= (ssize_t)sizeof(int64_t) &&
                    clocks.locations[0].iov_base == (void *)sf.last_commit)
                    puts("display commit clock synchronized");
                if (written != (ssize_t)bytes) fprintf(stderr, "display clock sync incomplete\n");
            }
            break;
        }
        syscall(__NR_pidfd_send_signal, sf.pidfd, SIGCONT, NULL, 0);
        usleep(1200);
    }
    close(ends[1]);
    syscall(__NR_pidfd_send_signal, sf.pidfd, SIGCONT, NULL, 0);
    while (waitpid(guard, NULL, 0) < 0 && errno == EINTR) {}
    if (sf.last_commit) printf("display compositor idle=%d busy_samples=%d\n", attempted, busy);
    printf("display sync result=%d elapsed_us=%llu\n", result,
           (unsigned long long)((cm_physical_ns() - start) / 1000));
done:
    if (sf.pidfd >= 0) close(sf.pidfd);
    if (!attempted) {
        fprintf(stderr, "display clocks unavailable at exit, skipping compositor update\n");
        return cm_node_command("handoff");
    }
    return result;
}
#endif
