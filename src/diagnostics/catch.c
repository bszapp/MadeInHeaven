/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/times.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#define ROOT_MANAGER_DIR "/data/adb"
#define ANDROID_LOCAL_DIR "/data/local"
#define COLLECTOR_DIR "/madeinheaven-catch"
#define CHUNK (16UL * 1024 * 1024)
#define KEEP 64
#define SNAPSHOT (8UL * 1024 * 1024)
static const char *state_dir;
static int sink = -1;
static bool journal;
static size_t used;
static bool write_failed;
static volatile sig_atomic_t stopping;

static void stop(int sig) { (void)sig; stopping = 1; }
static uint64_t seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec;
}
/* Linux times() returns jiffies in USER_HZ. Its origin is arbitrary and it
 * does not follow the module's POSIX clock offsets, even across handoff. */
static uint64_t ticks_ms(void) {
    static long hz;
    if (!hz) hz = sysconf(_SC_CLK_TCK);
    clock_t ticks = times(NULL);
    if (ticks == (clock_t)-1 || hz <= 0) return seconds() * 1000;
    return (uint64_t)ticks * 1000 / (uint64_t)hz;
}
static int64_t clock_ns(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) return -1;
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static bool safe_state_parent(const char *name) {
    struct stat st;
    return lstat(name, &st) == 0 && S_ISDIR(st.st_mode) && !st.st_uid &&
           !(st.st_mode & 0022) && access(name, W_OK | X_OK) == 0;
}
static void path(char *out, size_t size, int index) {
    snprintf(out, size, "%s/journal.%02d", state_dir, index);
}
static void emit(const void *data, size_t size) {
    const char *p = data;
    while (size && sink >= 0) {
        if (journal && used >= CHUNK) {
            close(sink);
            char from[256], to[256];
            path(to, sizeof(to), KEEP - 1);
            unlink(to);
            for (int i = KEEP - 2; i >= 0; i--) {
                path(from, sizeof(from), i); path(to, sizeof(to), i + 1);
                rename(from, to);
            }
            path(from, sizeof(from), 0);
            sink = open(from, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
            used = 0;
            if (sink < 0) return;
        }
        size_t count = journal && size > CHUNK - used ? CHUNK - used : size;
        ssize_t n = write(sink, p, count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { write_failed = true; return; }
        p += n; size -= (size_t)n; used += (size_t)n;
    }
}
static void text(const char *value) { emit(value, strlen(value)); }
static void heading(const char *name) {
    char line[1024];
    time_t now = time(NULL);
    snprintf(line, sizeof(line), "\n===== %s | wall=%lld monotonic=%llu =====\n",
             name, (long long)now, (unsigned long long)seconds());
    text(line);
}
static void failure(const char *name) {
    char line[1024];
    snprintf(line, sizeof(line), "%s: %s\n", name, strerror(errno)); text(line);
}
static void file_dump(const char *name) {
    heading(name);
    gzFile f = gzopen(name, "rb"); /* zlib accepts both plain and gzip files. */
    if (!f) { failure(name); return; }
    size_t dir_len = strlen(state_dir);
    bool is_journal = !strncmp(name, state_dir, dir_len) &&
                      !strncmp(name + dir_len, "/journal.", sizeof("/journal.") - 1);
    size_t limit = is_journal ? CHUNK : SNAPSHOT;
    char buf[8192]; size_t total = 0; int n;
    while (total < limit && (n = gzread(f, buf, sizeof(buf))) > 0) {
        emit(buf, (size_t)n); total += (size_t)n;
    }
    if (total >= limit && limit == SNAPSHOT) text("\n[per-file snapshot truncated at 8 MiB]\n");
    if (!gzeof(f) && total < limit) {
        int code; const char *error = gzerror(f, &code);
        text("\nread error: "); text(error); text("\n");
    }
    gzclose(f);
}
static void directory_dump(const char *name) {
    heading(name);
    DIR *dir = opendir(name);
    if (!dir) { failure(name); return; }
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] == '.') continue;
        char full[1024]; struct stat st;
        snprintf(full, sizeof(full), "%s/%s", name, entry->d_name);
        if (lstat(full, &st) || !S_ISREG(st.st_mode)) continue;
        /* Native tombstone protobufs are accompanied by a readable text file. */
        if (strstr(entry->d_name, ".pb")) continue;
        file_dump(full);
    }
    closedir(dir);
}
static pid_t spawn(char *const args[], int *reader) {
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC)) return -1;
    pid_t pid = fork();
    if (!pid) {
        setpgid(0, 0);
        dup2(pipefd[1], STDOUT_FILENO); dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]); close(pipefd[1]);
        execvp(args[0], args);
        perror(args[0]); _exit(127);
    }
    close(pipefd[1]);
    if (pid < 0) { close(pipefd[0]); return -1; }
    setpgid(pid, pid);
    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    *reader = pipefd[0]; return pid;
}
static void command(const char *name, char *const args[]) {
    heading(name);
    int fd; pid_t pid = spawn(args, &fd);
    if (pid < 0) { failure("spawn"); return; }
    uint64_t deadline = ticks_ms() + 20000;
    size_t total = 0; bool done = false;
    while (!done && ticks_ms() < deadline && total < SNAPSHOT) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 200) < 0 && errno != EINTR) break;
        char buf[8192]; ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            emit(buf, (size_t)n); total += (size_t)n;
            if (total >= SNAPSHOT) break;
        }
        if (n == 0) done = true;
    }
    if (!done) { text("\n[command timed out or reached 8 MiB]\n"); kill(-pid, SIGKILL); }
    close(fd); int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    char line[128]; snprintf(line, sizeof(line), "\ncommand wait status=%d\n", status); text(line);
}
static void snapshot(void) {
    char *uname_args[] = { "uname", "-a", NULL };
    char *props[] = { "getprop", NULL };
    char *logcat[] = { "logcat", "-b", "all", "-d", "-v", "threadtime", NULL };
    char *oldlog[] = { "logcat", "-L", "-b", "all", "-d", "-v", "threadtime", NULL };
    char *dmesg[] = { "dmesg", NULL };
    char *processes[] = { "ps", "-A", "-Z", NULL };
    char *selinux[] = { "getenforce", NULL };
    command("uname", uname_args); command("properties / boot reasons", props);
    command("processes and SELinux domains", processes); command("SELinux", selinux);
    file_dump("/proc/version"); file_dump("/proc/sys/kernel/random/boot_id");
    file_dump("/proc/modules"); file_dump("/dev/madeinheaven");
    file_dump("/dev/madeinheaven-ui-helper.log");
    command("current logcat", logcat); command("previous boot logcat if supported", oldlog);
    command("kernel ring buffer", dmesg);
    directory_dump("/sys/fs/pstore"); file_dump("/proc/last_kmsg");
    directory_dump("/data/tombstones"); directory_dump("/data/anr");
    directory_dump("/data/system/dropbox");
}
static void display_settings(const char *status);
/* Return 1 for present, 0 for gone, -1 for inconclusive errors. */
static int watch_file(const char *name, uint64_t *previous, bool module) {
    /* Hash the bounded snapshot so transient character-device status is noticed. */
    int fd = open(name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int error = errno;
        uint64_t value = UINT64_MAX - (unsigned)error;
        if (*previous != value) { heading(name); errno = error; failure(name); *previous = value; }
        return error == ENOENT || error == ENODEV || error == ENXIO ? 0 : -1;
    }
    struct stat st;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 65536)
        lseek(fd, st.st_size - 65536, SEEK_SET);
    char buf[65537]; ssize_t n = read(fd, buf, sizeof(buf) - 1); int error = errno; close(fd);
    if (n < 0) { errno = error; failure(name); return -1; }
    uint64_t hash = 1469598103934665603ULL;
    for (ssize_t i = 0; i < n; i++) hash = (hash ^ (unsigned char)buf[i]) * 1099511628211ULL;
    if (hash != *previous) {
        heading(name); emit(buf, (size_t)n); *previous = hash;
        if (module) { buf[n] = '\0'; display_settings(buf); }
    }
    return 1;
}
/* Keep each slow Binder service off the logcat/dmesg reader. Only store
 * scheduling rows, even when the vendor needs a full SurfaceFlinger dump. */
#define VSYNC_ROWS "grep -E -B 1 -m 48 'hwVsyncState|mIntendedWakeupTime|mLastTimerCallback|lastVsync|mLastDispatchTime|wake up in|missed frame count'"
struct display_probe {
    const char *name;
    char *script;
    pid_t pid;
    int fd;
    unsigned sample;
    uint64_t start;
    size_t size;
    char data[8192];
};
static struct display_probe probes[] = {
    { .name = "SurfaceFlinger", .fd = -1, .script =
        "rows=$(dumpsys -t 1 SurfaceFlinger --vsync | " VSYNC_ROWS ")\n"
        "printf '%s\\n' \"$rows\"\n"
        "case \"$rows\" in *lastVsync*) exit 0;; esac\n"
        "echo '[no lastVsync in --vsync, trying full dump]'\n"
        "dumpsys -t 1 SurfaceFlinger | " VSYNC_ROWS },
    { .name = "input", .fd = -1, .script =
        "dumpsys -t 1 input | grep -E -m 24 'DispatchEnabled:|DispatchFrozen:|InboundQueue:|PendingEvent: <none>|[Ww]aitQueue: [1-9]|[Oo]utboundQueue: [1-9]|responsive=false'" },
    { .name = "SystemUI", .fd = -1, .script =
        "dumpsys -t 1 gfxinfo com.android.systemui | grep -E -m 12 'Stats since:|Total frames rendered:|Janky frames:|Number Missed Vsync:|Number High input latency:|Number Frame deadline missed:'" },
    { .name = "main_threads", .fd = -1, .script =
        "for name in surfaceflinger system_server com.android.systemui com.miui.home; do\n"
        "  pids=$(pidof \"$name\")\n"
        "  [ -n \"$pids\" ] || echo \"$name pid=unknown\"\n"
        "  for p in $pids; do\n"
        "    chan=; stats=\n"
        "    read -r chan < /proc/$p/wchan\n"
        "    read -r stats < /proc/$p/schedstat\n"
        "    echo \"$name pid=$p wchan=${chan:-unknown} schedstat=${stats:-unknown}\"\n"
        "  done\n"
        "done" },
};
#define PROBE_COUNT (sizeof(probes) / sizeof(probes[0]))
static bool display_live;
static uint64_t display_change, display_next, display_last;
static unsigned display_sample;
static int64_t display_rate, display_offset;
static uint64_t display_denominator;
static int display_refresh = -1;

static void display_settings(const char *status) {
    const char *rate = strstr(status, "\nrate=");
    const char *refresh = strstr(status, "\nrefresh_compensation=");
    int64_t num, offset;
    uint64_t den;
    int enabled = -1;
    if (!rate || sscanf(rate, "\nrate=%" SCNd64 "/%" SCNu64 "\noffset_ns=%" SCNd64,
                        &num, &den, &offset) != 3) return;
    if (refresh) sscanf(refresh, "\nrefresh_compensation=%d", &enabled);
    /* Coalesce rapid slider updates. Offset alone changes every tick. */
    if (display_live && (display_rate != num || display_denominator != den || display_refresh != enabled))
        display_next = display_last + 1000;
    display_rate = num; display_denominator = den; display_offset = offset;
    display_refresh = enabled;
}

static void display_mark(const char *phase, uint64_t now) {
    char line[448];
    snprintf(line, sizeof(line), "\n[MIH display] sample=%u phase=%s elapsed_ms=%" PRIu64
             " ticks_ms=%" PRIu64 " wall_ns=%" PRId64 " mono_ns=%" PRId64 " boot_ns=%" PRId64
             " last_rate=%" PRId64 "/%" PRIu64 " last_offset_ns=%" PRId64 " last_refresh=%d\n",
             display_sample, phase, now - display_change, now, clock_ns(CLOCK_REALTIME),
             clock_ns(CLOCK_MONOTONIC), clock_ns(CLOCK_BOOTTIME), display_rate,
             display_denominator, display_offset, display_refresh);
    text(line);
}
static void display_collect(struct display_probe *p, uint64_t now) {
    if (p->pid <= 0) return;
    int status = 0;
    pid_t done = waitpid(p->pid, &status, WNOHANG);
    if (done < 0 && errno == EINTR) return;
    if (p->fd < 0) { /* Reap a previously timed-out child without blocking. */
        if (done) p->pid = 0;
        return;
    }
    while (p->size < sizeof(p->data)) {
        ssize_t n = read(p->fd, p->data + p->size, sizeof(p->data) - p->size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        p->size += (size_t)n;
    }
    bool full = p->size == sizeof(p->data);
    if (!done && !full && now - p->start < 2500) return;
    if (!done) kill(-p->pid, SIGKILL);
    else p->pid = 0;
    close(p->fd); p->fd = -1;
    const char *result = full ? "truncated" : !done ? "timeout" : done < 0 ? "wait_error" :
                         status ? "command_failed" : !p->size ? "empty" : "ok";
    char line[192];
    snprintf(line, sizeof(line), "\n[MIH display] sample=%u source=%s duration_ms=%" PRIu64
             " result=%s wait_status=%d\n", p->sample, p->name, now - p->start, result, status);
    text(line); emit(p->data, p->size); text("\n");
}
static void display_watch(int present, uint64_t now) {
    for (size_t i = 0; i < PROBE_COUNT; i++) display_collect(&probes[i], now);
    if (present >= 0 && display_live != (present != 0)) {
        display_live = present != 0;
        display_change = display_next = now;
    }
    if (!display_next || now < display_next) return;
    uint64_t elapsed = now - display_change;
    if (!display_live && elapsed >= 120000) {
        display_mark("window_end", now);
        display_next = 0;
        return;
    }
    display_last = now;
    display_next = now + (!display_live && elapsed < 20000 ? 1000 : 5000);
    display_sample++;
    display_mark(display_live ? "loaded" : "node_gone", now);
    for (size_t i = 0; i < PROBE_COUNT; i++) {
        struct display_probe *p = &probes[i];
        if (p->pid > 0) {
            char line[128];
            snprintf(line, sizeof(line), "[MIH display] sample=%u source=%s still_busy=%u\n",
                     display_sample, p->name, p->sample);
            text(line);
            continue;
        }
        char *args[] = { "/system/bin/sh", "-c", p->script, NULL };
        p->sample = display_sample; p->start = now; p->size = 0;
        p->pid = spawn(args, &p->fd);
        if (p->pid < 0) failure(p->name);
    }
}
struct seen_file { char name[1024]; struct timespec modified; off_t size; };
static struct seen_file seen[1024];
static size_t seen_count;
static void watch_directory(const char *name) {
    DIR *dir = opendir(name);
    if (!dir) return; /* Initial snapshot records inaccessible directories. */
    struct dirent *entry;
    while (!stopping && (entry = readdir(dir))) {
        if (entry->d_name[0] == '.' || strstr(entry->d_name, ".pb")) continue;
        char full[1024]; struct stat st;
        snprintf(full, sizeof(full), "%s/%s", name, entry->d_name);
        if (lstat(full, &st) || !S_ISREG(st.st_mode)) continue;
        size_t index;
        for (index = 0; index < seen_count; index++) if (!strcmp(full, seen[index].name)) break;
        if (index == seen_count) {
            if (seen_count == sizeof(seen)/sizeof(seen[0])) {
                /* Reuse a slot; any later repeat remains bounded by journal rotation. */
                index = (size_t)seconds() % seen_count;
            } else seen_count++;
            memset(&seen[index], 0, sizeof(seen[index]));
            snprintf(seen[index].name, sizeof(seen[index].name), "%s", full);
        } else if (seen[index].size == st.st_size &&
                   seen[index].modified.tv_sec == st.st_mtim.tv_sec &&
                   seen[index].modified.tv_nsec == st.st_mtim.tv_nsec) continue;
        file_dump(full);
        seen[index].size = st.st_size; seen[index].modified = st.st_mtim;
    }
    closedir(dir);
}
static void monitor(int lock) {
    (void)lock; /* Kept open for the monitor lifetime; children inherit CLOEXEC. */
    signal(SIGTERM, stop); signal(SIGINT, stop); signal(SIGHUP, SIG_IGN);
    journal = true;
    char name[256]; path(name, sizeof(name), 0);
    sink = open(name, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (sink < 0) _exit(1);
    struct stat st; if (!fstat(sink, &st)) used = (size_t)st.st_size;
    heading("monitor started; 64 x 16 MiB maximum; no boot auto-start");
    text("[MIH display] loaded every 5s; node gone every 1s for 20s then every 5s to 120s\n");
    snapshot();
    char *logcat[] = { "logcat", "-b", "all", "-v", "threadtime", NULL };
    char *kernel[] = { "dmesg", "-w", NULL };
    char **args[] = { logcat, kernel };
    int fds[2] = {-1,-1}; pid_t pids[2] = {-1,-1};
    uint64_t retry[2] = {0,0}, state = 0, helper = 0, last_sync = 0, last_files = 0;
    uint64_t next_state = 0;
    while (!stopping) {
        for (int i = 0; i < 2; i++) {
            if (fds[i] < 0 && ticks_ms() >= retry[i]) {
                heading(i ? "kernel stream starting" : "logcat stream starting");
                pids[i] = spawn(args[i], &fds[i]); retry[i] = ticks_ms() + 30000;
                if (pids[i] < 0) failure("stream spawn");
            }
        }
        struct pollfd pollfds[2 + PROBE_COUNT] = {{.fd=fds[0],.events=POLLIN},{.fd=fds[1],.events=POLLIN}};
        for (size_t i = 0; i < PROBE_COUNT; i++)
            pollfds[2 + i] = (struct pollfd){ .fd = probes[i].fd, .events = POLLIN };
        poll(pollfds, 2 + PROBE_COUNT, display_next ? 200 : 1000);
        for (int i = 0; i < 2; i++) if (fds[i] >= 0 && pollfds[i].revents) {
            char buf[8192]; ssize_t n;
            for (int count = 0; count < 64; count++) {
                n = read(fds[i], buf, sizeof(buf));
                if (n <= 0) break;
                emit(buf, (size_t)n);
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                heading(i ? "kernel stream ended; retry in 30s" : "logcat stream ended; retry in 30s");
                close(fds[i]); fds[i] = -1;
                kill(-pids[i], SIGKILL);
                while (waitpid(pids[i], NULL, 0) < 0 && errno == EINTR) {}
                pids[i] = -1;
            }
        }
        uint64_t now = ticks_ms();
        int present = -1;
        if (now >= next_state) {
            present = watch_file("/dev/madeinheaven", &state, true);
            next_state = now + 200;
        }
        display_watch(present, now);
        watch_file("/dev/madeinheaven-ui-helper.log", &helper, false);
        if (now >= last_files + 10000) {
            watch_directory("/sys/fs/pstore"); watch_directory("/data/tombstones");
            watch_directory("/data/anr"); watch_directory("/data/system/dropbox");
            if (fds[1] < 0) {
                char *fallback[] = { "dmesg", NULL };
                command("kernel snapshot fallback (stream unavailable)", fallback);
            }
            last_files = ticks_ms();
        }
        if (now >= last_sync + 5000) { fdatasync(sink); last_sync = ticks_ms(); }
    }
    for (size_t i = 0; i < PROBE_COUNT; i++) if (probes[i].pid > 0) {
        if (probes[i].fd >= 0) close(probes[i].fd);
        kill(-probes[i].pid, SIGKILL);
        waitpid(probes[i].pid, NULL, WNOHANG);
    }
    for (int i = 0; i < 2; i++) if (pids[i] > 0) {
        kill(-pids[i], SIGTERM); waitpid(pids[i], NULL, 0);
    }
    heading("monitor stopped"); fsync(sink); close(sink); _exit(0);
}
int main(int argc, char **argv) {
    if (argc != 2 || geteuid()) { fprintf(stderr, "Run catch.sh as root\n"); return 2; }
    umask(077);
    if (safe_state_parent(ROOT_MANAGER_DIR)) state_dir = ROOT_MANAGER_DIR COLLECTOR_DIR;
    else if (safe_state_parent(ANDROID_LOCAL_DIR)) state_dir = ANDROID_LOCAL_DIR COLLECTOR_DIR;
    else { fprintf(stderr, "No safe collector directory under /data/adb or /data/local\n"); return 1; }
    if (mkdir(state_dir, 0700) && errno != EEXIST) { perror(state_dir); return 1; }
    struct stat st;
    if (lstat(state_dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0077)) {
        fprintf(stderr, "Unsafe collector state directory: %s\n", state_dir); return 1;
    }
    sink = open(argv[1], O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (sink < 0) { perror(argv[1]); return 1; }
    if (flock(sink, LOCK_EX | LOCK_NB)) { perror("another export is running"); return 1; }
    heading("MadeInHeaven diagnostic export (append)");
    char lock_path[256]; snprintf(lock_path, sizeof(lock_path), "%s/monitor.lock", state_dir);
    int lock = open(lock_path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0) { perror("monitor lock"); return 1; }
    bool start_monitor = flock(lock, LOCK_EX | LOCK_NB) == 0;
    if (!start_monitor && errno != EWOULDBLOCK) { perror("monitor flock"); return 1; }
    /* Export old journals before starting a new monitor that might rotate them. */
    for (int i = KEEP - 1; i >= 0; i--) {
        char name[256]; path(name, sizeof(name), i);
        if (!access(name, F_OK)) file_dump(name);
    }
    if (start_monitor) {
        pid_t pid = fork();
        if (pid < 0) { perror("monitor fork"); return 1; }
        if (!pid) {
            close(sink); sink = -1; setsid();
            int null = open("/dev/null", O_RDWR);
            if (null >= 0) {
                dup2(null, 0); dup2(null, 1); dup2(null, 2); if (null > 2) close(null);
            }
            monitor(lock);
        }
        char line[128]; snprintf(line, sizeof(line), "monitor started pid=%d\n", pid); text(line);
    } else {
        text("existing monitor retained; duplicate not started\n");
        printf("Existing monitor retained. New diagnostics require a monitor started by this version.\n");
    }
    close(lock);
    snapshot();
    heading("export complete; unreadable sources and truncations recorded above");
    if (write_failed) { fprintf(stderr, "Log write failed; check free storage\n"); return 1; }
    if (fsync(sink)) { perror("log fsync"); return 1; }
    close(sink);
    printf("Appended diagnostics to %s\nPersistent monitor logs: %s\n", argv[1], state_dir);
    return 0;
}
