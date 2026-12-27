set -eu
umask 077
export PATH=/system/bin:/system/xbin
export LC_ALL=C
unset LD_LIBRARY_PATH LD_PRELOAD PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONPLATLIBDIR ENV BASH_ENV
[ -x /system/bin/toybox ] || { echo 'Android system shell required' >&2; exit 2; }
tb=/system/bin/toybox
[ "$("$tb" id -u)" = 0 ] || { echo 'Run build.sh in a root shell.' >&2; exit 2; }
[ "$("$tb" uname -m)" = aarch64 ] || { echo 'ARM64 Android required.' >&2; exit 2; }
case "$0" in
    /*) self=$0 ;;
    *) self="$PWD/$0" ;;
esac
export MIH_BUILDER_PATH="$self"
d=$("$tb" mktemp -d /data/local/tmp/mih-builder.XXXXXXXX)
report() {
    printf '%s\n' "$1"
    /system/bin/log -t MadeInHeavenBuilder -- "$1" || :
}
stage() {
    printf '%s\n' "$1" > "$d/stage"
    report "$1"
}
stage '[1/4] Checking the offline archive...'
# The symbolizer and compiler can stay inside a single call for minutes.
# Keep progress independent of their stdout buffering and the Python GIL.
(
    read -r started rest < /proc/uptime
    while "$tb" sleep 5 >/dev/null 2>&1 && kill -0 "$$" 2>/dev/null; do
        read -r now rest < /proc/uptime
        if IFS= read -r phase < "$d/stage"; then
            report "[running $((${now%%.*} - ${started%%.*}))s] $phase"
        fi
    done
) &
progress_pid=$!
trap 'kill "$progress_pid" 2>/dev/null || :; "$tb" rm -rf "$d"' EXIT
"$tb" tail -c +@OFFSET@ -- "$self" > "$d/bundle.tar.gz"
got=$("$tb" sha256sum "$d/bundle.tar.gz")
[ "${got%% *}" = "@SHA256@" ] || { echo 'Builder archive is corrupt' >&2; exit 3; }
stage '[1/4] Hash OK. Unpacking the offline builder...'
"$tb" tar -xzf "$d/bundle.tar.gz" -C "$d"
"$tb" rm "$d/bundle.tar.gz"
export PYTHONHOME="$d/python" PYTHONPATH="$d/python-vendor" PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
export LD_LIBRARY_PATH="$d/python/lib"
export TMPDIR="$d"
export PYTHONUNBUFFERED=1
set -o pipefail
"$d/bin/mih-python" "$d/builder/device_build.py" "$@" 2>&1 |
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        '[2/4]'*|'[3/4]'*|'[4/4]'*) stage "$line" ;;
        *) report "$line" ;;
    esac
done
exit $?
