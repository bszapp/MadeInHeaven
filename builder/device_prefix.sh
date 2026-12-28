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
trap '"$tb" rm -rf "$d"' EXIT
report() {
    printf '%s\n' "$1"
    /system/bin/log -t MadeInHeavenBuilder -- "$1" || :
}
report '[1/4] Checking the offline archive...'
"$tb" tail -c +@OFFSET@ -- "$self" > "$d/bundle.tar.gz"
got=$("$tb" sha256sum "$d/bundle.tar.gz")
[ "${got%% *}" = "@SHA256@" ] || { echo 'Builder archive is corrupt' >&2; exit 3; }
report "[1/4] SHA-256 OK. Extracting $("$tb" stat -c %s "$d/bundle.tar.gz") bytes..."
"$tb" tar -xzf "$d/bundle.tar.gz" -C "$d"
"$tb" rm "$d/bundle.tar.gz"
export PYTHONHOME="$d/python" PYTHONPATH="$d/python-vendor" PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
export LD_LIBRARY_PATH="$d/python/lib"
export TMPDIR="$d"
export PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8
set -o pipefail
"$d/bin/mih-python" "$d/builder/device_build.py" "$@" 2>&1 |
while IFS= read -r line || [ -n "$line" ]; do
    report "$line"
done
exit $?
