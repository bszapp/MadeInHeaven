set -eu
umask 077
echo "MadeInHeaven diagnostics for @KMI@"
export PATH=/system/bin:/system/xbin
unset LD_LIBRARY_PATH LD_PRELOAD
tb=/system/bin/toybox
[ -x "$tb" ] || { echo 'Android system shell required' >&2; exit 2; }
[ "$("$tb" id -u)" = 0 ] || { echo 'Root required' >&2; exit 2; }
case "$0" in /*) self=$0 ;; *) self="$PWD/$0" ;; esac
output="$(CDPATH= cd -- "$(dirname -- "$self")" && pwd)/log.txt"
d=$("$tb" mktemp -d /data/local/tmp/mih-catch.XXXXXXXX)
trap '"$tb" rm -rf "$d"' EXIT
"$tb" tail -c +@OFFSET@ -- "$self" > "$d/catch.tar.gz"
got=$("$tb" sha256sum "$d/catch.tar.gz")
[ "${got%% *}" = "@SHA256@" ] || { echo 'Collector archive is corrupt' >&2; exit 3; }
"$tb" tar -xzf "$d/catch.tar.gz" -C "$d"
"$d/catch" "$output"
exit $?
