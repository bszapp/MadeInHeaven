#!/bin/sh
set -e

TARGET=${1:-android16-6.12}
DDK_REGISTRY=${DDK_REGISTRY:-docker.cnb.cool/ylarod/ddk}
IMAGE=${DDK_IMAGE:-${DDK_REGISTRY}/ddk-min:${TARGET}}
SRCDIR=$(cd "$(dirname "$0")/.." && pwd)

case "$TARGET" in
android17-6.18*)
	echo "WARN: $TARGET is unsupported; building only with KMI entry guard" >&2
	KDIR_NAME=android17-6.18
	;;
*)
	KDIR_NAME=$TARGET
	;;
esac

docker run --rm \
	-e KDIR=/opt/ddk/kdir/${KDIR_NAME} \
	-v "$SRCDIR":/src \
	-w /src \
	"$IMAGE" \
	sh -c 'make clean VER="$1" 2>/dev/null; make VER="$1"' sh "$TARGET"

echo "-> ${SRCDIR}/out/${TARGET}"
find "$SRCDIR/out/${TARGET}" -name "*.ko"
