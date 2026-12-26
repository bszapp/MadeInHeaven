#!/bin/sh
set -e

cd "$(dirname "$0")/.."

SDKREV=$(cat .sdk-version)

KMSDK_SSH=${KMSDK_URL:-git@github.com:Dere3046/KMSDK.git}
KMSDK_HTTPS=${KMSDK_HTTPS_URL:-https://github.com/Dere3046/KMSDK.git}

if [ ! -d .sdk/.git ]; then
	rm -rf .sdk
	git clone "$KMSDK_SSH" .sdk 2>/dev/null || {
		rm -rf .sdk
		git clone "$KMSDK_HTTPS" .sdk
	}
fi

case $SDKREV in
[0-9a-f]*)
	git -C .sdk fetch origin 2>/dev/null || true
	git -C .sdk checkout "$SDKREV"
	;;
*)
	git -C .sdk fetch origin
	git -C .sdk checkout -q FETCH_HEAD
	;;
esac

exec .sdk/scripts/sdk install
