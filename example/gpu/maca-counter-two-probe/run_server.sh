#!/bin/bash
# E2E runner for maca-counter-two-probe (terminal 1: syscall-server + loader).
#
# LD_LIBRARY_PATH is mandatory: gprobe is built with /opt/gcc-12/bin/g++, so the
# preloaded library needs GLIBCXX_3.4.30, which the system libstdc++.so.6 (GCC
# 11) does not provide.
#
# LD_PRELOAD is attached to the loader only, via `env`, because the
# syscall-server constructor unsets LD_PRELOAD.
#
# Usage: run_server.sh <seconds-to-run>
set -u
DUR=${1:-40}
cd "$(dirname "$0")/../../.." || exit 1
REPO=$PWD

SERVER_SO="$REPO/build/runtime/syscall-server/libgprobe-syscall-server.so"

export LD_LIBRARY_PATH=/opt/maca/lib:/opt/gcc-12/lib64:/opt/llvm-15/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
export GPROBE_LOG_OUTPUT=console

exec timeout --signal=INT "$DUR" \
	env LD_PRELOAD="$SERVER_SO" \
	./example/gpu/maca-counter-two-probe/maca_counter
