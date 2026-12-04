#!/bin/bash
# E2E runner for maca_threadscheduling (terminal 2: agent + vec_add).
#
# LD_LIBRARY_PATH is mandatory for the same reason as run_server.sh: both
# libgprobe-agent.so and vec_add need GLIBCXX_3.4.30 from /opt/gcc-12/lib64,
# and vec_add's DT_RPATH does not contain it.
#
# LD_PRELOAD is attached to vec_add only, via `env`, so wrappers such as
# `timeout` do not run the agent constructor as well.
#
# GPROBE_MAP_GPU_THREAD_COUNT is exported here too so both sides use the same
# per-thread buffer size; the syscall-server is the one that allocates it.
#
# GPROBE_MACA_SOURCE is required because the MACA backend instruments at the
# LLVM IR level and needs the kernel source at attach time.
# GPROBE_MACA_PIPELINE_HELPER / GPROBE_MACA_HELPER_PATH are set explicitly so
# the run does not depend on paths baked in at build time.
#
# Usage: run_agent.sh <seconds-to-run>
set -u
DUR=${1:-25}
cd "$(dirname "$0")/../../.." || exit 1
REPO=$PWD

AGENT_SO="$REPO/build/runtime/agent/libgprobe-agent.so"

export LD_LIBRARY_PATH=/opt/maca/lib:/opt/gcc-12/lib64:/opt/llvm-15/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
export SPDLOG_LEVEL=info
export GPROBE_LOG_OUTPUT=console
export GPROBE_MAP_GPU_THREAD_COUNT="${GPROBE_MAP_GPU_THREAD_COUNT:-16384}"
export GPROBE_MACA_SOURCE="$REPO/example/gpu/maca_threadscheduling/vec_add.maca"
export GPROBE_MACA_PIPELINE_HELPER="${GPROBE_MACA_PIPELINE_HELPER:-$REPO/build/cli/maca-pipeline-helper}"
export GPROBE_MACA_HELPER_PATH="${GPROBE_MACA_HELPER_PATH:-$REPO/attach/maca_attach_impl/trampoline/default_trampoline.maca}"

exec timeout --signal=INT "$DUR" \
	env LD_PRELOAD="$AGENT_SO" \
	./example/gpu/maca_threadscheduling/vec_add
