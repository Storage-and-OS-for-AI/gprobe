#!/bin/bash
# E2E runner for maca_launchlate (terminal 2: agent + vec_add).
#
# LD_LIBRARY_PATH is mandatory for the same reason as run_server.sh.
# LD_PRELOAD is attached to vec_add only, via `env`, so wrappers such as
# `timeout` do not run the agent constructor.
#
# GPROBE_MACA_PIPELINE_HELPER / GPROBE_MACA_HELPER_PATH are set explicitly so
# the run does not depend on paths baked in at build time. Override them in the
# environment if your build tree lives elsewhere.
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
export GPROBE_MACA_SOURCE="$REPO/example/gpu/maca_launchlate/vec_add.maca"
export GPROBE_MACA_PIPELINE_HELPER="${GPROBE_MACA_PIPELINE_HELPER:-$REPO/build/cli/maca-pipeline-helper}"
export GPROBE_MACA_HELPER_PATH="${GPROBE_MACA_HELPER_PATH:-$REPO/attach/maca_attach_impl/trampoline/default_trampoline.maca}"

exec timeout --signal=INT "$DUR" \
	env LD_PRELOAD="$AGENT_SO" \
	./example/gpu/maca_launchlate/vec_add
