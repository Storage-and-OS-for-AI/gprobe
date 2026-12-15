# MACA Thread Scheduling Example (`maca_threadscheduling`)

Port of `example/gpu/threadscheduling/` (CUDA) to the MetaX MACA platform. It
keeps the same goal — map GPU threads to their hardware execution units and
show how the runtime distributes work — while reporting only what is actually
well defined on MACA.

## Overview

The example consists of two components:

1. **Vector Addition MACA Application** (`vec_add`): repeatedly launches
   `vectorAdd` with a configurable grid, 64 x 200 threads by default (200 is
   not a multiple of the 64-wide wavefront, so the warp histogram is uneven).

2. **eBPF MACA Probe** (`maca_threadscheduling`): attaches to `vectorAdd` and
   records, for every GPU thread, its workgroup, warp and lane.

## GPU Hardware Concepts

| Concept | CUDA | MACA |
|---------|------|------|
| **SM (Streaming Multiprocessor)** | Physical SM, read with `%smid` | Not exposed by the device API; reported as `blockIdx.x` (workgroup id) |
| **Warp** | 32 threads in lockstep, `%warpid` | `threadIdx.x / warpSize` on a 64-wide wavefront |
| **Lane** | `%laneid`, 0-31 | `threadIdx.x % warpSize`, 0-63 |

Because MACA does not expose a physical SM id, `sm_id` below is the workgroup
id. With a grid that has at least as many blocks as there are CUs, it still
shows the block-to-CU distribution the CUDA example is used for, but it is not
a hardware SM number.

## eBPF Helpers

The probe uses the same GPU helpers as the CUDA version; the MACA trampoline
(`attach/maca_attach_impl/trampoline/default_trampoline.maca`) implements
509-511 with the approximations above.

| Helper ID | Function | MACA implementation |
|-----------|----------|---------------------|
| 502 | `bpf_get_globaltimer()` | `clock64()` cycles, per-CU (not a wall clock) |
| 503 | `bpf_get_block_idx(x, y, z)` | `blockIdx.{x,y,z}` |
| 505 | `bpf_get_thread_idx(x, y, z)` | `threadIdx.{x,y,z}` |
| 509 | `bpf_get_sm_id()` | `blockIdx.x` (workgroup id) |
| 510 | `bpf_get_warp_id()` | `threadIdx.x / warpSize` |
| 511 | `bpf_get_lane_id()` | `threadIdx.x % warpSize` |

## Why the probe looks different from the CUDA one

The CUDA probe stores the mapping in a device-side hash map and maintains two
more hash maps for the SM and warp histograms, incrementing them with
`__sync_fetch_and_add()`. No MACA example exercises device-side hash maps, and
an atomic RMW would have to survive the eBPF -> LLVM IR -> mxcc path, so the
port takes the approach already proven by `maca_threadhist`:

- one slot per GPU thread in a `BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP` (`1502`),
  holding a `struct thread_info` (SM/warp/lane, block/thread indices,
  timestamp);
- the loader reads the whole slot array with a single
  `bpf_map_lookup_elem(key=0)` and builds the histograms on the host.

Threads never share a slot, so there are no atomics and no RPC. The report
layout is the same as the CUDA example.

## Building the Example

Configure gprobe with MACA support and build the runtime first:

```bash
cmake -B build -DGPROBE_ENABLE_MACA_ATTACH=ON \
      -DBUILD_LLVM_MACA_CLI=ON -DGPROBE_MACA_ROOT=/opt/maca \
      -DGPROBE_ENABLE_FRIDA=ON .
cmake --build build -j$(nproc)

# Build this example
make -C example/gpu/maca_threadscheduling
```

Requirements: MACA SDK at `/opt/maca` (`mxcc`), clang with BPF target, `libelf`.

## Running the Example

Two terminals, both scripts from the repository root:

```bash
# Terminal 1 - syscall-server + loader
bash example/gpu/maca_threadscheduling/run_server.sh 30

# Terminal 2 - agent injected into vec_add
bash example/gpu/maca_threadscheduling/run_agent.sh 25
```

Both scripts export `GPROBE_MAP_GPU_THREAD_COUNT=16384`, a capacity upper
bound for the default 64 x 200 launch (12800 threads). If you change the
launch shape, set the variable on both sides — it must be at least
`gridDim.x * blockDim.x`, otherwise the trampoline warns and the per-thread
write goes past the end of the buffer:

```
WARNING: getGlobalThreadId(...) exceeds max_thread_count (...) of map ...
```

Optional arguments to `vec_add` (direct invocation only):

- `num_blocks`: number of thread blocks (default: 64)
- `threads_per_block`: threads per block (default: 200)

```bash
LD_PRELOAD=build/runtime/agent/libgprobe-agent.so \
  GPROBE_MAP_GPU_THREAD_COUNT=32768 \
  example/gpu/maca_threadscheduling/vec_add 128 256
```

## Understanding the Output

### SM Utilization Histogram

Threads per workgroup id (`blockIdx.x`):

```
┌─ SM Utilization Histogram ─────────────────────────────────────────┐
│                                                                    │
│  SM  0: ████████████████████████████████████████     200 threads    │
│  SM  1: ████████████████████████████████████████     200 threads    │
│  SM  2: ████████████████████████████████████████     200 threads    │
│  ...                                                               │
│                                                                    │
│  Total threads: 12800      Active SMs: 64                          │
└────────────────────────────────────────────────────────────────────┘
```

Only the first 16 non-empty entries are printed; the totals and the load
balance score cover every slot.

### Warp Distribution per SM

Which warps are active in each workgroup (up to 20 rows printed):

```
┌─ Warp Distribution per SM ─────────────────────────────────────────┐
│  SM   │ Warp ID │ Thread Count                                     │
├───────┼─────────┼──────────────────────────────────────────────────┤
│    0  │     0   │       64                                         │
│    0  │     1   │       64                                         │
│    0  │     2   │       64                                         │
│    0  │     3   │        8                                         │
└───────┴─────────┴──────────────────────────────────────────────────┘
```

### Thread-to-Hardware Mapping Samples

The first 10 slots:

```
┌─ Thread-to-Hardware Mapping Samples ───────────────────────────────┐
│  Block(x,y,z)  │ Thread(x,y,z) │  SM  │ Warp │ Lane │              │
├────────────────┼───────────────┼──────┼──────┼──────┼──────────────┤
│  (  0, 0, 0)   │  (  0, 0, 0)  │    0 │    0 │    0 │              │
│  (  0, 0, 0)   │  ( 63, 0, 0)  │    0 │    0 │   63 │              │
│  (  0, 0, 0)   │  ( 64, 0, 0)  │    0 │    1 │    0 │              │
└────────────────┴───────────────┴──────┴──────┴──────┴──────────────┘
```

### Load Balance Score

A percentage indicating how evenly the slots are spread across the observed
workgroup ids (100% = every workgroup has the same number of threads).

## Implementation Details

The eBPF probe (`maca_threadscheduling.bpf.c`) runs at kernel entry on every
GPU thread and:

1. Looks up its private slot in the per-thread array map.
2. Reads workgroup/warp/lane via helpers 509-511.
3. Records the block and thread indices and a `clock64()` timestamp.

The loader (`maca_threadscheduling.c`) periodically:

1. Copies the whole slot array with one map lookup.
2. Skips slots whose timestamp is zero (thread never ran).
3. Builds the SM and warp histograms, samples and the load balance score.

## Notes and limitations

- `sm_id` is `blockIdx.x`, not a physical SM id; do not compare it with
  `mcDeviceProp` values.
- `timestamp` is `clock64()`, which is per-CU and can rewind, so it is recorded
  but not used in the report.
- The slot array is sized by `GPROBE_MAP_GPU_THREAD_COUNT` at map creation
  time. A larger launch silently drops the extra threads (and warns in the
  agent log); a much larger value wastes memory.
- Only one kernel is traced. Change the `SEC("kprobe/...")` mangled name to
  trace another kernel.
- Attaching requires the kernel source (`GPROBE_MACA_SOURCE`) because the MACA
  backend instruments at the LLVM IR level.
