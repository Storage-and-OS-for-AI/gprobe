# MACA Thread Execution Histogram (`maca_threadhist`)

Port of `example/gpu/threadhist/` (CUDA) to the MetaX MACA platform. It keeps
the same measurement model — one counter per GPU thread, incremented when the
thread leaves the kernel — and the same map type, so the two examples can be
compared directly.

## What it measures

`BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP` (`1502`) reserves one `u64` slot per global
GPU thread. The trampoline indexes the slot with

```
getGlobalThreadId() = z * gridDim.x*blockDim.x * gridDim.y*blockDim.y
                    + y * gridDim.x*blockDim.x
                    + x
```

where `x = blockIdx.x * blockDim.x + threadIdx.x`, and so on. Because the slot
is private to the thread, the kretprobe body is a plain `*cnt += 1` with no
atomic and no RPC.

On the host side a single `bpf_map_lookup_elem(key=0)` copies the whole
per-thread buffer (`thread_count * sizeof(u64)`), exactly like the CUDA
version.

## Differences from the CUDA example

| | CUDA `threadhist` | `maca_threadhist` |
|---|---|---|
| Program name | `cuda__retprobe` | `maca__retprobe` (prefix routes it to `maca_attach_impl`) |
| Probe | `kretprobe/_Z9vectorAddPKfS0_Pf` | same section, mxcc-mangled name is identical |
| Thread slots | default 1024, CUDA example reads 7 | `GPROBE_MAP_GPU_THREAD_COUNT` (default 16384) |
| Printed threads | hardcoded 7 | first 16 (argv[1] overrides) + min/max/non-zero summary |
| Launch shape | `<<<512, 1024>>>` | `<<<64, 256>>>` (16384 threads) |

The printed-thread count matters: the CUDA loader hardcodes 7 while the example
launches 524288 threads, so it only ever shows the first few slots. Here the
slot count and the launch shape are both driven by
`GPROBE_MAP_GPU_THREAD_COUNT`, and the summary line covers every slot.

## Files

- `vec_add.maca` — GPU program, launches `vectorAdd` as `64 x 256` threads in a
  grid-stride loop, once per second.
- `maca_threadhist.bpf.c` — the `maca__`-prefixed kretprobe.
- `maca_threadhist.c` — server loader: attaches the skeleton and prints the
  per-thread counters once per second.
- `run_server.sh` / `run_agent.sh` — the two terminals of the end-to-end run.

## Build

Requirements: MACA SDK at `/opt/maca` (`mxcc`), clang with BPF target, `libelf`.

```sh
make -C example/gpu/maca_threadhist
```

gprobe itself must be configured with `-DGPROBE_ENABLE_MACA_ATTACH=ON
-DBUILD_LLVM_MACA_CLI=ON -DGPROBE_MACA_ROOT=/opt/maca`, and kretprobes require
`-DGPROBE_ENABLE_FRIDA=ON`.

## Run

```sh
# terminal 1 — syscall-server + loader
bash example/gpu/maca_threadhist/run_server.sh 30

# terminal 2 — agent injected into vec_add
bash example/gpu/maca_threadhist/run_agent.sh 25
```

Both scripts export `GPROBE_MAP_GPU_THREAD_COUNT=16384` unless it is already
set. The value must be at least `gridDim.x * blockDim.x`, otherwise the
trampoline emits

```
WARNING: getGlobalThreadId(...) exceeds max_thread_count (...) of map ...
```

and the per-thread write goes past the end of the buffer.

## Expected output

```
Attaching 1 probe...
Monitoring per-GPU-thread executions of vectorAdd
  thread slots: 16384 (GPROBE_MAP_GPU_THREAD_COUNT)
Hit Ctrl-C to end.
15:04:12
Thread 0: 7
Thread 1: 7
Thread 2: 7
...
Thread 15: 7
threads seen: 16384/16384, min=7, max=7, total=114688
```

Every slot counts the same number of kernel exits because the grid-stride loop
runs all threads to completion and the example launches a fixed grid. Unequal
counts mean some threads exit early (conditional `return`, boundary check, or a
launch shape that does not match the workload).

## Notes and limitations

- Counters are cumulative since program start, not per-second rates.
- Only one kernel is traced. Change the `SEC("kretprobe/...")` mangled name to
  trace another kernel.
- MACA executes threads in wavefronts of 64, but the counter granularity is
  still one slot per thread, so wavefront-level imbalance is not visible here.
- The per-thread buffer is sized by `GPROBE_MAP_GPU_THREAD_COUNT` at map
  creation time; changing the launch shape without changing the variable either
  drops samples (too small) or wastes memory (too large).
- Attaching a kretprobe requires kernel source (`GPROBE_MACA_SOURCE`), because
  the MACA backend instruments at the LLVM IR level.
