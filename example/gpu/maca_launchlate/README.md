# MACA Launch-Pacing Profiler (`maca_launchlate`)

Port of `example/gpu/launchlate/` (CUDA) to the MetaX MACA platform. It uses
the same dual-probe idea — a CPU-side uprobe on the launcher plus a GPU-side
kprobe on the kernel — but reports the metrics that are actually well defined
on MACA.

## Why this is not a direct port

The CUDA example computes an absolute launch latency by subtracting a GPU
`%globaltimer` value from a CPU `bpf_ktime_get_ns()` value. `%globaltimer` is a
nanosecond timer, so the subtraction is meaningful there (modulo epoch
calibration).

On MACA, GPU helper 502 (`bpf_get_globaltimer`) is implemented as `clock64()`:
a per-CU cycle counter that can rewind. It is not comparable to the host clock,
so the CUDA subtraction would produce garbage. This example therefore measures
two independent series:

| Series | Probe | Unit | Meaning |
|--------|-------|------|---------|
| `cpu_hist` | uprobe on `mcLaunchKernel()` in `libmcruntime.so` | ns | Interval between consecutive launches issued by the host |
| `gpu_hist` | kprobe on `_Z9vectorAddPKfS0_Pf` | `clock64()` cycles | Interval between consecutive kernel entries observed on the device |

Both use the same 10-bin histogram layout as `launchlate`.

Reading the two together still exposes the phenomena `launchlate` targets: a
CPU interval that is much shorter than the GPU arrival interval means launches
are queuing faster than the device consumes them; the reverse means the host is
the bottleneck.

## Files

- `vec_add.maca` — GPU program, launches `vectorAdd` in bursts of 200 with a
  10 ms pause in between, so the profiler sees a dense sample stream.
- `maca_launchlate.bpf.c` — the uprobe and the `maca__`-prefixed kprobe.
- `maca_launchlate.c` — server loader: resolves `mcLaunchKernel` from
  `libmcruntime.so` via libelf, attaches the uprobe, prints both histograms.
- `run_server.sh` / `run_agent.sh` — the two terminals of the end-to-end run.

## Build

Requirements: MACA SDK at `/opt/maca` (`mxcc`), clang with BPF target, `libelf`.

```sh
make -C example/gpu/maca_launchlate
```

gprobe itself must be configured with `-DGPROBE_ENABLE_MACA_ATTACH=ON
-DBUILD_LLVM_MACA_CLI=ON -DGPROBE_MACA_ROOT=/opt/maca`, and uprobes require
`-DGPROBE_ENABLE_FRIDA=ON`.

## Run

```sh
# terminal 1 — syscall-server + loader
bash example/gpu/maca_launchlate/run_server.sh 30

# terminal 2 — agent injected into vec_add
bash example/gpu/maca_launchlate/run_agent.sh 25
```

`run_agent.sh` explicitly exports `GPROBE_MACA_PIPELINE_HELPER` and
`GPROBE_MACA_HELPER_PATH` pointing at the current build tree and trampoline, so
the run does not depend on paths baked in when gprobe was compiled.

## Expected output

```
Attaching uprobe: /opt/maca/lib/libmcruntime.so:mcLaunchKernel
Monitoring MACA kernel launch pacing.
  CPU: interval between mcLaunchKernel() calls
  GPU: interval between kernel entries (clock64 cycles)

15:04:12 CPU Launch Interval Distribution:
interval        : count    distribution
1-10us          : 3982     |****************************************
10-100us        : 17       |*
Total samples: 3999

15:04:12 GPU Kernel Arrival Distribution:
interval        : count    distribution
10K-100K        : 3901     |****************************************
100K-1M         : 96       |*
Total samples: 3997
mcLaunchKernel() calls observed: 4000
```

## Notes and limitations

- The GPU probe records only thread 0 of block 0, so each launch contributes a
  single sample.
- `clock64()` is per-CU; cross-SM comparisons and long-run drift are not
  meaningful. Treat `gpu_hist` as an arrival-pacing indicator, not a wall-clock
  measurement.
- Only one kernel is traced. Change the `SEC("kprobe/...")` mangled name to
  trace another kernel.
- `mcLaunchKernel` is resolved from the library, not from the application
  binary; pass a different library path as argv[1] if your runtime differs.
