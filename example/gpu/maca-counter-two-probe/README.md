# MACA eBPF Two-Probe Counter (kprobe + kretprobe on One Kernel)

MACA counterpart of `example/gpu/cuda-counter` (mirroring
`example/gpu/rocm-counter-two-probe`): one eBPF object hosts a kprobe and a
kretprobe on the same MetaX kernel (`_Z9vectorAddPKfS0_Pf`), so both probes
coexist in one instrumented module.

The program names carry the `maca__` prefix (`maca__probe` / `maca__retprobe`)
so the agent routes them to `maca_attach_impl`.

## What it measures

| Map | Type | Key | Written by | Meaning |
|---|---|---|---|---|
| `start_ts` | 1503 GPU array | `0` | kprobe | entry `clock64()` of the (0,0) thread |
| `dur_hist` | 1503 GPU array | bin | kretprobe | histogram of entry→exit deltas |
| `dur_stat` | 1503 GPU array | `0` = cycles, `1` = samples | kretprobe | running sum and count |

`clock64()` is a per-CU cycle counter (helper 502), so the unit is **cycles**,
not nanoseconds. Entry and exit of one kernel instance run on the same CU, so
their difference is meaningful.

## Why UVA maps, not HASH

An earlier version kept `start_ts` / `total_time` in `BPF_MAP_TYPE_HASH`. On
MACA, a device-side access to a HASH map is forwarded to the host watcher
(`make_helper_call()`, millisecond-scale polling), and each kprobe/kretprobe
performs several such accesses. The reported duration was dominated by those
round trips: **~527 ms** per launch.

GPU array maps (type 1503) live in device-visible UVA memory and the trampoline
resolves them with plain pointer arithmetic, so the timed path never leaves the
GPU. The same kernel now measures **~12 µs**:

```
interval        : count    distribution
1-10us          : 1        |**
10-100us        : 14       |*************************************
Total samples: 15, avg: 0.012 ms
```

Cross-check: the target prints the host-side `launch + execute + synchronize`
wall time (~0.053 ms). It is slightly larger than the device-side number because
it also contains the launch submission and the synchronize round trip.

## One sample per launch

Only `(blockIdx, threadIdx) == (0, 0)` records, so one `start_ts` slot is enough
and no atomic is needed. This requires the target to serialize kernels (launch,
then `mcDeviceSynchronize()`): with several instances in flight, a later launch
would overwrite `start_ts` before the previous instance exits.

## Converting cycles to time

`clock64()` on this MXC500 ticks at **1.125 GHz**. The value was calibrated by
running a long spin kernel while measuring the host wall clock with
`CLOCK_MONOTONIC`; three runs gave 1124.92-1124.95 MHz. So:

```
1 cycle = 0.889 ns        t(ms) = cycles / 1125 / 1000
```

The timebase is SKU/firmware specific, so the loader converts with
`MACA_CLOCK_HZ` (default `1125000000`):

```sh
MACA_CLOCK_HZ=1125000000 bash example/gpu/maca-counter-two-probe/run_server.sh 40
```

The histogram boundaries are the same time buckets as `maca_launchlate`,
pre-converted to cycles at 1.125 GHz (100 ns → 113, 1 µs → 1125, …). Recompute
the constants in `get_time_bin()` if the target machine ticks at another rate.

`mx-smi --show-clocks` reports `XCORE_CLK` (e.g. 428 MHz) at the current DPM
state; that is not the `clock64()` timebase, so do not use it for conversion.

## Build

```sh
make -C example/gpu/maca-counter-two-probe
```

gprobe must be configured with `-DGPROBE_ENABLE_MACA_ATTACH=ON
-DBUILD_LLVM_MACA_CLI=ON -DGPROBE_MACA_ROOT=/opt/maca -DGPROBE_ENABLE_FRIDA=ON`.

## Run

```sh
# terminal 1 — syscall-server + loader
bash example/gpu/maca-counter-two-probe/run_server.sh 40

# terminal 2 — agent injected into vec_add
bash example/gpu/maca-counter-two-probe/run_agent.sh 30
```

## Expected output

Agent side (stderr), both probes in one instrumented module:

```
maca_attach_impl: probe kprobe IR size: ...
maca_attach_impl: probe kretprobe IR size: ...
maca_ir_instrument: kernel _Z9vectorAddPKfS0_Pf <- 1 entry probe(s), 1 return-site insertion(s)
maca_attach_impl: instrumented kernel _Z9vectorAddPKfS0_Pf ready
Attach successfully
```

Server side (stdout), one sample per launch, once per second:

```
Monitoring vectorAdd entry/exit (kprobe + kretprobe, UVA maps only)
clock64() timebase: 1125.00 MHz (override with MACA_CLOCK_HZ)
Hit Ctrl-C to end.

09:59:11  Kernel execution time ((0,0) thread, clock64 @ 1125.00 MHz):
interval        : count    distribution
1-10us          : 1        |**
10-100us        : 14       |*************************************
Total samples: 15, avg: 0.012 ms
```

Target program (stdout):

```
counter = 233 (expected 246)
host wall (launch+exec+sync) = 0.052423 ms
C[0] = 0 (expected 0)
C[1] = 3 (expected 3)
```

`counter` stays at 233 while `expected` grows: the non-instrumented
`test_kernel_2` keeps writing to the original module while `mcMemcpyFromSymbol`
is mirrored to the instrumented copy.

## Notes and limitations

- `bpf_printk` and HASH-map accesses go through the RPC channel; neither is used
  in the timed path here. Keep them out if you need a clean duration.
- The single-sample design relies on serialized launches. For concurrent
  streams, key `start_ts` by `blockIdx.x` or use the 1502 per-thread array map
  and let the loader aggregate.
- `clock64()` is per-CU: comparing entry/exit of the same instance is valid, but
  deriving a kernel-wide start/end across blocks is not.
- Deliberate fixes inherited from the ROCm port (the CUDA original still has
  these bugs): the delete key mismatch, the non-atomic accumulation, and the
  loader never reading the accumulated duration.
