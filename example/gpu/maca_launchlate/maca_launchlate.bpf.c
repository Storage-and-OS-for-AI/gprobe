// SPDX-License-Identifier: MIT
/*
 * MACA launch-pacing profiler: port of example/gpu/launchlate/launchlate.bpf.c.
 *
 * CUDA's launchlate subtracts a GPU %globaltimer value from a CPU
 * bpf_ktime_get_ns() value to obtain an absolute launch latency. That only
 * works because %globaltimer is a nanosecond timer. On MACA,
 * bpf_get_globaltimer() (helper 502) is clock64(): a per-CU cycle counter
 * that can rewind, so it cannot be compared with the host clock.
 *
 * This example therefore reports two independent, well-defined series:
 *   - cpu_hist: interval between consecutive mcLaunchKernel() calls (ns)
 *   - gpu_hist: interval between consecutive kernel entries (cycles)
 *
 * Both use the same 10-bin histogram layout as launchlate.
 */
#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define BPF_MAP_TYPE_GPU_ARRAY_MAP 1503

static const u64 (*bpf_get_globaltimer)(void) = (void *)502;
static const u64 (*bpf_get_block_idx)(u64 *x, u64 *y, u64 *z) = (void *)503;
static const u64 (*bpf_get_thread_idx)(u64 *x, u64 *y, u64 *z) = (void *)505;

#define HIST_BINS 10

/* CPU-side: interval between two mcLaunchKernel() calls, in nanoseconds. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HIST_BINS);
	__type(key, u32);
	__type(value, u64);
} cpu_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} cpu_last SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} cpu_samples SEC(".maps");

/* GPU-side: interval between two kernel entries, in clock64() cycles. */
struct {
	__uint(type, BPF_MAP_TYPE_GPU_ARRAY_MAP);
	__uint(max_entries, HIST_BINS);
	__type(key, u32);
	__type(value, u64);
} gpu_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_GPU_ARRAY_MAP);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} gpu_last SEC(".maps");

static __always_inline u32 get_ns_bin(u64 d)
{
	if (d < 100)		return 0;
	if (d < 1000)		return 1;
	if (d < 10000)		return 2;
	if (d < 100000)		return 3;
	if (d < 1000000)	return 4;
	if (d < 10000000)	return 5;
	if (d < 100000000)	return 6;
	if (d < 1000000000)	return 7;
	if (d < 10000000000ULL)	return 8;
	return 9;
}

static __always_inline u32 get_cycle_bin(u64 d)
{
	if (d < 1000)		return 0;
	if (d < 10000)		return 1;
	if (d < 100000)		return 2;
	if (d < 1000000)	return 3;
	if (d < 10000000)	return 4;
	if (d < 100000000)	return 5;
	if (d < 1000000000)	return 6;
	if (d < 10000000000ULL)	return 7;
	if (d < 100000000000ULL)	return 8;
	return 9;
}

/*
 * Uprobe on mcLaunchKernel(). The real attach target (libmcruntime.so) is
 * configured at runtime by maca_launchlate.c via
 * bpf_program__attach_uprobe_opts().
 */
SEC("uprobe")
int BPF_KPROBE(uprobe_mc_launch, const void *func)
{
	u64 now = bpf_ktime_get_ns();
	u32 key = 0;
	u64 *last, *cnt;

	last = bpf_map_lookup_elem(&cpu_last, &key);
	if (last) {
		if (*last != 0) {
			u32 bin = get_ns_bin(now - *last);
			u64 *slot = bpf_map_lookup_elem(&cpu_hist, &bin);
			if (slot)
				*slot += 1;
		}
		bpf_map_update_elem(&cpu_last, &key, &now, BPF_ANY);
	}

	cnt = bpf_map_lookup_elem(&cpu_samples, &key);
	if (cnt)
		*cnt += 1;

	return 0;
}

/*
 * GPU-side kprobe. The maca__ prefix routes this program to
 * maca_attach_impl; the kprobe target is the mangled kernel name.
 * Only thread 0 of block 0 records, so each launch contributes one sample.
 */
SEC("kprobe/_Z9vectorAddPKfS0_Pf")
int maca__probe(void)
{
	u64 bx = 0, by = 0, bz = 0, tx = 0, ty = 0, tz = 0;
	u64 ts, *last;
	u32 key = 0;

	bpf_get_block_idx(&bx, &by, &bz);
	if (bx != 0)
		return 0;
	bpf_get_thread_idx(&tx, &ty, &tz);
	if (tx != 0)
		return 0;

	ts = bpf_get_globaltimer();
	last = bpf_map_lookup_elem(&gpu_last, &key);
	if (last) {
		if (*last != 0 && ts > *last) {
			u32 bin = get_cycle_bin(ts - *last);
			u64 *slot = bpf_map_lookup_elem(&gpu_hist, &bin);
			if (slot)
				*slot += 1;
		}
		bpf_map_update_elem(&gpu_last, &key, &ts, BPF_ANY);
	}

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
