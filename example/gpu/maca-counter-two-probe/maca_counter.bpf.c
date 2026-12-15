// SPDX-License-Identifier: MIT
/*
 * MACA two-probe counter (UVA only): measures the execution time of a single
 * kernel instance without any RPC inside the timed path.
 *
 * On MACA, HASH map accesses from the device are serviced by the host watcher
 * (make_helper_call(), millisecond-scale polling), so an entry timestamp kept
 * in a HASH map pollutes the measured duration. GPU array maps (1503) live in
 * device-visible UVA memory and the trampoline resolves them with plain
 * pointer arithmetic, so the kprobe/kretprobe pair below only touches shared
 * memory.
 *
 * Only (blockIdx, threadIdx) == (0, 0) records, therefore one slot is enough
 * and no atomic is needed. The target program must serialize kernels (launch
 * then synchronize): with several instances in flight, a later launch would
 * overwrite start_ts before the previous instance exits.
 *
 * Timing note: helper 502 is clock64() on MACA, a per-CU cycle counter. The
 * entry and the exit of one kernel instance run on the same CU, so their
 * difference is meaningful, but it is in cycles (not nanoseconds). The helper
 * 500/502/503/505 declarations are resolved by the maca trampoline.
 */
#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define BPF_MAP_TYPE_GPU_ARRAY_MAP 1503

#define HIST_BINS 10

/* Entry timestamp of the (0,0) thread of the current kernel instance. */
struct {
	__uint(type, BPF_MAP_TYPE_GPU_ARRAY_MAP);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} start_ts SEC(".maps");

/* Histogram of the per-instance duration, bucketed on time boundaries. */
struct {
	__uint(type, BPF_MAP_TYPE_GPU_ARRAY_MAP);
	__uint(max_entries, HIST_BINS);
	__type(key, u32);
	__type(value, u64);
} dur_hist SEC(".maps");

/* key 0: accumulated cycles, key 1: number of samples. */
struct {
	__uint(type, BPF_MAP_TYPE_GPU_ARRAY_MAP);
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, u64);
} dur_stat SEC(".maps");

static const u64 (*bpf_get_globaltimer)(void) = (void *)502;
static const u64 (*bpf_get_block_idx)(u64 *x, u64 *y, u64 *z) = (void *)503;
static const u64 (*bpf_get_thread_idx)(u64 *x, u64 *y, u64 *z) = (void *)505;

/* True only for the single thread that produces one sample per launch. */
static __always_inline int is_origin_thread(void)
{
	u64 x = 0, y = 0, z = 0;

	bpf_get_block_idx(&x, &y, &z);
	if (x != 0)
		return 0;
	bpf_get_thread_idx(&x, &y, &z);
	return x == 0;
}

/*
 * Same time boundaries as the CPU side of maca_launchlate, pre-converted to
 * clock64() cycles at the 1.125 GHz timebase measured on MXC500:
 *
 *   100ns -> 113      1us -> 1125       10us -> 11250    100us -> 112500
 *   1ms   -> 1125000  10ms -> 11250000  100ms -> 112500000
 *   1s    -> 1125000000            10s -> 11250000000
 *
 * Recompute them if the target machine ticks at a different rate.
 */
static __always_inline u32 get_time_bin(u64 d)
{
	if (d < 113ULL)			return 0;
	if (d < 1125ULL)		return 1;
	if (d < 11250ULL)		return 2;
	if (d < 112500ULL)		return 3;
	if (d < 1125000ULL)		return 4;
	if (d < 11250000ULL)		return 5;
	if (d < 112500000ULL)		return 6;
	if (d < 1125000000ULL)		return 7;
	if (d < 11250000000ULL)		return 8;
	return 9;
}

SEC("kprobe/_Z9vectorAddPKfS0_Pf")
int maca__probe(void)
{
	u32 key = 0;
	u64 ts;

	if (!is_origin_thread())
		return 0;

	ts = bpf_get_globaltimer();
	bpf_map_update_elem(&start_ts, &key, &ts, BPF_ANY);

	return 0;
}

SEC("kretprobe/_Z9vectorAddPKfS0_Pf")
int maca__retprobe(void)
{
	u32 key = 0;
	u64 ts, delta, *p;

	if (!is_origin_thread())
		return 0;

	ts = bpf_get_globaltimer();
	p = bpf_map_lookup_elem(&start_ts, &key);
	if (!p || *p == 0 || ts <= *p)
		return 0;

	delta = ts - *p;

	key = get_time_bin(delta);
	p = bpf_map_lookup_elem(&dur_hist, &key);
	if (p)
		*p += 1;

	key = 0;
	p = bpf_map_lookup_elem(&dur_stat, &key);
	if (p)
		*p += delta;

	key = 1;
	p = bpf_map_lookup_elem(&dur_stat, &key);
	if (p)
		*p += 1;

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
