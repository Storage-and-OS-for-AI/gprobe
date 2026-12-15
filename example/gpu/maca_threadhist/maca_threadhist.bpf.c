// SPDX-License-Identifier: MIT
/*
 * MACA per-GPU-thread execution histogram: port of
 * example/gpu/threadhist/threadhist.bpf.c.
 *
 * The map type and the counting logic are identical to the CUDA version:
 * BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP (1502) gives every GPU thread its own u64
 * slot, indexed by getGlobalThreadId() in the trampoline, so the
 * non-atomic `*cnt += 1` below never races.
 *
 * Differences from the CUDA version:
 *   - the program name carries the `maca__` prefix so maca_attach_impl
 *     routes it to the MACA backend;
 *   - the target kernel is the mxcc-mangled name of vec_add.maca's
 *     vectorAdd, which happens to match the CUDA mangling.
 */
#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP 1502

struct {
	__uint(type, BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} call_count SEC(".maps");

/*
 * Runs at kernel exit on every GPU thread. The slot is per-thread, so no
 * atomic is needed. On MACA the slot count comes from
 * GPROBE_MAP_GPU_THREAD_COUNT (syscall-server side) and must be at least
 * gridDim.x * blockDim.x, otherwise the trampoline warns and the write
 * lands outside the per-thread buffer.
 */
SEC("kretprobe/_Z9vectorAddPKfS0_Pf")
int maca__retprobe(void)
{
	u32 key = 0;
	u64 *cnt = bpf_map_lookup_elem(&call_count, &key);

	if (cnt)
		*cnt += 1;

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
