#ifndef _MACA_GPU_PER_THREAD_ARRAY_MAP_HPP
#define _MACA_GPU_PER_THREAD_ARRAY_MAP_HPP

#include "bpf_map/map_common_def.hpp"
#include <mc_runtime.h>
#include <cstdint>

namespace gprobe
{

// MACA (MetaX) per-GPU-thread array map, equivalent to the CUDA
// nv_gpu_per_thread_array_map_impl but host-backed:
//
//   char BUF[MAX_ENTRIES][THREAD_COUNT][VALUE_SIZE]
//
// The storage lives in the boost shm segment (MACA's mcIpcOpenMemHandle only
// works for fork+exec descendants, which the server/agent model does not
// satisfy). The whole segment is registered by register_maca_host_memory, so
// get_gpu_mem_buffer() only needs to translate the host address with
// mcHostGetDevicePointer(). GPU writes and host reads hit the same memory.
class maca_gpu_per_thread_array_map_impl {
	bytes_vec value_data;
	uint64_t value_size;
	uint64_t max_entries;
	uint64_t thread_count;
	uint64_t entry_size;

    public:
	const static bool should_lock = true;

	maca_gpu_per_thread_array_map_impl(
		boost::interprocess::managed_shared_memory &memory,
		uint64_t value_size, uint64_t max_entries, uint64_t thread_count);

	// Returns the live slot for `key`: entry_size = thread_count *
	// value_size bytes, i.e. one u64 per GPU thread.
	void *elem_lookup(const void *key);

	long elem_update(const void *key, const void *value, uint64_t flags);

	long elem_delete(const void *key);

	int map_get_next_key(const void *key, void *next_key);

	// Device-visible address of the (registered) host storage.
	void *get_gpu_mem_buffer();
	uint64_t get_max_thread_count() const
	{
		return thread_count;
	}
	virtual ~maca_gpu_per_thread_array_map_impl();
};

} // namespace gprobe

#endif
