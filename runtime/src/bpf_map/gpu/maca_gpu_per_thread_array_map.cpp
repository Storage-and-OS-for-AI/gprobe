// MACA (MetaX) per-GPU-thread array map: see the header for the design
// rationale (host-backed storage in the shm segment; no device IPC).
#include "maca_gpu_per_thread_array_map.hpp"
#include "gprobe_shm.hpp"
#include "gprobe_shm_internal.hpp"
#include "maca_env_guard.hpp"
#include "linux/bpf.h"
#include "spdlog/spdlog.h"
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <unistd.h>

using namespace gprobe;

extern "C" __attribute__((weak)) void
gprobe_set_maca_initializing(bool v) noexcept
{
	(void)v;
}

maca_gpu_per_thread_array_map_impl::maca_gpu_per_thread_array_map_impl(
	boost::interprocess::managed_shared_memory &memory, uint64_t value_size,
	uint64_t max_entries, uint64_t thread_count)
	: value_data(memory.get_segment_manager()), value_size(value_size),
	  max_entries(max_entries), thread_count(thread_count),
	  entry_size(value_size * thread_count)
{
	value_data.resize(entry_size * max_entries);
	SPDLOG_INFO(
		"Initializing MACA GPU per-thread array map (host-backed), value_size={}, max_entries={}, thread_count={}, total={}",
		value_size, max_entries, thread_count,
		entry_size * max_entries);
}

void *maca_gpu_per_thread_array_map_impl::elem_lookup(const void *key)
{
	auto key_val = *(uint32_t *)key;
	if (key_val >= max_entries) {
		errno = ENOENT;
		return nullptr;
	}
	// Zero-copy: the caller reads the live per-thread slots for this key
	// directly from the shm segment.
	return value_data.data() + (uint64_t)key_val * entry_size;
}

long maca_gpu_per_thread_array_map_impl::elem_update(const void *key,
						     const void *value,
						     uint64_t flags)
{
	(void)flags;
	auto key_val = *(uint32_t *)key;
	if (key_val >= max_entries) {
		errno = ENOENT;
		return -1;
	}
	std::copy_n((const uint8_t *)value, entry_size,
		    value_data.begin() + (uint64_t)key_val * entry_size);
	return 0;
}

long maca_gpu_per_thread_array_map_impl::elem_delete(const void *key)
{
	(void)key;
	errno = ENOSYS;
	return -1;
}

int maca_gpu_per_thread_array_map_impl::map_get_next_key(const void *key,
							 void *next_key)
{
	// A NULL key asks for the first key, matching the array map behaviour.
	if (key == nullptr) {
		*(uint32_t *)next_key = 0;
		return 0;
	}
	auto key_val = *(uint32_t *)key;
	if (key_val >= max_entries - 1) {
		errno = ENOENT;
		return -1;
	}
	*(uint32_t *)next_key = key_val + 1;
	return 0;
}

void *maca_gpu_per_thread_array_map_impl::get_gpu_mem_buffer()
{
	maca::maca_runtime_env_guard env_guard;
	void *dev_ptr = nullptr;
	auto err = mcHostGetDevicePointer(&dev_ptr, value_data.data(), 0);
	if (err != mcSuccess) {
		SPDLOG_ERROR(
			"Unable to get device pointer for MACA per-thread array map storage: {}",
			mcGetErrorString(err));
		return nullptr;
	}
	return dev_ptr;
}

maca_gpu_per_thread_array_map_impl::~maca_gpu_per_thread_array_map_impl()
{
	// Nothing to release: the storage lives in the shm segment and the
	// whole-segment registration is owned by ~gprobe_shm.
}
