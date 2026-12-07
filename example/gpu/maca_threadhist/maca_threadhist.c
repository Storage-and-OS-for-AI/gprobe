// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * MACA per-thread histogram loader: port of
 * example/gpu/threadhist/threadhist.c.
 *
 * A single bpf_map_lookup_elem() on key 0 returns the whole per-thread
 * buffer (thread_count * sizeof(u64)), exactly as in the CUDA version.
 *
 * Additions over the CUDA loader:
 *   - the thread count defaults to GPROBE_MAP_GPU_THREAD_COUNT (the same
 *     variable the syscall-server uses to size the buffer), then to 16384,
 *     which matches vec_add.maca's 64 x 256 launch;
 *   - only the first N threads are printed (N defaults to 16, argv[1]
 *     overrides) plus a min/max/non-zero summary, so a 16K-thread launch
 *     does not flood the terminal.
 */
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include "maca_threadhist.skel.h"
#include <inttypes.h>

#define warn(...) fprintf(stderr, __VA_ARGS__)

#define DEFAULT_THREAD_COUNT 16384ULL
#define DEFAULT_PRINT_COUNT 16ULL

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

/*
 * Must match the value used by the syscall-server, because that process
 * sizes the per-thread buffer. Keeping one variable for both sides avoids
 * the CUDA example's "hardcoded 7" mismatch.
 */
static uint64_t get_thread_count(void)
{
	const char *env = getenv("GPROBE_MAP_GPU_THREAD_COUNT");
	char *end = NULL;
	unsigned long long value;

	if (!env || !*env)
		return DEFAULT_THREAD_COUNT;

	value = strtoull(env, &end, 10);
	if (!end || *end != '\0' || value == 0) {
		warn("Ignoring invalid GPROBE_MAP_GPU_THREAD_COUNT='%s'\n", env);
		return DEFAULT_THREAD_COUNT;
	}
	return (uint64_t)value;
}

static int print_stat(struct maca_threadhist_bpf *obj, uint64_t thread_count,
		      uint64_t print_count)
{
	time_t t = time(NULL);
	struct tm *tm = localtime(&t);
	char ts[16];
	uint32_t key = 0;
	uint64_t *values;
	uint64_t nonzero = 0, min = UINT64_MAX, max = 0, total = 0;
	uint64_t i;
	int fd = bpf_map__fd(obj->maps.call_count);

	values = calloc(thread_count, sizeof(*values));
	if (!values) {
		warn("calloc(%" PRIu64 ") failed\n", thread_count);
		return -ENOMEM;
	}

	strftime(ts, sizeof(ts), "%H:%M:%S", tm);
	printf("%-9s\n", ts);

	if (bpf_map_lookup_elem(fd, &key, values) != 0) {
		warn("bpf_map_lookup_elem failed: %s\n", strerror(errno));
		free(values);
		return -errno;
	}

	for (i = 0; i < thread_count; i++) {
		uint64_t v = values[i];

		if (i < print_count)
			printf("Thread %" PRIu64 ": %" PRIu64 "\n", i, v);

		total += v;
		if (v != 0) {
			nonzero++;
			if (v < min)
				min = v;
			if (v > max)
				max = v;
		}
	}
	if (min == UINT64_MAX)
		min = 0;

	printf("threads seen: %" PRIu64 "/%" PRIu64
	       ", min=%" PRIu64 ", max=%" PRIu64 ", total=%" PRIu64 "\n",
	       nonzero, thread_count, min, max, total);

	fflush(stdout);
	free(values);
	return 0;
}

int main(int argc, char **argv)
{
	struct maca_threadhist_bpf *skel;
	uint64_t thread_count = get_thread_count();
	uint64_t print_count = DEFAULT_PRINT_COUNT;
	int err;

	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);

	if (argc > 1) {
		char *end = NULL;
		unsigned long long v = strtoull(argv[1], &end, 10);

		if (end && *end == '\0' && v > 0)
			print_count = (uint64_t)v;
		else
			warn("Ignoring invalid thread print count '%s', using %" PRIu64 "\n",
			     argv[1], print_count);
	}
	if (print_count > thread_count)
		print_count = thread_count;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	skel = maca_threadhist_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	err = maca_threadhist_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	err = maca_threadhist_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

	printf("Monitoring per-GPU-thread executions of vectorAdd\n");
	printf("  thread slots: %" PRIu64 " (GPROBE_MAP_GPU_THREAD_COUNT)\n",
	       thread_count);
	printf("Hit Ctrl-C to end.\n");

	while (!exiting) {
		sleep(1);
		print_stat(skel, thread_count, print_count);
	}

cleanup:
	maca_threadhist_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
