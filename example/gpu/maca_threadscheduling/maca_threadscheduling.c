// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * MACA SM/warp/lane mapping loader: port of
 * example/gpu/threadscheduling/threadscheduling.c.
 *
 * The CUDA loader iterates two device-side hash maps. On MACA the probe
 * stores one struct per GPU thread in a BPF_MAP_TYPE_PERGPUTD_ARRAY_MAP, so
 * a single bpf_map_lookup_elem(key=0) returns the whole per-thread buffer
 * (thread_count * sizeof(struct gpu_thread_info)) and the SM/warp histograms
 * are built here. The report layout matches the CUDA example.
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
#include "maca_threadscheduling.skel.h"
#include <inttypes.h>

#define warn(...) fprintf(stderr, __VA_ARGS__)

/* Must match vec_add.maca's default 64 x 256 launch. */
#define DEFAULT_THREAD_COUNT 16384ULL

#define MAX_SMS 128
#define MAX_WARP_ENTRIES 512
#define MAX_SM_BARS 16
#define MAX_WARP_ROWS 20
#define MAX_SAMPLES 10

/* Must match struct gpu_thread_info in maca_threadscheduling.bpf.c. */
struct gpu_thread_info {
	uint64_t sm_id;
	uint64_t warp_id;
	uint64_t lane_id;
	uint64_t block_x;
	uint64_t block_y;
	uint64_t block_z;
	uint64_t thread_x;
	uint64_t thread_y;
	uint64_t thread_z;
	uint64_t timestamp;
};

struct warp_entry {
	uint32_t key; /* (sm_id << 16) | warp_id */
	uint64_t count;
};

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
 * Must match the value used by the syscall-server: that process sizes the
 * per-thread buffer, and the loader reads exactly that many slots.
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

static void print_header(void)
{
	printf("\n");
	printf("╔════════════════════════════════════════════════════════════════════╗\n");
	printf("║              SM / Warp / Lane Mapping Report                       ║\n");
	printf("╚════════════════════════════════════════════════════════════════════╝\n");
}

static void print_sm_histogram(const struct gpu_thread_info *slots, uint64_t n)
{
	uint64_t counts[MAX_SMS + 1] = { 0 }; /* last slot counts overflow */
	uint64_t total_threads = 0;
	uint64_t max_count = 0;
	int max_sm = -1;
	int printed = 0;
	int overflow = 0;
	uint64_t i;

	for (i = 0; i < n; i++) {
		uint64_t sm = slots[i].sm_id;

		/* timestamp != 0 marks a slot written by a running thread */
		if (slots[i].timestamp == 0)
			continue;

		if (sm < MAX_SMS) {
			counts[sm]++;
			if ((int)sm > max_sm)
				max_sm = sm;
		} else {
			counts[MAX_SMS]++;
			overflow++;
		}
		total_threads++;
	}

	if (max_sm < 0) {
		printf("\n  No SM data collected yet.\n");
		return;
	}

	for (i = 0; i <= (uint64_t)max_sm; i++) {
		if (counts[i] > max_count)
			max_count = counts[i];
	}

	printf("\n┌─ SM Utilization Histogram ─────────────────────────────────────────┐\n");
	printf("│                                                                    │\n");

	const int bar_width = 40;
	for (i = 0; i <= (uint64_t)max_sm; i++) {
		if (counts[i] == 0)
			continue;

		int bar_len = (max_count > 0) ?
			(int)((counts[i] * bar_width) / max_count) : 0;
		if (bar_len == 0)
			bar_len = 1;

		if (printed >= MAX_SM_BARS) {
			printf("│  ...                                                               │\n");
			break;
		}

		/* On MACA "SM" is blockIdx.x, i.e. the workgroup id. */
		printf("│  SM %2" PRIu64 ": ", i);
		for (int j = 0; j < bar_len; j++)
			printf("█");
		for (int j = bar_len; j < bar_width; j++)
			printf(" ");
		printf("    %6" PRIu64 " threads │\n", counts[i]);
		printed++;
	}

	printf("│                                                                    │\n");
	printf("│  Total threads: %-8" PRIu64 "  Active SMs: %-3d                          │\n",
	       total_threads, max_sm + 1);
	printf("└────────────────────────────────────────────────────────────────────┘\n");

	if (overflow)
		printf("  (%d threads ran on an SM id >= %d)\n", overflow,
		       MAX_SMS);

	/* Load balance score, same formula as the CUDA example. */
	if (total_threads > 0) {
		uint64_t ideal_per_sm = total_threads / (max_sm + 1);
		uint64_t total_deviation = 0;
		double balance_score;

		for (i = 0; i <= (uint64_t)max_sm; i++) {
			if (counts[i] > ideal_per_sm)
				total_deviation += counts[i] - ideal_per_sm;
			else
				total_deviation += ideal_per_sm - counts[i];
		}
		balance_score = 100.0 * (1.0 -
			(double)total_deviation / (2.0 * total_threads));
		printf("\n  Load Balance Score: %.1f%% (100%% = perfect distribution)\n",
		       balance_score);
	}
}

static void print_warp_distribution(const struct gpu_thread_info *slots, uint64_t n)
{
	struct warp_entry entries[MAX_WARP_ENTRIES];
	int nr_entries = 0;
	int dropped = 0;
	uint64_t i;

	printf("\n┌─ Warp Distribution per SM ─────────────────────────────────────────┐\n");
	printf("│  SM   │ Warp ID │ Thread Count                                     │\n");
	printf("├───────┼─────────┼──────────────────────────────────────────────────┤\n");

	for (i = 0; i < n; i++) {
		uint32_t key;
		int found = 0;

		if (slots[i].timestamp == 0)
			continue;

		key = (uint32_t)((slots[i].sm_id << 16) |
				 (slots[i].warp_id & 0xFFFF));

		for (int j = 0; j < nr_entries; j++) {
			if (entries[j].key == key) {
				entries[j].count++;
				found = 1;
				break;
			}
		}
		if (found)
			continue;

		if (nr_entries >= MAX_WARP_ENTRIES) {
			dropped++;
			continue;
		}
		entries[nr_entries].key = key;
		entries[nr_entries].count = 1;
		nr_entries++;
	}

	if (nr_entries == 0) {
		printf("│       │         │ No warp data collected yet                       │\n");
	}

	for (int j = 0; j < nr_entries && j < MAX_WARP_ROWS; j++) {
		uint32_t sm_id = (entries[j].key >> 16) & 0xFFFF;
		uint32_t warp_id = entries[j].key & 0xFFFF;

		printf("│  %3u  │   %3u   │ %8" PRIu64 "                                         │\n",
		       sm_id, warp_id, entries[j].count);
	}

	if (nr_entries > MAX_WARP_ROWS || dropped)
		printf("│  ...  │   ...   │ (showing first %d of %d entries)                 │\n",
		       MAX_WARP_ROWS, nr_entries + dropped);

	printf("└───────┴─────────┴──────────────────────────────────────────────────┘\n");
}

static void print_thread_samples(const struct gpu_thread_info *slots, uint64_t n)
{
	uint64_t i;
	int count = 0;

	printf("\n┌─ Thread-to-Hardware Mapping Samples ───────────────────────────────┐\n");
	printf("│  Block(x,y,z)  │ Thread(x,y,z) │  SM  │ Warp │ Lane │              │\n");
	printf("├────────────────┼───────────────┼──────┼──────┼──────┼──────────────┤\n");

	for (i = 0; i < n && count < MAX_SAMPLES; i++) {
		if (slots[i].timestamp == 0)
			continue;

		printf("│  (%3" PRIu64 ",%2" PRIu64 ",%2" PRIu64 ")   │  (%3" PRIu64 ",%2" PRIu64 ",%2" PRIu64 ")  │ %4" PRIu64 " │ %4" PRIu64 " │ %4" PRIu64 " │              │\n",
		       slots[i].block_x, slots[i].block_y, slots[i].block_z,
		       slots[i].thread_x, slots[i].thread_y, slots[i].thread_z,
		       slots[i].sm_id, slots[i].warp_id, slots[i].lane_id);
		count++;
	}

	if (count == 0) {
		printf("│                │               │      │      │      │ No data yet  │\n");
	}

	printf("└────────────────┴───────────────┴──────┴──────┴──────┴──────────────┘\n");
}

static int print_stats(struct maca_threadscheduling_bpf *obj,
		       struct gpu_thread_info *slots, uint64_t thread_count)
{
	time_t t = time(NULL);
	struct tm *tm = localtime(&t);
	char ts[32];
	uint32_t key = 0;

	if (bpf_map_lookup_elem(bpf_map__fd(obj->maps.per_thread), &key, slots)) {
		warn("bpf_map_lookup_elem failed: %s\n", strerror(errno));
		return -errno;
	}

	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);

	/* Clear screen for better visualization */
	printf("\033[2J\033[H");

	print_header();
	printf("\n  Timestamp: %s\n", ts);
	printf("  Thread slots: %" PRIu64 " (GPROBE_MAP_GPU_THREAD_COUNT)\n",
	       thread_count);

	print_sm_histogram(slots, thread_count);
	print_warp_distribution(slots, thread_count);
	print_thread_samples(slots, thread_count);

	printf("\n  Press Ctrl+C to exit.\n");
	fflush(stdout);

	return 0;
}

int main(int argc, char **argv)
{
	struct maca_threadscheduling_bpf *skel;
	struct gpu_thread_info *slots;
	uint64_t thread_count = get_thread_count();
	int err;

	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);

	libbpf_set_print(libbpf_print_fn);

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	skel = maca_threadscheduling_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}

	err = maca_threadscheduling_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	err = maca_threadscheduling_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

	slots = calloc(thread_count, sizeof(*slots));
	if (!slots) {
		warn("calloc(%" PRIu64 ") failed\n", thread_count);
		err = -ENOMEM;
		goto cleanup;
	}

	printf("SM/Warp/Lane mapping probe started. Waiting for MACA kernel executions...\n");
	printf("  thread slots: %" PRIu64 " (GPROBE_MAP_GPU_THREAD_COUNT)\n",
	       thread_count);
	printf("Hit Ctrl-C to end.\n");

	while (!exiting) {
		sleep(2);
		if (print_stats(skel, slots, thread_count))
			break;
	}

	free(slots);

cleanup:
	maca_threadscheduling_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
