// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * MACA two-probe counter loader.
 *
 * Prints a histogram of the kernel execution time as measured entirely on the
 * device, and the average converted from clock64() cycles with the calibrated
 * MACA_CLOCK_HZ timebase. The timed path uses GPU array maps (1503) only, so
 * no host RPC is involved between the kprobe and the kretprobe.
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
#include "./.output/maca_counter.skel.h"
#include <inttypes.h>
#define warn(...) fprintf(stderr, __VA_ARGS__)

#define HIST_BINS 10

static const char *const time_labels[HIST_BINS] = {
	"0-100ns", "100ns-1us", "1-10us", "10-100us", "100us-1ms",
	"1-10ms", "10-100ms", "100ms-1s", "1s-10s", ">10s"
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
 * clock64() on this MXC500 ticks at 1.125 GHz. Measured by running a long spin
 * kernel under CLOCK_MONOTONIC: three runs gave 1124.92-1124.95 MHz. The value
 * is SKU/firmware specific, so it can be overridden with MACA_CLOCK_HZ.
 */
#define DEFAULT_MACA_CLOCK_HZ 1125000000ULL

static uint64_t get_clock_hz(void)
{
	const char *env = getenv("MACA_CLOCK_HZ");
	char *end = NULL;
	unsigned long long value;

	if (!env || !*env)
		return DEFAULT_MACA_CLOCK_HZ;

	value = strtoull(env, &end, 10);
	if (!end || *end != '\0' || value == 0) {
		warn("Ignoring invalid MACA_CLOCK_HZ='%s', using %llu\n", env,
		     (unsigned long long)DEFAULT_MACA_CLOCK_HZ);
		return DEFAULT_MACA_CLOCK_HZ;
	}
	return (uint64_t)value;
}

static uint64_t read_u64(int fd, uint32_t key)
{
	uint64_t value = 0;

	if (bpf_map_lookup_elem(fd, &key, &value) != 0)
		value = 0;
	return value;
}

static int print_stat(struct maca_counter_bpf *obj, uint64_t clock_hz)
{
	time_t t;
	struct tm *tm;
	char ts[16];
	uint64_t hist[HIST_BINS];
	uint64_t total = 0, sum = 0, count = 0;
	int hist_fd = bpf_map__fd(obj->maps.dur_hist);
	int stat_fd = bpf_map__fd(obj->maps.dur_stat);
	uint32_t i;

	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%H:%M:%S", tm);

	for (i = 0; i < HIST_BINS; i++) {
		hist[i] = read_u64(hist_fd, i);
		total += hist[i];
	}
	sum = read_u64(stat_fd, 0);
	count = read_u64(stat_fd, 1);

	printf("\n%-9s Kernel execution time ((0,0) thread, clock64 @ %.2f MHz):\n",
	       ts, (double)clock_hz / 1000000.0);
	printf("%-15s : count    distribution\n", "interval");

	for (i = 0; i < HIST_BINS; i++) {
		int bar_len, j;

		if (hist[i] == 0)
			continue;

		printf("%-15s : %-8" PRIu64 " |", time_labels[i], hist[i]);

		bar_len = (int)((hist[i] * 40) / (total > 0 ? total : 1));
		if (bar_len == 0)
			bar_len = 1;
		for (j = 0; j < bar_len; j++)
			putchar('*');
		putchar('\n');
	}

	printf("Total samples: %" PRIu64, total);
	if (count > 0)
		printf(", avg: %.3f ms",
		       (double)sum * 1000.0 / ((double)clock_hz * (double)count));
	printf("\n");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct maca_counter_bpf *skel;
	uint64_t clock_hz = get_clock_hz();
	int err;

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);

	/* Load and verify BPF application */
	skel = maca_counter_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}

	/* Load & verify BPF programs */
	err = maca_counter_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	err = maca_counter_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

	printf("Monitoring vectorAdd entry/exit (kprobe + kretprobe, UVA maps only)\n");
	printf("clock64() timebase: %.2f MHz (override with MACA_CLOCK_HZ)\n",
	       (double)clock_hz / 1000000.0);
	printf("Hit Ctrl-C to end.\n");

	while (!exiting) {
		sleep(1);
		print_stat(skel, clock_hz);
	}

cleanup:
	/* Clean up */
	maca_counter_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
