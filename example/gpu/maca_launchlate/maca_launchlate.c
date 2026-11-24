// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * MACA launch-pacing profiler loader: port of
 * example/gpu/launchlate/launchlate.c.
 *
 * Differences from the CUDA version:
 *   - The uprobe is attached to mcLaunchKernel() in libmcruntime.so, not to
 *     a symbol in the application binary (the launcher is a library export).
 *   - MACA's bpf_get_globaltimer() is clock64(), a per-CU cycle counter, so it
 *     cannot be subtracted from the CPU clock. We print two histograms:
 *     CPU enqueue interval (ns) and GPU entry interval (cycles).
 */
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <gelf.h>
#include "maca_launchlate.skel.h"
#include <inttypes.h>

#define warn(...) fprintf(stderr, __VA_ARGS__)

#define DEFAULT_MACA_LIBRARY "/opt/maca/lib/libmcruntime.so"
#define DEFAULT_UPROBE_SYMBOL "mcLaunchKernel"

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

static Elf *open_elf(const char *path, int *fd_close)
{
	int fd;
	Elf *e;

	if (elf_version(EV_CURRENT) == EV_NONE) {
		warn("elf init failed\n");
		return NULL;
	}

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		warn("Could not open %s: %s\n", path, strerror(errno));
		return NULL;
	}

	e = elf_begin(fd, ELF_C_READ, NULL);
	if (!e) {
		warn("elf_begin failed for %s: %s\n", path, elf_errmsg(-1));
		close(fd);
		return NULL;
	}

	if (elf_kind(e) != ELF_K_ELF) {
		warn("%s is not an ELF file\n", path);
		elf_end(e);
		close(fd);
		return NULL;
	}

	*fd_close = fd;
	return e;
}

static void close_elf(Elf *e, int fd_close)
{
	if (e)
		elf_end(e);
	if (fd_close >= 0)
		close(fd_close);
}

/*
 * Find a defined function symbol. An exact name match wins; otherwise a
 * substring match is used as a fallback. The exact step matters on MACA:
 * libmcruntime.so also exports mangled helpers such as
 * _Z22imcLaunchKernelCommand..., which would otherwise shadow mcLaunchKernel.
 */
static char *find_defined_symbol_containing(const char *path, const char *needle)
{
	Elf *e = NULL;
	Elf_Scn *scn = NULL;
	Elf_Data *data = NULL;
	GElf_Shdr shdr;
	GElf_Sym sym;
	char *fallback = NULL;
	int fd = -1;

	e = open_elf(path, &fd);
	if (!e)
		return NULL;

	while ((scn = elf_nextscn(e, scn))) {
		if (!gelf_getshdr(scn, &shdr))
			continue;
		if (!(shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM))
			continue;

		data = NULL;
		while ((data = elf_getdata(scn, data))) {
			int i;

			for (i = 0; gelf_getsym(data, i, &sym); i++) {
				const char *name;

				if (sym.st_shndx == SHN_UNDEF)
					continue;
				if (GELF_ST_TYPE(sym.st_info) != STT_FUNC)
					continue;

				name = elf_strptr(e, shdr.sh_link, sym.st_name);
				if (!name || !strstr(name, needle))
					continue;

				if (strcmp(name, needle) == 0) {
					char *exact = strdup(name);
					free(fallback);
					close_elf(e, fd);
					return exact;
				}
				if (!fallback)
					fallback = strdup(name);
			}
		}
	}

	close_elf(e, fd);
	return fallback;
}

static uint64_t read_bin(int fd, uint32_t i)
{
	uint64_t value = 0;
	int err = bpf_map_lookup_elem(fd, &i, &value);

	if (err && errno != ENOENT)
		warn("bpf_map_lookup_elem failed: %s\n", strerror(errno));
	return err ? 0 : value;
}

static uint64_t map_total(int fd)
{
	uint32_t i;
	uint64_t total = 0;

	for (i = 0; i < 10; i++)
		total += read_bin(fd, i);
	return total;
}

static void print_histogram(const char *title, int fd, const char *const *labels)
{
	time_t t = time(NULL);
	struct tm *tm = localtime(&t);
	char ts[16];
	uint32_t i;
	uint64_t total = map_total(fd);

	strftime(ts, sizeof(ts), "%H:%M:%S", tm);

	printf("\n%-9s %s:\n", ts, title);
	printf("%-15s : count    distribution\n", "interval");

	for (i = 0; i < 10; i++) {
		uint64_t value = read_bin(fd, i);
		int bar_len;

		if (value == 0)
			continue;

		printf("%-15s : %-8" PRIu64 " |", labels[i], value);
		bar_len = (int)((value * 40) / (total > 0 ? total : 1));
		if (bar_len == 0)
			bar_len = 1;
		for (int j = 0; j < bar_len; j++)
			printf("*");
		printf("\n");
	}

	printf("Total samples: %" PRIu64 "\n", total);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	static const char *const cpu_labels[] = {
		"0-100ns", "100ns-1us", "1-10us", "10-100us", "100us-1ms",
		"1-10ms", "10-100ms", "100ms-1s", "1s-10s", ">10s"
	};
	static const char *const gpu_labels[] = {
		"<1K cyc", "1K-10K", "10K-100K", "100K-1M", "1M-10M",
		"10M-100M", "100M-1G", "1G-10G", "10G-100G", ">100G"
	};
	struct maca_launchlate_bpf *skel;
	const char *lib_path = DEFAULT_MACA_LIBRARY;
	char *func_name = NULL;
	uint32_t key = 0;
	uint64_t value = 0;
	int err;

	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);

	if (argc > 1)
		lib_path = argv[1];

	func_name = find_defined_symbol_containing(lib_path, DEFAULT_UPROBE_SYMBOL);
	if (!func_name) {
		fprintf(stderr,
			"Failed to find a defined symbol containing '%s' in %s\n",
			DEFAULT_UPROBE_SYMBOL, lib_path);
		return 1;
	}

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	skel = maca_launchlate_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		free(func_name);
		return 1;
	}

	err = maca_launchlate_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	/* Prime the global thread id used by the per-thread GPU map helpers. */
	value = 0;
	bpf_map_update_elem(bpf_map__fd(skel->maps.cpu_last), &key, &value, BPF_ANY);

	printf("Attaching uprobe: %s:%s\n", lib_path, func_name);

	LIBBPF_OPTS(bpf_uprobe_opts, uprobe_opts,
		.func_name = func_name,
		.retprobe = false,
	);

	skel->links.uprobe_mc_launch = bpf_program__attach_uprobe_opts(
		skel->progs.uprobe_mc_launch, -1, lib_path, 0, &uprobe_opts);
	if (!skel->links.uprobe_mc_launch) {
		err = -errno;
		fprintf(stderr, "Failed to attach uprobe to '%s:%s': %s\n",
			lib_path, func_name, strerror(errno));
		goto cleanup;
	}

	err = maca_launchlate_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF kprobe\n");
		goto cleanup;
	}

	printf("\nMonitoring MACA kernel launch pacing.\n");
	printf("  CPU: interval between mcLaunchKernel() calls\n");
	printf("  GPU: interval between kernel entries (clock64 cycles)\n");
	printf("Hit Ctrl-C to end.\n");

	while (!exiting) {
		sleep(2);
		print_histogram("CPU Launch Interval Distribution", 
				bpf_map__fd(skel->maps.cpu_hist), cpu_labels);
		print_histogram("GPU Kernel Arrival Distribution",
				bpf_map__fd(skel->maps.gpu_hist), gpu_labels);

		uint64_t samples = 0;
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.cpu_samples),
					&key, &samples) == 0)
			printf("mcLaunchKernel() calls observed: %" PRIu64 "\n",
			       samples);
	}

cleanup:
	free(func_name);
	maca_launchlate_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
