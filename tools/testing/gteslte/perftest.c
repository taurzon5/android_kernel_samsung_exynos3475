/*
 * perftest: checks the perf and tracing kernel interfaces.
 *  - PERF_FLAG_FD_CLOEXEC
 *  - PERF_SAMPLE_REGS_USER + PERF_SAMPLE_STACK_USER on ARM32 (DWARF unwinding input)
 *  - per-event clockid (CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_BOOTTIME), rejected clocks,
 *    group / output clock mismatch
 *  - trace clocks mono / mono_raw / boot against clock_gettime (trace_marker round trip)
 *  - sched_waking tracepoint
 * Run as root. Restores trace_clock and the events it touches.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

static volatile int dbg_stage, dbg_sample;
static void segv(int sig, siginfo_t *si, void *uc)
{
	(void)uc;
	printf("SIGNAL %d at %p (stage %d, sample %d)\n", sig, si->si_addr, dbg_stage, dbg_sample);
	fflush(stdout);
	_exit(2);
}

#ifndef PERF_FLAG_FD_CLOEXEC
#define PERF_FLAG_FD_CLOEXEC (1UL << 3)
#endif

static int pass, fail;
#define CHECK(cond, ...) do { if (cond) { pass++; printf("PASS "); } else { fail++; printf("FAIL "); } \
	printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static long perf_open(struct perf_event_attr *a, pid_t pid, int cpu, int group, unsigned long flags)
{
	return syscall(__NR_perf_event_open, a, pid, cpu, group, flags);
}

static uint64_t now_ns(clockid_t c)
{
	struct timespec ts;
	clock_gettime(c, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static void base_attr(struct perf_event_attr *a)
{
	memset(a, 0, sizeof(*a));
	a->size = sizeof(*a);
	a->type = PERF_TYPE_SOFTWARE;
	a->config = PERF_COUNT_SW_TASK_CLOCK;
	a->sample_period = 200000; /* 200 us of task time */
	a->disabled = 1;
	a->exclude_kernel = 1;
}

static volatile unsigned long sink;
static __attribute__((noinline)) void spin_leaf(int n)
{
	for (int i = 0; i < n; i++)
		sink += i * 7;
}
static __attribute__((noinline)) void spin_mid(int n) { spin_leaf(n); sink++; }

/* Parse samples from a ring buffer. Layout for our sample_type:
 * TID? no: we use IP | TIME | REGS_USER | STACK_USER */
struct rb {
	struct perf_event_mmap_page *meta;
	char *data;
	size_t data_size;
};

static int map_rb(int fd, struct rb *r, int pages)
{
	size_t pg = sysconf(_SC_PAGESIZE);
	void *p = mmap(NULL, pg * (pages + 1), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return -1;
	r->meta = p;
	r->data = (char *)p + pg;
	r->data_size = pg * pages;
	return 0;
}

static void rb_copy(struct rb *r, uint64_t off, void *dst, size_t len)
{
	for (size_t i = 0; i < len; i++)
		((char *)dst)[i] = r->data[(off + i) % r->data_size];
}

static void test_cloexec(void)
{
	struct perf_event_attr a;
	base_attr(&a);
	a.sample_period = 0;
	int fd = perf_open(&a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
	CHECK(fd >= 0, "PERF_FLAG_FD_CLOEXEC accepted (fd=%d errno=%d)", fd, fd < 0 ? errno : 0);
	if (fd >= 0) {
		int fl = fcntl(fd, F_GETFD);
		CHECK(fl & FD_CLOEXEC, "fd has FD_CLOEXEC (flags=%#x)", fl);
		close(fd);
	}
	fd = perf_open(&a, 0, -1, -1, 0);
	if (fd >= 0) {
		int fl = fcntl(fd, F_GETFD);
		CHECK(!(fl & FD_CLOEXEC), "fd without the flag has no FD_CLOEXEC (flags=%#x)", fl);
		close(fd);
	}
	fd = perf_open(&a, 0, -1, -1, 1UL << 4);
	CHECK(fd < 0 && errno == EINVAL, "unknown flag bit 4 rejected (errno=%d)", errno);
	if (fd >= 0)
		close(fd);
}

static void test_regs_stack(void)
{
	struct perf_event_attr a;
	base_attr(&a);
	a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TIME | PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER;
	a.sample_regs_user = 0xffff; /* r0-r15 */
	a.sample_stack_user = 8192;
	int fd = perf_open(&a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
	CHECK(fd >= 0, "REGS_USER(0xffff)+STACK_USER(8192) event opens (errno=%d)", fd < 0 ? errno : 0);
	if (fd < 0)
		return;
	struct rb r;
	if (map_rb(fd, &r, 64)) {
		CHECK(0, "mmap ring buffer (errno=%d)", errno);
		close(fd);
		return;
	}
	char probe;
	uintptr_t stack_hint = (uintptr_t)&probe;
	ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
	for (int i = 0; i < 200; i++)
		spin_mid(20000);
	ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);

	uint64_t head = r.meta->data_head;
	__sync_synchronize();
	uint64_t off = r.meta->data_tail;
	int samples = 0, abi_ok = 0, pc_ok = 0, sp_ok = 0, stack_full = 0, stack_match = 0, lr_ok = 0;
	uintptr_t fn = (uintptr_t)&spin_leaf;
	uintptr_t text_lo = fn > 0x100000 ? fn - 0x100000 : 0, text_hi = fn + 0x100000;
	while (off < head) {
		struct perf_event_header h;
		rb_copy(&r, off, &h, sizeof(h));
		if (h.size == 0)
			break;
		dbg_stage = 1;
		if (h.type == PERF_RECORD_SAMPLE) {
			dbg_sample = samples;
			char *buf = malloc(h.size);
			rb_copy(&r, off, buf, h.size);
			char *p = buf + sizeof(h);
			uint64_t ip = *(uint64_t *)p; p += 8;
			p += 8; /* time */
			uint64_t abi = *(uint64_t *)p; p += 8;
			uint64_t regs[16] = {0};
			if (abi) {
				memcpy(regs, p, sizeof(regs));
				p += sizeof(regs);
			}
			uint64_t ssize = *(uint64_t *)p; p += 8;
			char *sdata = p;
			p += ssize;
			uint64_t dyn = ssize ? *(uint64_t *)p : 0;
			samples++;
			if (abi == PERF_SAMPLE_REGS_ABI_32)
				abi_ok++;
			if (regs[15] == ip && ip >= text_lo && ip < text_hi)
				pc_ok++;
			if (regs[13] > stack_hint - 65536 && regs[13] <= stack_hint + 4096)
				sp_ok++;
			if (regs[14] >= text_lo && regs[14] < text_hi)
				lr_ok++;
			if (ssize == 8192 && dyn > 0)
				stack_full++;
			/* the dumped stack must be the live stack at sp: compare its first word with memory now
			 * (spin_mid's frame is gone, but the caller frames above stay; check a word near the top) */
			if (samples == 1)
				printf("     first sample: ip=%#llx abi=%llu sp=%#llx lr=%#llx pc=%#llx fp=%#llx size=%llu dyn=%llu (stack var at %#lx)\n",
				       (unsigned long long)ip, (unsigned long long)abi, (unsigned long long)regs[13],
				       (unsigned long long)regs[14], (unsigned long long)regs[15], (unsigned long long)regs[11],
				       (unsigned long long)ssize, (unsigned long long)dyn, (unsigned long)stack_hint);
			if (ssize == 8192 && dyn >= 256 && regs[13] > stack_hint - 65536 && regs[13] <= stack_hint + 4096) {
				uint32_t w;
				memcpy(&w, sdata + dyn - 4, 4);
				dbg_stage = 2;
				uint32_t live = *(volatile uint32_t *)(uintptr_t)(regs[13] + dyn - 4);
				dbg_stage = 3;
				if (w == live)
					stack_match++;
			}
			free(buf);
		}
		off += h.size;
	}
	r.meta->data_tail = head;
	printf("     samples=%d abi32=%d pc=ip=%d sp_in_stack=%d lr_in_text=%d stack_dumped=%d stack_matches_live=%d\n",
	       samples, abi_ok, pc_ok, sp_ok, lr_ok, stack_full, stack_match);
	CHECK(samples >= 20, "got samples (%d)", samples);
	CHECK(abi_ok == samples, "every sample has PERF_SAMPLE_REGS_ABI_32");
	CHECK(pc_ok * 10 >= samples * 9, "PC register equals sample IP and lies in our text (%d/%d)", pc_ok, samples);
	CHECK(sp_ok == samples, "SP register lies on our stack (%d/%d)", sp_ok, samples);
	CHECK(lr_ok * 10 >= samples * 9, "LR register lies in our text (%d/%d)", lr_ok, samples);
	CHECK(stack_full == samples, "8192-byte user stack dumped with nonzero dynamic size (%d/%d)", stack_full, samples);
	CHECK(stack_match * 10 >= samples * 9, "dumped stack top matches live stack memory (%d/%d)", stack_match, samples);
	close(fd);

	/* reserved register bits must be rejected */
	base_attr(&a);
	a.sample_type = PERF_SAMPLE_REGS_USER;
	a.sample_regs_user = 1ull << 16;
	fd = perf_open(&a, 0, -1, -1, 0);
	CHECK(fd < 0 && errno == EINVAL, "sample_regs_user bit 16 rejected (errno=%d)", errno);
	if (fd >= 0)
		close(fd);
	/* unaligned stack size rejected */
	base_attr(&a);
	a.sample_type = PERF_SAMPLE_STACK_USER;
	a.sample_stack_user = 100;
	fd = perf_open(&a, 0, -1, -1, 0);
	CHECK(fd < 0 && errno == EINVAL, "unaligned sample_stack_user rejected (errno=%d)", errno);
	if (fd >= 0)
		close(fd);
}

/* attr layout of the 4.1 uapi: use_clockid is bit 25 of the flags word, clockid at offset 92 */
static void set_clockid(struct perf_event_attr *a, int clk)
{
	uint64_t *flags = (uint64_t *)((char *)a + 40);
	*flags |= 1ull << 25;
	*(int32_t *)((char *)a + 92) = clk;
}

static int clock_sample_test(int clk, const char *name)
{
	struct perf_event_attr a;
	base_attr(&a);
	a.sample_type = PERF_SAMPLE_TIME;
	set_clockid(&a, clk);
	int fd = perf_open(&a, 0, -1, -1, 0);
	CHECK(fd >= 0, "use_clockid %s accepted (errno=%d)", name, fd < 0 ? errno : 0);
	if (fd < 0)
		return -1;
	struct rb r;
	map_rb(fd, &r, 16);
	uint64_t t0 = now_ns(clk);
	ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
	for (int i = 0; i < 200; i++)
		spin_mid(20000);
	ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
	uint64_t t1 = now_ns(clk);
	uint64_t head = r.meta->data_head;
	__sync_synchronize();
	uint64_t off = 0, prev = 0;
	int n = 0, inwin = 0, mono = 1;
	while (off < head) {
		struct perf_event_header h;
		rb_copy(&r, off, &h, sizeof(h));
		if (!h.size)
			break;
		if (h.type == PERF_RECORD_SAMPLE) {
			uint64_t t;
			rb_copy(&r, off + sizeof(h), &t, 8);
			n++;
			if (t >= t0 && t <= t1)
				inwin++;
			if (t < prev)
				mono = 0;
			prev = t;
		}
		off += h.size;
	}
	CHECK(n > 5 && inwin == n && mono, "%s sample times inside [clock_gettime before, after] and increasing (%d/%d, window %.1f ms)",
	      name, inwin, n, (t1 - t0) / 1e6);
	munmap(r.meta, 17 * sysconf(_SC_PAGESIZE));
	return fd;
}

static void test_clockid(void)
{
	int fm = clock_sample_test(CLOCK_MONOTONIC, "CLOCK_MONOTONIC");
	int fr = clock_sample_test(CLOCK_MONOTONIC_RAW, "CLOCK_MONOTONIC_RAW");
	int fb = clock_sample_test(CLOCK_BOOTTIME, "CLOCK_BOOTTIME");

	struct perf_event_attr a;
	int clks[] = { CLOCK_REALTIME, CLOCK_PROCESS_CPUTIME_ID, 11 /* TAI */, 1234 };
	const char *names[] = { "CLOCK_REALTIME", "CLOCK_PROCESS_CPUTIME_ID", "CLOCK_TAI", "1234" };
	for (int i = 0; i < 4; i++) {
		base_attr(&a);
		set_clockid(&a, clks[i]);
		int fd = perf_open(&a, 0, -1, -1, 0);
		CHECK(fd < 0 && errno == EINVAL, "use_clockid %s rejected (errno=%d)", names[i], errno);
		if (fd >= 0)
			close(fd);
	}
	/* clockid without use_clockid is ignored (old binaries left garbage in __reserved_2) */
	base_attr(&a);
	*(int32_t *)((char *)&a + 92) = 1234;
	int fd = perf_open(&a, 0, -1, -1, 0);
	CHECK(fd >= 0, "clockid without use_clockid ignored (errno=%d)", fd < 0 ? errno : 0);
	if (fd >= 0)
		close(fd);
	/* group: a boottime member under a monotonic leader is refused, a monotonic one accepted */
	if (fm >= 0) {
		base_attr(&a);
		set_clockid(&a, CLOCK_BOOTTIME);
		fd = perf_open(&a, 0, -1, fm, 0);
		CHECK(fd < 0 && errno == EINVAL, "group member with other clock rejected (errno=%d)", errno);
		if (fd >= 0)
			close(fd);
		base_attr(&a);
		set_clockid(&a, CLOCK_MONOTONIC);
		fd = perf_open(&a, 0, -1, fm, 0);
		CHECK(fd >= 0, "group member with same clock accepted (errno=%d)", fd < 0 ? errno : 0);
		if (fd >= 0)
			close(fd);
		/* output redirection across clocks refused */
		if (fb >= 0) {
			int r = ioctl(fb, PERF_EVENT_IOC_SET_OUTPUT, fm);
			CHECK(r < 0 && errno == EINVAL, "SET_OUTPUT across clocks rejected (errno=%d)", errno);
		}
	}
	/* mmap2 / comm_exec stay unsupported */
	base_attr(&a);
	*(uint64_t *)((char *)&a + 40) |= 1ull << 23;
	fd = perf_open(&a, 0, -1, -1, 0);
	CHECK(fd < 0 && errno == EINVAL, "mmap2 still rejected (errno=%d)", errno);
	if (fd >= 0)
		close(fd);
	if (fm >= 0) close(fm);
	if (fr >= 0) close(fr);
	if (fb >= 0) close(fb);
}

static const char *T = "/sys/kernel/debug/tracing/";

static int wfile(const char *name, const char *val)
{
	char p[256];
	snprintf(p, sizeof(p), "%s%s", T, name);
	int fd = open(p, O_WRONLY | O_TRUNC);
	if (fd < 0)
		return -1;
	int r = write(fd, val, strlen(val));
	close(fd);
	return r < 0 ? -1 : 0;
}

static char *rfile(const char *name)
{
	char p[256];
	snprintf(p, sizeof(p), "%s%s", T, name);
	int fd = open(p, O_RDONLY);
	if (fd < 0)
		return NULL;
	size_t cap = 1 << 20, len = 0;
	char *buf = malloc(cap + 1);
	ssize_t n;
	while ((n = read(fd, buf + len, cap - len)) > 0) {
		len += n;
		if (len == cap) {
			cap *= 2;
			buf = realloc(buf, cap + 1);
		}
	}
	buf[len] = 0;
	close(fd);
	return buf;
}

static void current_clock(char *out, size_t n)
{
	char *c = rfile("trace_clock");
	out[0] = 0;
	if (!c)
		return;
	char *b = strchr(c, '['), *e = b ? strchr(b, ']') : NULL;
	if (b && e) {
		*e = 0;
		snprintf(out, n, "%s", b + 1);
	}
	free(c);
}

static void test_trace_clock(const char *tc, clockid_t clk)
{
	if (wfile("trace_clock", tc)) {
		CHECK(0, "trace_clock %s selectable (errno=%d)", tc, errno);
		return;
	}
	char cur[32];
	current_clock(cur, sizeof(cur));
	CHECK(!strcmp(cur, tc), "trace_clock now [%s]", cur);
	wfile("trace", "");
	int mfd = open("/sys/kernel/debug/tracing/trace_marker", O_WRONLY);
	uint64_t lo[50], hi[50];
	for (int i = 0; i < 50; i++) {
		char m[64];
		lo[i] = now_ns(clk);
		int len = snprintf(m, sizeof(m), "perftest-%s-%d", tc, i);
		write(mfd, m, len);
		hi[i] = now_ns(clk);
		usleep(2000);
	}
	close(mfd);
	char *tr = rfile("trace");
	int found = 0, ok = 0;
	char key[48];
	for (int i = 0; i < 50 && tr; i++) {
		snprintf(key, sizeof(key), "perftest-%s-%d\n", tc, i);
		char *k = strstr(tr, key);
		if (!k)
			continue;
		char *ls = k;
		while (ls > tr && ls[-1] != '\n')
			ls--;
		/* "  <comm>-<pid> [cpu] flags  SSSSS.UUUUUU: tracing_mark_write: ..." */
		char *colon = strstr(ls, ": tracing_mark_write");
		if (!colon || colon > k)
			continue;
		char *ts = colon;
		while (ts > ls && ts[-1] != ' ')
			ts--;
		unsigned long long s = 0, us = 0;
		if (sscanf(ts, "%llu.%llu", &s, &us) != 2)
			continue;
		uint64_t t = s * 1000000000ull + us * 1000ull;
		found++;
		/* microsecond resolution in the text output: allow 1 us below lo */
		if (t + 1000 >= lo[i] && t <= hi[i])
			ok++;
		else if (found - ok <= 3)
			printf("     %s marker %d: trace %llu.%06llu, clock_gettime [%llu .. %llu] ns\n", tc, i, s, us,
			       (unsigned long long)lo[i], (unsigned long long)hi[i]);
	}
	free(tr);
	CHECK(found >= 45 && ok == found, "trace_clock %s timestamps match clock_gettime(%d) (%d/%d markers)", tc, clk, ok, found);
}

static void test_sched_waking(void)
{
	char *fmt = rfile("events/sched/sched_waking/format");
	CHECK(fmt && strstr(fmt, "target_cpu"), "events/sched/sched_waking exists");
	free(fmt);
	if (!fmt)
		return;
	wfile("trace", "");
	wfile("events/sched/sched_waking/enable", "1");
	wfile("events/sched/sched_wakeup/enable", "1");
	usleep(300000);
	wfile("events/sched/sched_waking/enable", "0");
	wfile("events/sched/sched_wakeup/enable", "0");
	char *tr = rfile("trace");
	int waking = 0, wakeup = 0;
	for (char *p = tr; p && (p = strstr(p, "sched_wak")); p++) {
		if (!strncmp(p, "sched_waking:", 13))
			waking++;
		else if (!strncmp(p, "sched_wakeup:", 13))
			wakeup++;
	}
	free(tr);
	CHECK(waking > 10 && wakeup > 10 && waking >= wakeup * 9 / 10,
	      "sched_waking fires with sched_wakeup over 300 ms (waking=%d wakeup=%d)", waking, wakeup);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = segv;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	printf("== perf: PERF_FLAG_FD_CLOEXEC\n");
	test_cloexec();
	printf("== perf: user regs + user stack (ARM32)\n");
	test_regs_stack();
	printf("== perf: per-event clockid\n");
	test_clockid();
	if (argc < 2 || strcmp(argv[1], "perf")) {
		char orig[32], on[8] = "";
		current_clock(orig, sizeof(orig));
		char *o = rfile("tracing_on");
		if (o) {
			snprintf(on, sizeof(on), "%c", o[0]);
			free(o);
		}
		char *avail = rfile("trace_clock");
		printf("== tracing: trace_clock = %s", avail ? avail : "?\n");
		free(avail);
		wfile("tracing_on", "1");
		test_trace_clock("boot", CLOCK_BOOTTIME);
		test_trace_clock("mono", CLOCK_MONOTONIC);
		test_trace_clock("mono_raw", CLOCK_MONOTONIC_RAW);
		printf("== tracing: sched_waking\n");
		test_sched_waking();
		wfile("trace", "");
		if (orig[0])
			wfile("trace_clock", orig);
		if (on[0])
			wfile("tracing_on", on);
		current_clock(orig, sizeof(orig));
		printf("     restored trace_clock [%s] tracing_on %s\n", orig, on);
	}
	printf("RESULT pass=%d fail=%d\n", pass, fail);
	return fail ? 1 : 0;
}
