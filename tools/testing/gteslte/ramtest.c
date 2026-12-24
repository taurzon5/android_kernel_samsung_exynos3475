/* ramtest.c - userspace RAM pattern test. usage: ramtest MB SECONDS [tag]
 * Writes patterns, verifies at once and again after a hold; reports every mismatching word with its physical address. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
static int pm = -1; static unsigned long errs; static const char *tag = "";
static unsigned long long phys(void *v) { uint64_t e = 0; if (pm < 0) return 0; if (pread(pm, &e, 8, ((uintptr_t)v / 4096) * 8) != 8 || !(e & (1ULL << 63))) return 0; return (e & ((1ULL << 55) - 1)) * 4096 + ((uintptr_t)v & 4095); }
static uint32_t rnd(uint32_t *s) { uint32_t x = *s; x ^= x << 13; x ^= x >> 17; x ^= x << 5; return *s = x; }
static uint32_t pat(int kind, size_t i, uint32_t *s) { switch (kind) { case 0: return 0; case 1: return 0xffffffff; case 2: return 0x55555555; case 3: return 0xaaaaaaaa; case 4: return (uint32_t)i * 4 ^ 0xa5a5a5a5; case 5: return rnd(s); default: return ~rnd(s); } }
static void fill(uint32_t *m, size_t n, int kind, uint32_t seed) { uint32_t s = seed; size_t i; for (i = 0; i < n; i++) m[i] = pat(kind, i, &s); }
static void check(uint32_t *m, size_t n, int kind, uint32_t seed, const char *when, int pass) {
	uint32_t s = seed; size_t i;
	for (i = 0; i < n; i++) { uint32_t e = pat(kind, i, &s), g = m[i];
		if (g != e) { uint32_t g2 = m[i]; errs++; if (errs <= 200) printf("%sERR pass %d pat %d %s: virt %p phys %llx expected %08x got %08x xor %08x reread %08x\n", tag, pass, kind, when, (void *)&m[i], phys(&m[i]), e, g, e ^ g, g2); } } }
int main(int argc, char **argv) {
	size_t mb = argc > 1 ? atoi(argv[1]) : 256; int secs = argc > 2 ? atoi(argv[2]) : 120; size_t n = mb * 1024 * 1024 / 4; time_t t0 = time(NULL); int pass = 0, kind;
	uint32_t *m = mmap(NULL, n * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (argc > 3) tag = argv[3];
	if (m == MAP_FAILED) { perror("mmap"); return 2; }
	mlock(m, n * 4); pm = open("/proc/self/pagemap", O_RDONLY); setvbuf(stdout, NULL, _IOLBF, 0);
	printf("%sramtest %zu MB for %d s, pagemap %s\n", tag, mb, secs, pm >= 0 ? "ok" : "unavailable");
	while (time(NULL) - t0 < secs) { pass++;
		for (kind = 0; kind < 7 && time(NULL) - t0 < secs; kind++) { uint32_t seed = 0x9e3779b9u * (pass * 8 + kind + 1);
			fill(m, n, kind, seed); check(m, n, kind, seed, "immediate", pass);
			if (kind == 1 || kind == 5 || kind == 6 || kind == 0) { sleep(8); check(m, n, kind, seed, "after 8s hold", pass); } }
		printf("%spass %d done, %lu errors so far, %ld s\n", tag, pass, errs, (long)(time(NULL) - t0)); }
	printf("%sRESULT: %lu errors in %d passes over %zu MB\n", tag, errs, pass, mb); return errs != 0; }
