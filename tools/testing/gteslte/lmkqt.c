/*
 * lmkqt: lowmemorykiller events and ext4 quota tests.
 *   lmkqt events            read /proc/lowmemorykiller like lmkd does (poll + pread at 0), print events, 30 s
 *   lmkqt hog <MB> <secs>   allocate and touch <MB> MiB in 8 MiB steps (to make the in-kernel LMK kill cached apps),
 *                           hold for <secs>, then exit
 *   lmkqt quota <blockdev> <dir> <uid>
 *                           installd-style quotactl(Q_GETQUOTA, USRQUOTA) on <blockdev> for <uid>, write 4 MiB as
 *                           <uid> into <dir>, query again, expect +4 MiB in dqb_curspace; also GRPQUOTA
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/quota.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) { printf("PASS "); } else { printf("FAIL "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static int do_events(void)
{
	int fd = open("/proc/lowmemorykiller", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	time_t end = time(NULL) + 30;
	int n = 0;

	CHECK(fd >= 0, "open /proc/lowmemorykiller (%s)", fd < 0 ? strerror(errno) : "ok");
	if (fd < 0)
		return 1;
	while (time(NULL) < end) {
		struct pollfd p = { .fd = fd, .events = POLLIN };
		int r = poll(&p, 1, 1000);

		if (r <= 0)
			continue;
		for (;;) {
			char buf[256];
			ssize_t len = pread(fd, buf, sizeof(buf) - 1, 0);

			if (len <= 0)
				break;
			buf[len] = 0;
			printf("event: %s", buf);
			n++;
		}
	}
	printf("info: %d events\n", n);
	return 0;
}

static char *volatile hog_chunks[1024];	/* escape the buffers so the stores are not optimised away */

static int do_hog(long mb, int secs)
{
	long i;
	unsigned long sum = 0;

	for (i = 0; i < mb; i += 8) {
		char *p = malloc(8 << 20);
		long j;

		if (!p) {
			printf("malloc failed at %ld MiB\n", i);
			break;
		}
		hog_chunks[(i / 8) & 1023] = p;
		/* incompressible content, or zswap absorbs it and the LMK never fires */
		{
			uint32_t *w = (uint32_t *)p;
			static uint32_t x = 2463534242u;

			for (j = 0; j < (8 << 20) / 4; j++) {
				x ^= x << 13;
				x ^= x >> 17;
				x ^= x << 5;
				w[j] = x;
			}
		}
		if (i % 64 == 0) {
			printf("hog %ld MiB\n", i);
			fflush(stdout);
		}
		usleep(150000);
	}
	printf("holding %ld MiB for %d s\n", i, secs);
	fflush(stdout);
	sleep(secs);
	for (i = 0; i < 1024; i++)
		if (hog_chunks[i])
			sum += (unsigned char)hog_chunks[i][4095];
	printf("sum %lu\n", sum);
	return 0;
}

static long long space(const char *dev, int type, int id)
{
	struct dqblk dq;

	memset(&dq, 0, sizeof(dq));
	if (quotactl(QCMD(Q_GETQUOTA, type), dev, id, (char *)&dq) != 0) {
		printf("quotactl(%s, %d): %s\n", type == USRQUOTA ? "usr" : "grp", id, strerror(errno));
		return -1;
	}
	return (long long)dq.dqb_curspace;
}

static int do_quota(const char *dev, const char *dir, int uid)
{
	char path[256];
	long long u0, u1, g0, g1;
	static char buf[1 << 20];
	int fd, i;

	u0 = space(dev, USRQUOTA, uid);
	g0 = space(dev, GRPQUOTA, uid);
	CHECK(u0 >= 0 && g0 >= 0, "installd IsQuotaSupported: Q_GETQUOTA usr %lld grp %lld for %d", u0, g0, uid);
	if (u0 < 0 || g0 < 0)
		return 1;
	snprintf(path, sizeof(path), "%s/qt-%d.bin", dir, uid);
	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	if (fd < 0 || fchown(fd, uid, uid) != 0) {
		printf("FAIL create %s: %s\n", path, strerror(errno));
		return 1;
	}
	memset(buf, 0x5a, sizeof(buf));
	for (i = 0; i < 4; i++)
		if (write(fd, buf, sizeof(buf)) != sizeof(buf))
			printf("short write\n");
	fsync(fd);
	close(fd);
	u1 = space(dev, USRQUOTA, uid);
	g1 = space(dev, GRPQUOTA, uid);
	/* data + the file's metadata blocks (extent index) are charged to the owner */
	CHECK(u1 - u0 >= 4 << 20 && u1 - u0 <= (4 << 20) + 65536,
	      "usr quota grew by %lld (expect 4 MiB + metadata)", u1 - u0);
	CHECK(g1 - g0 >= 4 << 20 && g1 - g0 <= (4 << 20) + 65536,
	      "grp quota grew by %lld (expect 4 MiB + metadata)", g1 - g0);
	unlink(path);
	sync();
	u1 = space(dev, USRQUOTA, uid);
	CHECK(u1 == u0, "usr quota back to %lld after unlink (got %lld)", u0, u1);
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 2 && !strcmp(argv[1], "events"))
		do_events();
	else if (argc >= 4 && !strcmp(argv[1], "hog"))
		do_hog(atol(argv[2]), atoi(argv[3]));
	else if (argc >= 5 && !strcmp(argv[1], "quota"))
		do_quota(argv[2], argv[3], atoi(argv[4]));
	else {
		fprintf(stderr, "usage: lmkqt events | hog <MB> <secs> | quota <dev> <dir> <uid>\n");
		return 2;
	}
	printf("fails %d\n", fails);
	return fails != 0;
}
