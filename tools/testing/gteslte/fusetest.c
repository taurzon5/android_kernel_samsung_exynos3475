/*
 * fusetest: FUSE passthrough test for the SM-T377W kernel (Android ABI: FUSE_PASSTHROUGH init flag,
 * FUSE_DEV_IOC_PASSTHROUGH_OPEN = _IOW(229, 126, u32), fuse_open_out.passthrough_fh).
 *
 * A minimal FUSE daemon (raw /dev/fuse protocol, one thread) serves a flat directory whose entries
 * map to lower files; the main thread is the client. Modes: plain FUSE, passthrough, passthrough +
 * writeback cache (what A12 MediaProvider asks for).
 *
 * usage: fusetest <big file on ext4> <same file via sdcardfs> <ext4 scratch file> <sdcardfs scratch file>
 * Mounts on /mnt/fusetest (tmpfs). Run as root. Scratch files are created/overwritten (1 MiB).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/sysmacros.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* ---- protocol (3.10 kernel = 7.23 + Android passthrough) ---- */
enum {
	FUSE_LOOKUP = 1, FUSE_FORGET = 2, FUSE_GETATTR = 3, FUSE_SETATTR = 4, FUSE_OPEN = 14,
	FUSE_READ = 15, FUSE_WRITE = 16, FUSE_STATFS = 17, FUSE_RELEASE = 18, FUSE_FSYNC = 20,
	FUSE_FLUSH = 25, FUSE_INIT = 26, FUSE_INTERRUPT = 36, FUSE_DESTROY = 38,
	FUSE_BATCH_FORGET = 42,
};
#define FUSE_ASYNC_READ (1u << 0)
#define FUSE_BIG_WRITES (1u << 5)
#define FUSE_WRITEBACK_CACHE (1u << 16)
#define FUSE_PASSTHROUGH (1u << 31)
#define FATTR_SIZE (1 << 3)
#define FUSE_DEV_IOC_PASSTHROUGH_OPEN _IOW(229, 126, uint32_t)

struct fuse_in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid, padding; };
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_attr {
	uint64_t ino, size, blocks, atime, mtime, ctime;
	uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, padding;
};
struct fuse_entry_out {
	uint64_t nodeid, generation, entry_valid, attr_valid;
	uint32_t entry_valid_nsec, attr_valid_nsec;
	struct fuse_attr attr;
};
struct fuse_attr_out { uint64_t attr_valid; uint32_t attr_valid_nsec, dummy; struct fuse_attr attr; };
struct fuse_setattr_in {
	uint32_t valid, padding;
	uint64_t fh, size, lock_owner, atime, mtime, ctime;
	uint32_t atimensec, mtimensec, ctimensec, mode, unused4, uid, gid, unused5;
};
struct fuse_open_in { uint32_t flags, unused; };
struct fuse_open_out { uint64_t fh; uint32_t open_flags, passthrough_fh; };
struct fuse_release_in { uint64_t fh; uint32_t flags, release_flags; uint64_t lock_owner; };
struct fuse_rw_in { uint64_t fh, offset; uint32_t size, rw_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_out { uint32_t size, padding; };
struct fuse_init_in { uint32_t major, minor, max_readahead, flags; };
struct fuse_init_out {
	uint32_t major, minor, max_readahead, flags;
	uint16_t max_background, congestion_threshold;
	uint32_t max_write, time_gran, unused[9];
};
struct fuse_kstatfs { uint64_t blocks, bfree, bavail, files, ffree; uint32_t bsize, namelen, frsize, padding, spare[6]; };

#define MNT "/mnt/fusetest"
#define BUFSZ (132 * 1024 + 4096)
#define NFILES 4

static const char *names[NFILES] = { "big", "sbig", "w", "sw" };
static const char *lower_path[NFILES];
static int fuse_fd = -1;
static int mode;		/* 0 plain, 1 passthrough, 2 passthrough + writeback cache */
static volatile int n_read, n_write, n_open, n_pt_ok, n_pt_fail;
static uint32_t negotiated;
static int passes, fails;
static char abort_path[64];

/* watchdog: a hung request would deadlock this self-served mount; abort only our connection */
static void on_alarm(int sig)
{
	static const char msg[] = "WATCHDOG: aborting the test FUSE connection\n";
	int fd = open(abort_path, O_WRONLY);

	(void)sig;
	if (write(2, msg, sizeof(msg) - 1) < 0)
		fails++;
	if (fd >= 0) {
		if (write(fd, "1", 1) < 0)
			fails++;
		close(fd);
	}
	fails++;
}

static void check(int ok, const char *fmt, ...)
{
	va_list ap;

	printf("%s ", ok ? "PASS" : "FAIL");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	if (ok)
		passes++;
	else
		fails++;
}

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static double cpu_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void drop_caches(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	sync();
	if (fd >= 0) {
		if (write(fd, "3", 1) != 1)
			perror("drop_caches");
		close(fd);
	}
}

/* err: 0 or a negative errno */
static void reply(uint64_t unique, int err, const void *data, size_t len)
{
	struct fuse_out_header oh = { sizeof(oh) + (err ? 0 : len), err, unique };
	struct iovec iov[2] = { { &oh, sizeof(oh) }, { (void *)data, err ? 0 : len } };

	if (writev(fuse_fd, iov, 2) < 0 && errno != ENOENT)
		perror("fuse reply");
}

static void fill_attr(struct fuse_attr *a, uint64_t ino, const struct stat *st)
{
	memset(a, 0, sizeof(*a));
	a->ino = ino;
	a->size = st->st_size;
	a->blocks = st->st_blocks;
	a->atime = st->st_atime;
	a->mtime = st->st_mtime;
	a->ctime = st->st_ctime;
	a->mode = st->st_mode;
	a->nlink = 1;
	a->blksize = 4096;
}

static int stat_node(uint64_t nodeid, struct fuse_attr *a)
{
	struct stat st;

	if (nodeid == 1) {
		memset(&st, 0, sizeof(st));
		st.st_mode = S_IFDIR | 0755;
		fill_attr(a, 1, &st);
		a->nlink = 2;
		return 0;
	}
	if (nodeid < 2 || nodeid >= 2 + NFILES)
		return -ENOENT;
	if (stat(lower_path[nodeid - 2], &st))
		return -errno;
	fill_attr(a, nodeid, &st);
	return 0;
}

static void *daemon_main(void *arg)
{
	static char buf[BUFSZ];

	for (;;) {
		ssize_t n = read(fuse_fd, buf, sizeof(buf));
		struct fuse_in_header *ih = (void *)buf;
		void *in = buf + sizeof(*ih);

		if (n < 0) {
			if (errno == EINTR || errno == ENOENT || errno == EAGAIN)
				continue;
			break;	/* ENODEV after umount */
		}
		if (n < (ssize_t)sizeof(*ih))
			continue;
		switch (ih->opcode) {
		case FUSE_INIT: {
			struct fuse_init_in *ii = in;
			struct fuse_init_out io;
			uint32_t want = FUSE_ASYNC_READ | FUSE_BIG_WRITES;

			if (mode >= 1)
				want |= FUSE_PASSTHROUGH;
			if (mode == 2)
				want |= FUSE_WRITEBACK_CACHE;
			memset(&io, 0, sizeof(io));
			io.major = 7;
			io.minor = 23;
			io.max_readahead = ii->max_readahead;
			io.flags = ii->flags & want;
			negotiated = io.flags;
			io.max_background = 16;
			io.congestion_threshold = 12;
			io.max_write = 128 * 1024;
			io.time_gran = 1;
			reply(ih->unique, 0, &io, sizeof(io));
			break;
		}
		case FUSE_LOOKUP: {
			struct fuse_entry_out eo;
			int i, err = -ENOENT;

			memset(&eo, 0, sizeof(eo));
			for (i = 0; i < NFILES; i++)
				if (ih->nodeid == 1 && !strcmp(in, names[i])) {
					err = stat_node(2 + i, &eo.attr);
					eo.nodeid = 2 + i;
					eo.generation = 1;
					eo.entry_valid = eo.attr_valid = 60;
					break;
				}
			reply(ih->unique, err, &eo, sizeof(eo));
			break;
		}
		case FUSE_GETATTR: {
			struct fuse_attr_out ao;
			int err;

			memset(&ao, 0, sizeof(ao));
			err = stat_node(ih->nodeid, &ao.attr);
			ao.attr_valid = 60;
			reply(ih->unique, err, &ao, sizeof(ao));
			break;
		}
		case FUSE_SETATTR: {
			struct fuse_setattr_in *si = in;
			struct fuse_attr_out ao;
			int err = 0;

			if (ih->nodeid < 2 || ih->nodeid >= 2 + NFILES) {
				reply(ih->unique, -EPERM, NULL, 0);
				break;
			}
			if ((si->valid & FATTR_SIZE) && truncate(lower_path[ih->nodeid - 2], si->size))
				err = -errno;
			memset(&ao, 0, sizeof(ao));
			if (!err)
				err = stat_node(ih->nodeid, &ao.attr);
			ao.attr_valid = 60;
			reply(ih->unique, err, &ao, sizeof(ao));
			break;
		}
		case FUSE_OPEN: {
			struct fuse_open_in *oi = in;
			struct fuse_open_out oo;
			int fd;

			n_open++;
			if (ih->nodeid < 2 || ih->nodeid >= 2 + NFILES) {
				reply(ih->unique, -EISDIR, NULL, 0);
				break;
			}
			/*
			 * "sw" is opened without O_APPEND so the kernel's own append handling for
			 * passthrough is tested; "w" keeps the app's flags (as MediaProvider does).
			 */
			fd = open(lower_path[ih->nodeid - 2], oi->flags & ~(O_CREAT | O_EXCL | O_TRUNC |
					(ih->nodeid == 2 + 3 ? O_APPEND : 0)));
			if (fd < 0) {
				reply(ih->unique, -errno, NULL, 0);
				break;
			}
			memset(&oo, 0, sizeof(oo));
			oo.fh = fd;
			if (mode >= 1) {
				uint32_t lfd = fd;
				int id = ioctl(fuse_fd, FUSE_DEV_IOC_PASSTHROUGH_OPEN, &lfd);

				if (id > 0) {
					oo.passthrough_fh = id;
					n_pt_ok++;
				} else {
					n_pt_fail++;
				}
			}
			reply(ih->unique, 0, &oo, sizeof(oo));
			break;
		}
		case FUSE_READ: {
			struct fuse_rw_in *ri = in;
			static char data[128 * 1024];
			size_t sz = ri->size > sizeof(data) ? sizeof(data) : ri->size;
			ssize_t r;

			n_read++;
			r = pread(ri->fh, data, sz, ri->offset);
			reply(ih->unique, r < 0 ? -errno : 0, data, r < 0 ? 0 : r);
			break;
		}
		case FUSE_WRITE: {
			struct fuse_rw_in *wi = in;
			struct fuse_write_out wo = { 0, 0 };
			ssize_t r;

			n_write++;
			r = pwrite(wi->fh, (char *)(wi + 1), wi->size, wi->offset);
			wo.size = r < 0 ? 0 : r;
			reply(ih->unique, r < 0 ? -errno : 0, &wo, sizeof(wo));
			break;
		}
		case FUSE_RELEASE: {
			struct fuse_release_in *rel = in;

			close(rel->fh);
			reply(ih->unique, 0, NULL, 0);
			break;
		}
		case FUSE_FSYNC: {
			struct fuse_release_in *fi = in;	/* fh first */

			reply(ih->unique, fsync(fi->fh) ? -errno : 0, NULL, 0);
			break;
		}
		case FUSE_FLUSH:
		case FUSE_DESTROY:
			reply(ih->unique, 0, NULL, 0);
			break;
		case FUSE_STATFS: {
			struct fuse_kstatfs sf;

			memset(&sf, 0, sizeof(sf));
			sf.bsize = sf.frsize = 4096;
			sf.namelen = 255;
			reply(ih->unique, 0, &sf, sizeof(sf));
			break;
		}
		case FUSE_FORGET:
		case FUSE_BATCH_FORGET:
		case FUSE_INTERRUPT:
			break;
		default:
			reply(ih->unique, -ENOSYS, NULL, 0);
		}
	}
	return NULL;
}

static int do_mount(int m, pthread_t *th)
{
	char opts[128];

	mode = m;
	n_read = n_write = n_open = n_pt_ok = n_pt_fail = 0;
	negotiated = 0;
	fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
	if (fuse_fd < 0) {
		perror("/dev/fuse");
		return -1;
	}
	snprintf(opts, sizeof(opts), "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other", fuse_fd);
	mkdir(MNT, 0755);
	if (mount("fusetest", MNT, "fuse", MS_NOSUID | MS_NODEV, opts)) {
		perror("mount fuse");
		close(fuse_fd);
		return -1;
	}
	pthread_create(th, NULL, daemon_main, NULL);
	{
		struct stat st;

		/* fusectl names connections by the anonymous device number (major 0) */
		if (!stat(MNT, &st) && !major(st.st_dev))
			snprintf(abort_path, sizeof(abort_path), "/sys/fs/fuse/connections/%u/abort",
				 minor(st.st_dev));
	}
	signal(SIGALRM, on_alarm);
	alarm(180);
	return 0;
}

static void do_umount(pthread_t th)
{
	if (umount2(MNT, MNT_DETACH))
		perror("umount");
	pthread_join(th, NULL);
	alarm(0);
	close(fuse_fd);
	fuse_fd = -1;
}

static char *mpath(const char *name)
{
	static char p[4][64];
	static int i;

	i = (i + 1) & 3;
	snprintf(p[i], sizeof(p[i]), MNT "/%s", name);
	return p[i];
}

/* read a whole file with 128 KiB reads; returns bytes, sets secs and cpu */
static long long timed_read(const char *path, double *secs, double *cpu)
{
	static char b[128 * 1024];
	long long tot = 0;
	double t0, c0;
	ssize_t r;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -errno;
	t0 = now();
	c0 = cpu_now();
	while ((r = read(fd, b, sizeof(b))) > 0)
		tot += r;
	*secs = now() - t0;
	*cpu = cpu_now() - c0;
	close(fd);
	return r < 0 ? -errno : tot;
}

/* compare a FUSE file with its lower file using read(), pread() at odd offsets, mmap and splice */
static void compare_paths(const char *fpath, const char *lpath, const char *tag)
{
	static char a[200000], b[200000];
	int ff = open(fpath, O_RDONLY), lf = open(lpath, O_RDONLY);
	long long size, off, bad = -1, tot = 0;
	struct stat st;
	ssize_t ra, rb;
	int i, p[2];

	if (ff < 0 || lf < 0 || fstat(lf, &st)) {
		check(0, "%s: open %s / %s (%s)", tag, fpath, lpath, strerror(errno));
		goto out;
	}
	size = st.st_size;
	while ((ra = read(ff, a, 131072)) > 0) {
		rb = read(lf, b, ra);
		if (rb != ra || memcmp(a, b, ra)) {
			bad = tot;
			break;
		}
		tot += ra;
	}
	check(bad < 0 && tot == size, "%s: read() of %lld bytes matches the lower file", tag, size);

	srand(42);
	bad = -1;
	for (i = 0; i < 300; i++) {
		size_t len = 1 + rand() % 199999;

		off = ((long long)rand() * 7919) % size;
		ra = pread(ff, a, len, off);
		rb = pread(lf, b, len, off);
		if (ra != rb || ra < 0 || memcmp(a, b, ra)) {
			bad = off;
			break;
		}
	}
	check(bad < 0, "%s: 300 pread()s at odd offsets/lengths match", tag);

	{
		size_t mlen = size > (64 << 20) ? (64 << 20) : size;
		char *ma = mmap(NULL, mlen, PROT_READ, MAP_SHARED, ff, 0);
		char *mb = mmap(NULL, mlen, PROT_READ, MAP_SHARED, lf, 0);

		check(ma != MAP_FAILED && mb != MAP_FAILED && !memcmp(ma, mb, mlen),
		      "%s: mmap(MAP_SHARED) of %zu bytes matches", tag, mlen);
		if (ma != MAP_FAILED)
			munmap(ma, mlen);
		if (mb != MAP_FAILED)
			munmap(mb, mlen);
	}

	if (!pipe(p)) {
		/* unaligned offset: a 16-buffer pipe may take less than 64 KiB, compare what came */
		loff_t so = size / 3;
		ssize_t s = splice(ff, &so, p[1], NULL, 65536, 0);
		ssize_t got = s > 0 ? read(p[0], a, s) : -1;

		rb = s > 0 ? pread(lf, b, s, size / 3) : -1;
		check(s > 60000 && got == s && rb == s && !memcmp(a, b, s) && so == size / 3 + s,
		      "%s: splice() at offset %lld: %zd bytes match", tag, size / 3, s);
		close(p[0]);
		close(p[1]);
	}
out:
	if (ff >= 0)
		close(ff);
	if (lf >= 0)
		close(lf);
}

static int make_scratch(const char *path)
{
	static char b[1 << 20];
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0660), i;

	if (fd < 0)
		return -1;
	for (i = 0; i < (int)sizeof(b); i++)
		b[i] = (char)(i * 31 + 7);
	if (write(fd, b, sizeof(b)) != (ssize_t)sizeof(b)) {
		close(fd);
		return -1;
	}
	fsync(fd);
	close(fd);
	return 0;
}

static int lower_has(const char *lpath, off_t off, const char *s, size_t len)
{
	char b[256];
	int fd = open(lpath, O_RDONLY);
	ssize_t r;

	if (fd < 0)
		return 0;
	r = pread(fd, b, len, off);
	close(fd);
	return r == (ssize_t)len && !memcmp(b, s, len);
}

static void write_tests(const char *name, const char *lpath, const char *tag)
{
	const char *msg = "passthrough-write-0123456789";
	size_t ml = strlen(msg);
	struct stat st;
	int fd, w0 = n_write;
	char *m;

	if (make_scratch(lpath)) {
		check(0, "%s: create scratch %s (%s)", tag, lpath, strerror(errno));
		return;
	}
	fd = open(mpath(name), O_RDWR);
	check(fd >= 0, "%s: open O_RDWR via FUSE", tag);
	if (fd < 0)
		return;
	check(pwrite(fd, msg, ml, 4097) == (ssize_t)ml && lower_has(lpath, 4097, msg, ml),
	      "%s: pwrite() at 4097 lands in the lower file", tag);
	check(pwrite(fd, msg, ml, (1 << 20) + 100) == (ssize_t)ml && !fstat(fd, &st) &&
	      st.st_size == (1 << 20) + 100 + (off_t)ml && lower_has(lpath, (1 << 20) + 100, msg, ml),
	      "%s: extending pwrite(): FUSE size %lld = lower size", tag, (long long)st.st_size);
	{
		char rb[64];

		check(pread(fd, rb, ml, 4097) == (ssize_t)ml && !memcmp(rb, msg, ml),
		      "%s: read-back through FUSE sees the write", tag);
	}
	m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m != MAP_FAILED) {
		memcpy(m + 8192, msg, ml);
		msync(m, 1 << 20, MS_SYNC);
		munmap(m, 1 << 20);
	}
	check(m != MAP_FAILED && lower_has(lpath, 8192, msg, ml),
	      "%s: shared writable mmap writes the lower file", tag);
	check(!fsync(fd), "%s: fsync()", tag);
	close(fd);

	fd = open(mpath(name), O_WRONLY | O_APPEND);
	if (fd >= 0) {
		struct stat l;

		stat(lpath, &l);
		check(write(fd, "APPEND", 6) == 6 && lower_has(lpath, l.st_size, "APPEND", 6),
		      "%s: O_APPEND write goes to the lower EOF (%lld)", tag, (long long)l.st_size);
		close(fd);
	} else {
		check(0, "%s: open O_APPEND (%s)", tag, strerror(errno));
	}
	fd = open(mpath(name), O_WRONLY | O_SYNC);
	if (fd >= 0) {
		check(pwrite(fd, msg, ml, 12345) == (ssize_t)ml && lower_has(lpath, 12345, msg, ml),
		      "%s: O_SYNC pwrite()", tag);
		close(fd);
	}
	if (mode >= 1)
		check(n_write == w0, "%s: daemon saw no FUSE_WRITE (%d)", tag, n_write - w0);
	else
		check(n_write > w0, "%s: plain FUSE: daemon handled %d FUSE_WRITEs", tag, n_write - w0);
}

int main(int argc, char **argv)
{
	double lsec, lcpu;
	long long lsize;
	pthread_t th;
	int m;

	if (argc != 5) {
		fprintf(stderr, "usage: %s <big ext4 file> <same via sdcardfs> <ext4 scratch> <sdcardfs scratch>\n",
			argv[0]);
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (m = 0; m < NFILES; m++)
		lower_path[m] = argv[1 + m];

	drop_caches();
	lsize = timed_read(lower_path[0], &lsec, &lcpu);
	printf("info: direct ext4 cold read: %lld bytes %.0f MB/s cpu %.2f s\n", lsize,
	       lsize / lsec / 1e6, lcpu);

	if (getenv("FUSETEST_BENCH")) {
		/* alternate cold reads: direct ext4 vs passthrough, to see the steady-state gap */
		double s, c;
		long long r;
		int i;

		if (do_mount(1, &th))
			return 1;
		timed_read(mpath("big"), &s, &c);
		for (i = 0; i < 4; i++) {
			drop_caches();
			r = timed_read(lower_path[0], &s, &c);
			printf("bench %d direct      %.0f MB/s cpu %.2f s\n", i, r / s / 1e6, c);
			drop_caches();
			r = timed_read(mpath("big"), &s, &c);
			printf("bench %d passthrough %.0f MB/s cpu %.2f s\n", i, r / s / 1e6, c);
		}
		do_umount(th);
		return 0;
	}

	for (m = 0; m < 3; m++) {
		static const char *mn[] = { "plain", "passthrough", "passthrough+wbcache" };
		double s, c;
		long long r;
		int r0;

		printf("== mode %s\n", mn[m]);
		if (do_mount(m, &th)) {
			check(0, "mount %s", mn[m]);
			continue;
		}
		r = timed_read(mpath("big"), &s, &c);	/* first access also runs INIT */
		check(m == 0 ? !(negotiated & FUSE_PASSTHROUGH) : !!(negotiated & FUSE_PASSTHROUGH),
		      "INIT flags 0x%x (passthrough %s)", negotiated, m ? "negotiated" : "off");
		drop_caches();
		r0 = n_read;
		r = timed_read(mpath("big"), &s, &c);
		printf("info: %s cold read via FUSE: %lld bytes %.0f MB/s cpu %.2f s, daemon READs %d\n",
		       mn[m], r, r / s / 1e6, c, n_read - r0);
		check(r == lsize, "%s: read size %lld", mn[m], r);
		if (m >= 1) {
			check(n_pt_ok > 0 && n_pt_fail == 0, "%s: passthrough ioctl ok %d fail %d",
			      mn[m], n_pt_ok, n_pt_fail);
			check(n_read == r0, "%s: daemon saw no FUSE_READ", mn[m]);
		}
		compare_paths(mpath("big"), lower_path[0], "ext4 lower");
		compare_paths(mpath("sbig"), lower_path[1], "sdcardfs lower");
		if (m >= 1)
			check(n_read == r0, "%s: still no FUSE_READ after pread/mmap/splice (%d)",
			      mn[m], n_read - r0);
		write_tests("w", lower_path[2], "ext4 lower");
		write_tests("sw", lower_path[3], "sdcardfs lower");

		if (m == 0) {
			uint32_t lfd = open(lower_path[0], O_RDONLY);

			check(ioctl(fuse_fd, FUSE_DEV_IOC_PASSTHROUGH_OPEN, &lfd) < 0 && errno == EPERM,
			      "ioctl without negotiated passthrough -> EPERM");
			close(lfd);
		} else {
			uint32_t dfd = open("/data/local/tmp", O_RDONLY | O_DIRECTORY);
			uint32_t ffd = open(mpath("big"), O_RDONLY);
			uint32_t lfd = open(lower_path[0], O_RDONLY);
			int id;

			check(ioctl(fuse_fd, FUSE_DEV_IOC_PASSTHROUGH_OPEN, &dfd) < 0 && errno == EBADF,
			      "ioctl with a directory fd -> EBADF");
			check(ioctl(fuse_fd, FUSE_DEV_IOC_PASSTHROUGH_OPEN, &ffd) < 0 && errno == EINVAL,
			      "ioctl with a FUSE file (stacking) -> EINVAL");
			id = ioctl(fuse_fd, FUSE_DEV_IOC_PASSTHROUGH_OPEN, &lfd);
			check(id > 0, "unused registration id %d (freed at unmount)", id);
			close(dfd);
			close(ffd);
			close(lfd);
		}
		do_umount(th);
	}
	printf("fusetest: %d passed, %d failed\n", passes, fails);
	return fails ? 1 : 0;
}
