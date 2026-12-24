/* binderpoll: deterministic check for the binder poll-mode self-work wakeup bug.
 * A poll-mode binder thread queues work to its own todo list with a write-only
 * call (BC_CLEAR_DEATH_NOTIFICATION on a live node). Fixed kernels wake epoll
 * (POLLIN at once); unfixed ones never do (epoll_wait times out).
 * usage: binderpoll [/dev/binder]   exit 0 = PASS (woken), 1 = FAIL (timeout), 2 = setup error */
#define BINDER_IPC_32BIT 1
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <linux/android/binder.h>

static int fd;
static uint32_t rbuf[64];

static int wr(const void *buf, size_t len, int doread)
{
	struct binder_write_read bwr;
	memset(&bwr, 0, sizeof(bwr));
	bwr.write_buffer = (binder_uintptr_t)(uintptr_t)buf;
	bwr.write_size = len;
	if (doread) {
		bwr.read_buffer = (binder_uintptr_t)(uintptr_t)rbuf;
		bwr.read_size = sizeof(rbuf);
	}
	if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) {
		if (errno == EAGAIN) return 0;
		return -errno;
	}
	return (int)bwr.read_consumed;
}

static void dump_read(int n, const char *what)
{
	printf("  %s: %d bytes:", what, n);
	for (int i = 0; i < n / 4 && i < 8; i++) {
		uint32_t c = rbuf[i];
		printf(" %s", c == BR_NOOP ? "BR_NOOP" : c == BR_CLEAR_DEATH_NOTIFICATION_DONE ? "BR_CLEAR_DEATH_NOTIFICATION_DONE" : c == BR_SPAWN_LOOPER ? "BR_SPAWN_LOOPER" : "?");
		if (c == BR_CLEAR_DEATH_NOTIFICATION_DONE) i++; /* skip cookie */
	}
	printf("\n");
}

int main(int argc, char **argv)
{
	const char *dev = argc > 1 ? argv[1] : "/dev/binder";
	struct binder_version ver;
	struct epoll_event ev, out;
	int ep, n;

	fd = open(dev, O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) { perror("open"); return 2; }
	if (ioctl(fd, BINDER_VERSION, &ver) < 0 || ver.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION) {
		printf("binder protocol mismatch (%d)\n", ver.protocol_version); return 2;
	}
	if (mmap(NULL, 128 * 1024, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED) { perror("mmap"); return 2; }

	uint32_t enter = BC_ENTER_LOOPER;
	if ((n = wr(&enter, sizeof(enter), 0)) < 0) { printf("enter looper: %d\n", n); return 2; }

	ep = epoll_create1(EPOLL_CLOEXEC);
	memset(&ev, 0, sizeof(ev)); ev.events = EPOLLIN;
	if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0) { perror("epoll_ctl"); return 2; }

	/* drain: clear need_return / initial work with non-blocking reads until epoll reports nothing */
	for (int i = 0; i < 5 && epoll_wait(ep, &out, 1, 0) > 0; i++) {
		n = wr(NULL, 0, 1);
		dump_read(n, "drain");
	}
	if (epoll_wait(ep, &out, 1, 0) != 0) { printf("could not drain\n"); return 2; }

	/* take a reference on handle 0 (context manager) and request + clear a death notification */
	struct { uint32_t c1, h1, c2, h2, c3; struct binder_handle_cookie hc; } __attribute__((packed)) req = {
		BC_INCREFS, 0, BC_ACQUIRE, 0, BC_REQUEST_DEATH_NOTIFICATION, { 0, 0x1234 } };
	if ((n = wr(&req, sizeof(req), 0)) < 0) { printf("request death: %d\n", n); return 2; }
	if (epoll_wait(ep, &out, 1, 0) != 0) { /* nothing should be pending yet */
		n = wr(NULL, 0, 1); dump_read(n, "unexpected");
	}

	struct { uint32_t c; struct binder_handle_cookie hc; } __attribute__((packed)) clr = {
		BC_CLEAR_DEATH_NOTIFICATION, { 0, 0x1234 } };
	if ((n = wr(&clr, sizeof(clr), 0)) < 0) { printf("clear death: %d\n", n); return 2; }

	n = epoll_wait(ep, &out, 1, 2000);
	if (n == 1) {
		n = wr(NULL, 0, 1);
		dump_read(n, "after wake");
		printf("PASS: epoll woke for self-queued work (%s)\n", dev);
		return 0;
	}
	n = wr(NULL, 0, 1);
	dump_read(n, "work that was left unsignalled");
	printf("FAIL: epoll_wait timed out with work on the thread todo list (%s)\n", dev);
	return 1;
}
