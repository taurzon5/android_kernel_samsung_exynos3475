// OFD lock (F_OFD_*) semantics test for the 3.10 backport.
// Built with _FILE_OFFSET_BITS=64 like MediaProvider's FuseDaemon, so struct flock
// is the flock64 layout and bionic's fcntl() goes through the fcntl64 syscall.
// Also checks the plain fcntl syscall with the 32-bit struct flock.
// usage: ofdtest FILE   (FILE is created/truncated to 4 KB; nothing else is touched)
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, ...) do { if (cond) printf("  ok   "); else { printf("  FAIL "); fails++; } \
    printf(__VA_ARGS__); printf("\n"); } while (0)

static int ofd(int fd, int cmd, short type, struct flock *out) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = type;
    fl.l_whence = SEEK_SET;
    int r = fcntl(fd, cmd, &fl);
    if (out) *out = fl;
    return r < 0 ? -errno : r;
}

struct flock32 { short l_type, l_whence; long l_start, l_len; int l_pid; };

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s FILE\n", argv[0]); return 2; }
    const char *p = argv[1];
    int fd1 = open(p, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0 || ftruncate(fd1, 4096)) { perror("open"); return 2; }
    int fd2 = open(p, O_RDWR);
    struct flock got;

    printf("sizeof(struct flock)=%zu (flock64 layout on ARM EABI: 32)\n", sizeof(struct flock));
    int r = ofd(fd1, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(r == 0 && got.l_type == F_UNLCK, "F_OFD_GETLK supported, file unlocked (r=%d type=%d)", r, got.l_type);
    CHECK(ofd(fd1, F_OFD_SETLK, F_WRLCK, NULL) == 0, "F_OFD_SETLK write lock on fd1");
    r = ofd(fd2, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(r == 0 && got.l_type == F_WRLCK && got.l_pid == -1, "other open file sees it: type=%d (WRLCK=%d) l_pid=%d (expect -1)", got.l_type, F_WRLCK, got.l_pid);
    r = ofd(fd1, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(r == 0 && got.l_type == F_UNLCK, "same open file does not conflict with itself");
    r = ofd(fd2, F_OFD_SETLK, F_RDLCK, NULL);
    CHECK(r == -EAGAIN, "second open file cannot lock (r=%d, expect -EAGAIN=%d)", r, -EAGAIN);
    r = ofd(fd2, F_SETLK, F_RDLCK, NULL);
    CHECK(r == -EAGAIN, "classic POSIX lock conflicts with the OFD lock (r=%d)", r);

    int fd3 = dup(fd1); close(fd3);
    r = ofd(fd2, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(got.l_type == F_WRLCK, "closing a dup does not release it (POSIX locks would be)");

    struct flock bad; memset(&bad, 0, sizeof(bad)); bad.l_type = F_RDLCK; bad.l_pid = 1;
    r = fcntl(fd2, F_OFD_GETLK, &bad);
    CHECK(r < 0 && errno == EINVAL, "l_pid != 0 is rejected with EINVAL");

    // plain fcntl syscall with the 32-bit struct flock
    struct flock32 f32; memset(&f32, 0, sizeof(f32)); f32.l_type = F_WRLCK;
    r = syscall(__NR_fcntl, fd2, F_OFD_GETLK, &f32);
    CHECK(r == 0 && f32.l_type == F_WRLCK && f32.l_pid == -1, "fcntl (32-bit flock) path: type=%d l_pid=%d", f32.l_type, f32.l_pid);

    // fork: the child shares fd1's open file description, so it is the same lock owner
    pid_t c = fork();
    if (c == 0) {
        int e = ofd(fd1, F_OFD_SETLK, F_WRLCK, NULL);
        int fdc = open(p, O_RDWR);
        struct flock g; int e2 = ofd(fdc, F_OFD_GETLK, F_WRLCK, &g);
        _exit((e == 0 ? 0 : 1) | ((e2 == 0 && g.l_type == F_WRLCK) ? 0 : 2));
    }
    int st; waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fork: child re-locks via the inherited fd and a new open sees it (status %d)", WEXITSTATUS(st));
    r = ofd(fd2, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(got.l_type == F_WRLCK, "child exit does not release the shared lock");

    FILE *pl = fopen("/proc/locks", "r"); char line[256]; int seen = 0;
    while (pl && fgets(line, sizeof(line), pl)) if (strstr(line, "OFDLCK")) { seen = 1; printf("       /proc/locks: %s", line); }
    if (pl) fclose(pl);
    CHECK(seen, "/proc/locks lists it as OFDLCK");

    close(fd1);  // last reference -> released
    r = ofd(fd2, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(r == 0 && got.l_type == F_UNLCK, "last close releases it");

    // blocking wait: a child holds the lock for 0.5 s, the parent waits in F_OFD_SETLKW
    c = fork();
    if (c == 0) {
        int fdc = open(p, O_RDWR);
        ofd(fdc, F_OFD_SETLK, F_WRLCK, NULL);
        usleep(500000);
        close(fdc);
        _exit(0);
    }
    usleep(150000);
    double t0 = now();
    r = ofd(fd2, F_OFD_SETLKW, F_WRLCK, NULL);
    double dt = now() - t0;
    waitpid(c, &st, 0);
    CHECK(r == 0 && dt > 0.2 && dt < 2.0, "F_OFD_SETLKW waits for the holder's close (%.2f s)", dt);
    CHECK(ofd(fd2, F_OFD_SETLK, F_UNLCK, NULL) == 0, "unlock");

    // the FuseDaemon pattern: set a read lock on one fd, check with a write probe on another
    int a = open(p, O_RDONLY), b = open(p, O_RDONLY);
    CHECK(ofd(a, F_OFD_SETLK, F_RDLCK, NULL) == 0, "daemon pattern: read lock on a handed-out fd");
    r = ofd(b, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(got.l_type == F_RDLCK, "daemon pattern: write probe on another fd reports it (type=%d)", got.l_type);
    close(a);
    r = ofd(b, F_OFD_GETLK, F_WRLCK, &got);
    CHECK(got.l_type == F_UNLCK, "daemon pattern: unlocked again after that fd is closed");

    printf("OFDTEST %s (%d failures)\n", fails ? "FAILED" : "PASSED", fails);
    return fails ? 1 : 0;
}
