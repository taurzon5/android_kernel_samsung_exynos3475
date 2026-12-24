// fsxw: fsx-style data-integrity exerciser for the FUSE writeback-cache backport.
// Random pwrite / pread / ftruncate / mmap read / mmap write (+msync) / fsync / close+reopen /
// reopen with O_TRUNC on FILE, every result checked against an in-memory model. After each fsync
// (and at the end) the whole file is also read through LOWER (the same file on the lower ext4 path,
// bypassing FUSE), which catches data that never reached the backing file.
// usage: fsxw FILE LOWER [ops] [seed] [maxsize]
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *path, *lower;
static unsigned char *model, *buf;
static size_t msize, maxsize;
static int fd = -1;
static unsigned long op, nops;
static uint64_t rs;

static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static size_t rr(size_t n) { return n ? rnd() % n : 0; }

#define LOGN 32
static char oplog[LOGN][96];
static void logop(const char *fmt, size_t a, size_t b) { snprintf(oplog[op % LOGN], 96, "%lu: %s %zu %zu (size %zu)", op, fmt, a, b, msize); }

static void die(const char *what, size_t off) {
    printf("FSXW FAILED at op %lu: %s (offset %zu, model size %zu)\nlast ops:\n", op, what, off, msize);
    for (unsigned long i = op >= LOGN ? op - LOGN + 1 : 0; i <= op; i++) printf("  %s\n", oplog[i % LOGN]);
    exit(1);
}

static void check_range(const unsigned char *got, size_t off, size_t len, const char *what) {
    for (size_t i = 0; i < len; i++)
        if (got[i] != model[off + i]) {
            printf("  mismatch at %zu: got %02x want %02x\n", off + i, got[i], model[off + i]);
            die(what, off + i);
        }
}

static void reopen(int trunc) {
    if (fd >= 0) close(fd);
    fd = open(path, O_RDWR | O_CREAT | (trunc ? O_TRUNC : 0), 0660);
    if (fd < 0) { perror("open"); exit(2); }
    if (trunc) msize = 0;
}

static void check_size(const char *what) {
    struct stat st;
    if (fstat(fd, &st)) die("fstat", 0);
    if ((size_t)st.st_size != msize) { printf("  size %lld want %zu\n", (long long)st.st_size, msize); die(what, 0); }
}

static void check_lower(const char *what) {
    int l = open(lower, O_RDONLY);
    if (l < 0) die("open lower", 0);
    struct stat st; fstat(l, &st);
    if ((size_t)st.st_size != msize) { printf("  lower size %lld want %zu\n", (long long)st.st_size, msize); die(what, 0); }
    size_t got = 0;
    while (got < msize) { ssize_t n = pread(l, buf + got, msize - got, got); if (n <= 0) die("pread lower", got); got += n; }
    close(l);
    check_range(buf, 0, msize, what);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s FILE LOWER [ops] [seed] [maxsize]\n", argv[0]); return 2; }
    path = argv[1]; lower = argv[2];
    nops = argc > 3 ? strtoul(argv[3], 0, 0) : 20000;
    rs = argc > 4 ? strtoull(argv[4], 0, 0) : 0x1234567;
    maxsize = argc > 5 ? strtoul(argv[5], 0, 0) : 1 << 20;
    model = calloc(maxsize, 1); buf = malloc(maxsize);
    unsigned long cnt[10] = {0};
    reopen(1);
    for (op = 1; op <= nops; op++) {
        size_t k = rr(100), off, len;
        if (k < 30) {                                   // pwrite
            off = rr(maxsize); len = 1 + rr(maxsize - off < 65536 ? maxsize - off : 65536);
            for (size_t i = 0; i < len; i++) buf[i] = rnd();
            logop("write", off, len);
            if (pwrite(fd, buf, len, off) != (ssize_t)len) die("pwrite", off);
            if (off > msize) memset(model + msize, 0, off - msize);
            memcpy(model + off, buf, len); if (off + len > msize) msize = off + len; cnt[0]++;
        } else if (k < 55) {                            // pread
            if (!msize) continue;
            off = rr(msize); len = 1 + rr(msize - off);
            logop("read", off, len);
            ssize_t n = pread(fd, buf, len, off);
            if (n != (ssize_t)len) { printf("  pread returned %zd want %zu\n", n, len); die("pread", off); }
            check_range(buf, off, len, "pread data"); cnt[1]++;
        } else if (k < 63) {                            // ftruncate
            size_t ns = rr(maxsize);
            logop("truncate", ns, 0);
            if (ftruncate(fd, ns)) die("ftruncate", ns);
            if (ns > msize) memset(model + msize, 0, ns - msize);
            msize = ns; cnt[2]++;
        } else if (k < 73) {                            // mmap read
            if (!msize) continue;
            off = rr(msize) & ~4095UL; len = 1 + rr(msize - off);
            logop("mapread", off, len);
            unsigned char *m = mmap(0, len, PROT_READ, MAP_SHARED, fd, off);
            if (m == MAP_FAILED) die("mmap read", off);
            check_range(m, off, len, "mmap read data"); munmap(m, len); cnt[3]++;
        } else if (k < 83) {                            // mmap write (inside the current size)
            if (!msize) continue;
            off = rr(msize) & ~4095UL; len = 1 + rr(msize - off < 65536 ? msize - off : 65536);
            logop("mapwrite", off, len);
            unsigned char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off);
            if (m == MAP_FAILED) die("mmap write", off);
            for (size_t i = 0; i < len; i++) model[off + i] = m[i] = rnd();
            if (rr(2) && msync(m, len, MS_SYNC)) die("msync", off);
            munmap(m, len); cnt[4]++;
        } else if (k < 88) {                            // fsync + lower check
            logop("fsync", 0, 0);
            if (fsync(fd)) die("fsync", 0);
            check_lower("lower after fsync"); cnt[5]++;
        } else if (k < 95) {                            // close + reopen
            logop("reopen", 0, 0); reopen(0); cnt[6]++;
        } else if (k < 97) {                            // reopen O_TRUNC
            logop("reopen O_TRUNC", 0, 0); reopen(1); cnt[7]++;
        } else {                                        // full read check
            logop("readall", 0, msize);
            size_t got = 0;
            while (got < msize) { ssize_t n = pread(fd, buf + got, msize - got, got); if (n <= 0) die("readall", got); got += n; }
            check_range(buf, 0, msize, "readall data"); cnt[8]++;
        }
        check_size("size after op");
        if (op % 5000 == 0) { printf("  %lu ops ok (size %zu)\n", op, msize); fflush(stdout); }
    }
    if (fsync(fd)) die("final fsync", 0);
    close(fd); fd = -1;
    check_lower("lower at end");
    printf("FSXW PASSED %lu ops: write=%lu read=%lu trunc=%lu mapread=%lu mapwrite=%lu fsync=%lu reopen=%lu otrunc=%lu readall=%lu\n",
           nops, cnt[0], cnt[1], cnt[2], cnt[3], cnt[4], cnt[5], cnt[6], cnt[7], cnt[8]);
    return 0;
}
