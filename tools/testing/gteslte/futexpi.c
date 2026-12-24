/*
 * futexpi.c - functional regression test for the PI futex paths touched by
 * the security backports (futex exit-state series + CVE-2021-3347 chain).
 *
 * Build (static, 32-bit ARM), e.g. with the NDK:
 *   armv7a-linux-androideabi21-clang -O2 -static -pthread futexpi.c -o futexpi
 * Run as shell or root:  ./futexpi          (exit code 0 = all passed)
 *
 * Every test has a watchdog (alarm): a hang is reported as a failure.
 * It only uses documented futex operations; it does not try to provoke
 * the fault path of the CVE itself.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>

static int fails, checks;
static const char *cur = "?";

#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; \
	printf("FAIL [%s] line %d: ", cur, __LINE__); printf(__VA_ARGS__); \
	printf(" (errno %d)\n", errno); } } while (0)

static long fx(uint32_t *u, int op, uint32_t v, const struct timespec *t,
	       uint32_t *u2, uint32_t v3)
{
	return syscall(SYS_futex, u, op, v, t, u2, v3);
}
static pid_t gettid_(void) { return syscall(SYS_gettid); }
static int lock_pi(uint32_t *u, const struct timespec *abs)
{
	return fx(u, FUTEX_LOCK_PI, 0, abs, NULL, 0);
}
static int unlock_pi(uint32_t *u) { return fx(u, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0); }
static void abs_in(struct timespec *t, clockid_t c, long ms)
{
	clock_gettime(c, t);
	t->tv_nsec += (ms % 1000) * 1000000L; t->tv_sec += ms / 1000;
	if (t->tv_nsec >= 1000000000L) { t->tv_nsec -= 1000000000L; t->tv_sec++; }
}
static void msleep(int ms) { usleep(ms * 1000); }
static void spawn(pthread_t *th, void *(*fn)(void *), void *arg)
{
	/* small stacks: threads that die via SYS_exit never free theirs */
	pthread_attr_t a;
	pthread_attr_init(&a); pthread_attr_setstacksize(&a, 128 * 1024);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	pthread_create(th, &a, fn, arg);
}
static void on_alarm(int s) { (void)s; printf("FAIL [%s]: HANG (watchdog)\n", cur); _exit(2); }
static void begin(const char *n, int secs) { cur = n; alarm(secs); }

/* ---- 1. uncontended lock/unlock through the kernel ---- */
static void t_basic(void)
{
	uint32_t f = 0;
	begin("basic", 10);
	CHECK(lock_pi(&f, NULL) == 0, "lock_pi");
	CHECK((f & FUTEX_TID_MASK) == (uint32_t)gettid_(), "owner tid %x", f);
	errno = 0;
	CHECK(lock_pi(&f, NULL) == -1 && errno == EDEADLK, "relock -> EDEADLK");
	CHECK(unlock_pi(&f) == 0 && f == 0, "unlock, word %x", f);
	errno = 0;
	CHECK(unlock_pi(&f) == -1 && errno == EPERM, "unlock not owned -> EPERM");
}

/* ---- 2. contended hand-over, 3. timeout, 4. trylock ---- */
struct w { uint32_t *f; int ms; int ret, err; uint32_t seen; };
static void *waiter(void *a)
{
	struct w *w = a; struct timespec t;
	if (w->ms) abs_in(&t, CLOCK_REALTIME, w->ms);
	errno = 0;
	w->ret = lock_pi(w->f, w->ms ? &t : NULL); w->err = errno;
	if (!w->ret) { w->seen = *w->f; unlock_pi(w->f); }
	return NULL;
}
static void t_contended(void)
{
	uint32_t f = 0; pthread_t th; struct w w = { &f, 0 };
	begin("contended", 20);
	CHECK(lock_pi(&f, NULL) == 0, "lock");
	pthread_create(&th, NULL, waiter, &w);
	msleep(100);
	CHECK(f & FUTEX_WAITERS, "WAITERS bit set, word %x", f);
	CHECK(unlock_pi(&f) == 0, "unlock with waiter");
	pthread_join(th, NULL);
	CHECK(w.ret == 0, "waiter got lock (ret %d err %d)", w.ret, w.err);
	CHECK((w.seen & FUTEX_TID_MASK) != (uint32_t)gettid_() && (w.seen & FUTEX_TID_MASK),
	      "waiter owned it, word %x", w.seen);
	CHECK(f == 0, "final word %x", f);
}
static void t_timeout(void)
{
	uint32_t f = 0; pthread_t th; struct w w = { &f, 200 };
	begin("timeout", 20);
	CHECK(lock_pi(&f, NULL) == 0, "lock");
	pthread_create(&th, NULL, waiter, &w);
	pthread_join(th, NULL);
	CHECK(w.ret == -1 && w.err == ETIMEDOUT, "waiter ETIMEDOUT (ret %d err %d)", w.ret, w.err);
	CHECK((f & FUTEX_TID_MASK) == (uint32_t)gettid_(), "still ours, word %x", f);
	CHECK(unlock_pi(&f) == 0 && f == 0, "unlock after timed-out waiter, word %x", f);
	/* the lock must be fully usable again */
	CHECK(lock_pi(&f, NULL) == 0 && unlock_pi(&f) == 0 && f == 0, "reuse");
}
static void *trier(void *a)
{
	struct w *w = a; errno = 0;
	w->ret = fx(w->f, FUTEX_TRYLOCK_PI, 0, NULL, NULL, 0); w->err = errno;
	return NULL;
}
static void t_trylock(void)
{
	uint32_t f = 0; pthread_t th; struct w w = { &f, 0 };
	begin("trylock", 10);
	CHECK(fx(&f, FUTEX_TRYLOCK_PI, 0, NULL, NULL, 0) == 0, "trylock free");
	pthread_create(&th, NULL, trier, &w); pthread_join(th, NULL);
	CHECK(w.ret == -1 && (w.err == EAGAIN || w.err == EWOULDBLOCK), "trylock held (ret %d err %d)", w.ret, w.err);
	CHECK(unlock_pi(&f) == 0 && f == 0, "unlock, word %x", f);
}

/* ---- 5. owner death: with and without a robust list ---- */
struct rlock { struct robust_list node; uint32_t futex; };
struct d { struct rlock *l; int robust; pid_t tid; };
static void *dier(void *a)
{
	struct d *d = a; static __thread struct robust_list_head h;
	d->tid = gettid_();
	if (d->robust) {
		h.list.next = (void *)((unsigned long)&d->l->node | 1);	/* bit 0: PI */
		d->l->node.next = &h.list;
		h.futex_offset = offsetof(struct rlock, futex) - offsetof(struct rlock, node);
		h.list_op_pending = NULL;
		syscall(SYS_set_robust_list, &h, sizeof(h));
	}
	lock_pi(&d->l->futex, NULL);
	syscall(SYS_exit, 0);		/* die holding the lock */
	return NULL;
}
static void t_owner_died(void)
{
	struct rlock l; struct d d; pthread_t th; uint32_t *f = &l.futex;

	begin("owner-died-robust", 20);
	memset(&l, 0, sizeof(l)); d.l = &l; d.robust = 1;
	spawn(&th, dier, &d);
	msleep(200);
	CHECK(*f & FUTEX_OWNER_DIED, "OWNER_DIED set by exit, word %x", *f);
	CHECK(lock_pi(f, NULL) == 0, "take over dead owner's lock");
	CHECK((*f & FUTEX_TID_MASK) == (uint32_t)gettid_(), "we own it, word %x", *f);
	CHECK(unlock_pi(f) == 0, "unlock");

	begin("owner-died-nonrobust", 20);
	memset(&l, 0, sizeof(l)); d.robust = 0;
	spawn(&th, dier, &d);
	msleep(200);
	errno = 0;
	CHECK(lock_pi(f, NULL) == -1 && errno == ESRCH, "dead non-robust owner -> ESRCH");
}

/* ---- 6. exit race stress: owner exits while we are locking ---- */
static void t_exit_race(void)
{
	int i, ok = 0, bad = 0;
	begin("exit-race", 120);
	for (i = 0; i < 1500; i++) {
		struct rlock l; struct d d; pthread_t th; int r;
		memset(&l, 0, sizeof(l)); d.l = &l; d.robust = 1; d.tid = 0;
		spawn(&th, dier, &d);
		if (i & 1) sched_yield();
		errno = 0;
		r = lock_pi(&l.futex, NULL);
		if (r == 0 && (l.futex & FUTEX_TID_MASK) == (uint32_t)gettid_()) {
			ok++; unlock_pi(&l.futex);
		} else bad++;
		while (!d.tid) sched_yield();
		msleep(1);			/* let the thread finish exiting */
		if (l.futex & FUTEX_TID_MASK) {	/* it locked after we unlocked */
			msleep(5);
			if (lock_pi(&l.futex, NULL) == 0) unlock_pi(&l.futex);
		}
	}
	CHECK(bad == 0, "%d of %d lock attempts against an exiting owner failed", bad, i);
	printf("  exit-race: %d/%d acquired\n", ok, i);
}

/* ---- 7. requeue_pi ---- */
static uint32_t cond, pif;
static void *rq_waiter(void *a)
{
	struct w *w = a; struct timespec t;
	if (w->ms) abs_in(&t, CLOCK_MONOTONIC, w->ms);
	errno = 0;
	w->ret = fx(&cond, FUTEX_WAIT_REQUEUE_PI, 0, w->ms ? &t : NULL, &pif, 0); w->err = errno;
	if (!w->ret) { w->seen = pif; unlock_pi(&pif); }
	return NULL;
}
static void t_requeue(void)
{
	pthread_t th; struct w w = { NULL, 0 }; long r;

	begin("requeue-pi", 20);
	cond = 0; pif = 0;
	pthread_create(&th, NULL, rq_waiter, &w);
	msleep(100);
	CHECK(lock_pi(&pif, NULL) == 0, "lock pi");
	r = fx(&cond, FUTEX_CMP_REQUEUE_PI, 1, (void *)0 /* nr_requeue */, &pif, 0);
	CHECK(r == 1, "cmp_requeue_pi returned %ld", r);
	msleep(50);
	CHECK(pif & FUTEX_WAITERS, "requeued waiter visible, word %x", pif);
	CHECK(unlock_pi(&pif) == 0, "unlock pi");
	pthread_join(th, NULL);
	CHECK(w.ret == 0, "waiter returned owning pi (ret %d err %d)", w.ret, w.err);
	CHECK(pif == 0, "final word %x", pif);

	begin("requeue-pi-timeout", 20);
	cond = 0; pif = 0; w.ms = 200;
	pthread_create(&th, NULL, rq_waiter, &w); pthread_join(th, NULL);
	CHECK(w.ret == -1 && w.err == ETIMEDOUT, "wait_requeue_pi timeout (ret %d err %d)", w.ret, w.err);

	/* requeued, then times out while the pi lock is still held */
	begin("requeue-pi-timeout-after-requeue", 20);
	cond = 0; pif = 0; w.ms = 400;
	pthread_create(&th, NULL, rq_waiter, &w);
	msleep(100);
	CHECK(lock_pi(&pif, NULL) == 0, "lock pi");
	r = fx(&cond, FUTEX_CMP_REQUEUE_PI, 1, (void *)0, &pif, 0);
	CHECK(r == 1, "cmp_requeue_pi returned %ld", r);
	pthread_join(th, NULL);
	CHECK(w.ret == -1 && w.err == ETIMEDOUT, "timeout after requeue (ret %d err %d)", w.ret, w.err);
	CHECK((pif & FUTEX_TID_MASK) == (uint32_t)gettid_(), "pi still ours, word %x", pif);
	CHECK(unlock_pi(&pif) == 0 && pif == 0, "unlock, word %x", pif);
}

/* ---- 8. mutual exclusion stress with short timeouts mixed in ---- */
static uint32_t sf; static volatile long counter; static long expect[6];
static void *stress(void *a)
{
	long id = (long)a, n = 0; int i; uint32_t tid = gettid_();
	for (i = 0; i < 20000; i++) {
		struct timespec t;
		if (!__sync_bool_compare_and_swap(&sf, 0, tid)) {
			if (i % 7 == 0) {
				abs_in(&t, CLOCK_REALTIME, 1);
				if (lock_pi(&sf, &t)) continue;	/* timed out */
			} else if (lock_pi(&sf, NULL)) continue;
		}
		counter++; n++;
		if (!__sync_bool_compare_and_swap(&sf, tid, 0))
			unlock_pi(&sf);
	}
	expect[id] = n;
	return NULL;
}
static void t_stress(void)
{
	pthread_t th[6]; long i, sum = 0;
	begin("stress", 180);
	for (i = 0; i < 6; i++) pthread_create(&th[i], NULL, stress, (void *)i);
	for (i = 0; i < 6; i++) { pthread_join(th[i], NULL); sum += expect[i]; }
	CHECK(counter == sum, "counter %ld != %ld (lost exclusion)", counter, sum);
	CHECK(sf == 0, "final word %x", sf);
	printf("  stress: %ld critical sections\n", sum);
}

int main(void)
{
	signal(SIGALRM, on_alarm);
	setvbuf(stdout, NULL, _IOLBF, 0);
	t_basic(); t_contended(); t_timeout(); t_trylock();
	t_owner_died(); t_exit_race(); t_requeue(); t_stress();
	alarm(0);
	printf("%s: %d checks, %d failed\n", fails ? "FAILED" : "PASSED", checks, fails);
	return fails ? 1 : 0;
}
