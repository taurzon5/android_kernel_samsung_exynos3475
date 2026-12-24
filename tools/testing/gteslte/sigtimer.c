/* kernel signal page trampolines (no SA_RESTORER), posix timers sigev_notify, kill/wait4 INT_MIN, alarmtimer nanosleep. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)
struct ksa { void *handler; unsigned long flags; void *restorer; unsigned long mask[2]; };
static volatile int got, gotinfo;
static void h_plain(int s) { got += s; }
static void h_info(int s, siginfo_t *si, void *uc) { gotinfo += (si && si->si_signo == s && uc) ? 1 : 100; }
__attribute__((target("arm"))) static void h_arm(int s) { got += s; }
static int ksigaction(int sig, void *h, unsigned long flags) { struct ksa a; memset(&a, 0, sizeof a); a.handler = h; a.flags = flags; /* no SA_RESTORER: kernel must use its signal page */ return syscall(SYS_rt_sigaction, sig, &a, NULL, 8); }
static long ktimer_create(clockid_t c, struct sigevent *e, int *id) { return syscall(SYS_timer_create, c, e, id); }
int main(void) {
	int i, id; struct sigevent ev; struct itimerspec its, cur; struct timespec ts, t0, t1;
	alarm(60);
	/* 1. sigreturn / rt_sigreturn trampolines from the kernel signal page, thumb and arm handlers */
	CHECK(ksigaction(SIGUSR1, h_plain, 0) == 0, "sigaction plain");
	for (i = 0; i < 200; i++) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1);
	CHECK(got == 200 * SIGUSR1, "plain handler returns via sigpage: got %d", got);
	CHECK(ksigaction(SIGUSR2, h_info, SA_SIGINFO) == 0, "sigaction siginfo");
	for (i = 0; i < 200; i++) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR2);
	CHECK(gotinfo == 200, "siginfo handler returns via sigpage: got %d", gotinfo);
	got = 0; CHECK(ksigaction(SIGUSR1, h_arm, 0) == 0, "sigaction arm");
	for (i = 0; i < 200; i++) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1);
	CHECK(got == 200 * SIGUSR1, "arm-mode handler returns via sigpage: got %d", got);
	got = 0; CHECK(ksigaction(SIGUSR1, h_arm, SA_SIGINFO) == 0, "sigaction arm siginfo");
	for (i = 0; i < 200; i++) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1);
	CHECK(got == 200 * SIGUSR1, "arm-mode rt handler returns via sigpage: got %d", got);
	/* 2. posix timers */
	got = 0; ksigaction(SIGUSR1, h_plain, 0);
	memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_SIGNAL; ev.sigev_signo = SIGUSR1;
	CHECK(ktimer_create(CLOCK_MONOTONIC, &ev, &id) == 0, "timer_create SIGEV_SIGNAL");
	memset(&its, 0, sizeof its); its.it_value.tv_nsec = 20000000; its.it_interval.tv_nsec = 20000000;
	CHECK(syscall(SYS_timer_settime, id, 0, &its, NULL) == 0, "settime");
	for (i = 0; i < 40 && got < 5 * SIGUSR1; i++) { ts.tv_sec = 0; ts.tv_nsec = 30000000; nanosleep(&ts, NULL); }
	CHECK(got >= 5 * SIGUSR1, "periodic SIGEV_SIGNAL timer fired %d times", got / SIGUSR1);
	CHECK(syscall(SYS_timer_delete, id) == 0, "delete");
	got = 0; memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_SIGNAL | SIGEV_THREAD_ID; ev.sigev_signo = SIGUSR1; ev._sigev_un._tid = syscall(SYS_gettid);
	CHECK(ktimer_create(CLOCK_MONOTONIC, &ev, &id) == 0, "timer_create SIGEV_THREAD_ID self");
	memset(&its, 0, sizeof its); its.it_value.tv_nsec = 20000000;
	syscall(SYS_timer_settime, id, 0, &its, NULL); ts.tv_sec = 0; ts.tv_nsec = 80000000; nanosleep(&ts, NULL); nanosleep(&ts, NULL);
	CHECK(got == SIGUSR1, "SIGEV_THREAD_ID one-shot fired: %d", got); syscall(SYS_timer_delete, id);
	memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_SIGNAL | SIGEV_THREAD_ID; ev.sigev_signo = SIGUSR1; ev._sigev_un._tid = 1;
	errno = 0; CHECK(ktimer_create(CLOCK_MONOTONIC, &ev, &id) == -1 && errno == EINVAL, "THREAD_ID of another process -> EINVAL");
	memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_THREAD_ID; ev.sigev_signo = SIGUSR1; ev._sigev_un._tid = syscall(SYS_gettid);
	errno = 0; i = ktimer_create(CLOCK_MONOTONIC, &ev, &id); printf("info: bare SIGEV_THREAD_ID -> %d errno %d (upstream after the fix: EINVAL)\n", i, errno); if (i == 0) syscall(SYS_timer_delete, id);
	memset(&ev, 0, sizeof ev); ev.sigev_notify = 0x40; ev.sigev_signo = SIGUSR1;
	errno = 0; i = ktimer_create(CLOCK_MONOTONIC, &ev, &id); printf("info: bogus sigev_notify 0x40 -> %d errno %d (upstream after the fix: EINVAL)\n", i, errno); if (i == 0) syscall(SYS_timer_delete, id);
	got = 0; memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_NONE;
	CHECK(ktimer_create(CLOCK_MONOTONIC, &ev, &id) == 0, "timer_create SIGEV_NONE");
	memset(&its, 0, sizeof its); its.it_value.tv_sec = 1;
	CHECK(syscall(SYS_timer_settime, id, 0, &its, NULL) == 0, "settime NONE");
	ts.tv_sec = 0; ts.tv_nsec = 300000000; nanosleep(&ts, NULL);
	CHECK(syscall(SYS_timer_gettime, id, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec > 500000000 && cur.it_value.tv_nsec < 800000000, "SIGEV_NONE timer counts down: %ld.%09ld", (long)cur.it_value.tv_sec, cur.it_value.tv_nsec);
	ts.tv_sec = 1; ts.tv_nsec = 0; nanosleep(&ts, NULL);
	CHECK(syscall(SYS_timer_gettime, id, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0 && got == 0, "SIGEV_NONE timer expired silently: %ld.%09ld got %d", (long)cur.it_value.tv_sec, cur.it_value.tv_nsec, got);
	syscall(SYS_timer_delete, id);
	/* 3. INT_MIN pids */
	errno = 0; CHECK(kill(INT_MIN, 0) == -1 && errno == ESRCH, "kill(INT_MIN) -> ESRCH");
	errno = 0; CHECK(syscall(SYS_wait4, INT_MIN, NULL, WNOHANG, NULL) == -1 && errno == ESRCH, "wait4(INT_MIN) -> ESRCH");
	errno = 0; CHECK(syscall(SYS_wait4, -1, NULL, WNOHANG, NULL) == -1 && errno == ECHILD, "wait4(-1) with no child -> ECHILD");
	/* 4. alarmtimer relative nanosleep (needs CAP_WAKE_ALARM: root) */
	ts.tv_sec = 0; ts.tv_nsec = 100000000; clock_gettime(CLOCK_MONOTONIC, &t0);
	i = syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME_ALARM, 0, &ts, NULL);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	if (i == -1 && (errno == EPERM || errno == ENOTSUP)) printf("info: CLOCK_BOOTTIME_ALARM nanosleep not permitted here (errno %d), skipped\n", errno);
	else {
		long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		CHECK(i == 0 && ms >= 95 && ms < 1000, "alarm nanosleep 100ms took %ld ms rc %d", ms, i);
		/* huge relative value must sleep (until the timer signal interrupts it), not return at once */
		got = 0; memset(&ev, 0, sizeof ev); ev.sigev_notify = SIGEV_SIGNAL; ev.sigev_signo = SIGUSR1; ktimer_create(CLOCK_MONOTONIC, &ev, &id);
		memset(&its, 0, sizeof its); its.it_value.tv_nsec = 300000000; syscall(SYS_timer_settime, id, 0, &its, NULL);
		ts.tv_sec = INT_MAX; ts.tv_nsec = 999999999; clock_gettime(CLOCK_MONOTONIC, &t0); errno = 0;
		i = syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME_ALARM, 0, &ts, NULL);
		clock_gettime(CLOCK_MONOTONIC, &t1); ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		CHECK(i == -1 && errno == EINTR && ms >= 250, "huge alarm nanosleep slept until signal: rc %d ms %ld", i, ms);
		syscall(SYS_timer_delete, id);
	}
	printf("%s: %d checks, %d failed\n", fails ? "FAILED" : "PASSED", checks, fails);
	return fails != 0;
}
