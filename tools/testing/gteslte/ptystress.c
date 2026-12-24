/* ptystress: concurrent inserts into one pty buffer (CVE-2022-1462 path).
 * The slave has ECHO on, so bytes written to the master are echoed by the
 * slave's n_tty into the master's input buffer (n_tty echo path), while a
 * second thread writes the slave directly (tty_write path) into the same
 * buffer and a third drains the master.  Run for N seconds; exit 0 if all
 * threads made progress and nothing hung. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
static int m, s; static volatile int stop; static long nw1, nw2, nr;
static void *wmaster(void *a) { char b[64]; memset(b, 'a', sizeof b); while (!stop) { int r = write(m, b, 1 + (nw1 % 63)); if (r > 0) nw1 += r; } return 0; }
static void *wslave(void *a) { char b[256]; memset(b, 'b', sizeof b); while (!stop) { int r = write(s, b, 1 + (nw2 % 255)); if (r > 0) nw2 += r; } return 0; }
static void *rmaster(void *a) { char b[4096]; while (!stop) { int r = read(m, b, sizeof b); if (r > 0) nr += r; } return 0; }
static void *rslave(void *a) { char b[4096]; while (!stop) { (void)read(s, b, sizeof b); } return 0; }
int main(int argc, char **argv) {
	int secs = argc > 1 ? atoi(argv[1]) : 20, i; pthread_t t[4]; struct termios tio;
	m = posix_openpt(O_RDWR | O_NOCTTY); if (m < 0 || grantpt(m) || unlockpt(m)) { perror("ptmx"); return 2; }
	s = open(ptsname(m), O_RDWR | O_NOCTTY); if (s < 0) { perror("pts"); return 2; }
	tcgetattr(s, &tio); tio.c_lflag &= ~ICANON; tio.c_lflag |= ECHO; tio.c_cc[VMIN] = 0; tio.c_cc[VTIME] = 0; tio.c_oflag |= OPOST | ONLCR; tcsetattr(s, TCSANOW, &tio);
	fcntl(m, F_SETFL, O_NONBLOCK); fcntl(s, F_SETFL, O_NONBLOCK);
	pthread_create(&t[0], 0, wmaster, 0); pthread_create(&t[1], 0, wslave, 0);
	pthread_create(&t[2], 0, rmaster, 0); pthread_create(&t[3], 0, rslave, 0);
	for (i = 0; i < secs; i++) { sleep(1); }
	stop = 1; for (i = 0; i < 4; i++) pthread_join(t[i], 0);
	printf("master-writes=%ld slave-writes=%ld master-reads=%ld\n", nw1, nw2, nr);
	if (nw1 > 0 && nw2 > 0 && nr > 0) { printf("PASS: pty stress %ds\n", secs); return 0; }
	printf("FAIL: no progress\n"); return 1;
}
