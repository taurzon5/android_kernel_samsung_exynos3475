/* porttest: alternate non-blocking TCP connects to two documentation
 * addresses (RFC 5737, never answered) and print the local port deltas per
 * destination.  A single global hint (3.10) makes destination-A deltas track
 * the connects made to B in between (delta ~2); per-bucket perturbation
 * makes them independent and randomised. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static int lport(const char *ip) {
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(80) }, l; socklen_t n = sizeof l;
	int s = socket(AF_INET, SOCK_STREAM, 0), p = -1;
	inet_pton(AF_INET, ip, &a.sin_addr); fcntl(s, F_SETFL, O_NONBLOCK);
	if (connect(s, (void *)&a, sizeof a) == 0 || errno == EINPROGRESS)
		if (!getsockname(s, (void *)&l, &n)) p = ntohs(l.sin_port);
	close(s); return p;
}
int main(int argc, char **argv) {
	int n = argc > 1 ? atoi(argv[1]) : 40, i, pa = -1, pb = -1, a, b, d2 = 0, cnt = 0, dmin = 1 << 30, dmax = -(1 << 30);
	printf("deltas A:");
	for (i = 0; i < n; i++) {
		a = lport("192.0.2.1"); b = lport("198.51.100.1");
		if (a < 0 || b < 0) { printf("\nconnect failed\n"); return 2; }
		if (pa >= 0) { int d = a - pa; printf(" %d", d); cnt++; if (d == 2) d2++; if (d < dmin) dmin = d; if (d > dmax) dmax = d; }
		pa = a; pb = b;
	}
	printf("\nA deltas: n=%d min=%d max=%d exactly-2=%d (%d%%)\n", cnt, dmin, dmax, d2, cnt ? 100 * d2 / cnt : 0);
	return 0;
}
