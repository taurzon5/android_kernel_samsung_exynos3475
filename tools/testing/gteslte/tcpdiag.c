/*
 * tcpdiag: tests the 4.1/4.2/4.10 backports Android 12 NetworkStack's TcpSocketTracker needs:
 * tcp_info up to tcpi_segs_in (segs_out/in, bytes_acked/received) and the INET_DIAG_MARK attribute
 * (socket fwmark, only for requestors with CAP_NET_ADMIN).
 * Run as root. Loopback connection, client socket gets SO_MARK 0x10063, 200 KB client -> server.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_MARK 0x10063
#define NBYTES 200000
#define DIAG_MARK 15		/* INET_DIAG_MARK (4.10) */

/* upstream 4.2 tcp_info layout (bionic's header may be older or newer) */
struct tcp_info42 {
	uint8_t state, ca_state, retransmits, probes, backoff, options, wscale, app_limited;
	uint32_t rto, ato, snd_mss, rcv_mss, unacked, sacked, lost, retrans, fackets;
	uint32_t last_data_sent, last_ack_sent, last_data_recv, last_ack_recv;
	uint32_t pmtu, rcv_ssthresh, rtt, rttvar, snd_ssthresh, snd_cwnd, advmss, reordering;
	uint32_t rcv_rtt, rcv_space, total_retrans;
	uint64_t pacing_rate, max_pacing_rate, bytes_acked, bytes_received;
	uint32_t segs_out, segs_in;
};

static int fails;
#define CHECK(c, ...) do { printf((c) ? "PASS " : "FAIL "); if (!(c)) fails++; printf(__VA_ARGS__); printf("\n"); } while (0)

/* NetworkStack-style dump: AF_INET TCP, idiag_ext = 1 << INET_DIAG_MEMINFO (= kernel ext bit for INFO) */
static int diag_find(uint16_t sport, uint16_t dport, int *has_mark, uint32_t *mark, int *infolen,
		     struct tcp_info42 *ti)
{
	struct {
		struct nlmsghdr nlh;
		struct inet_diag_req_v2 r;
	} req;
	char buf[32768];
	int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	int found = 0;

	*has_mark = 0;
	*infolen = 0;
	if (fd < 0)
		return -1;
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.r.sdiag_family = AF_INET;
	req.r.sdiag_protocol = IPPROTO_TCP;
	req.r.idiag_ext = 1 << INET_DIAG_MEMINFO;
	req.r.idiag_states = ~0U;
	if (send(fd, &req, sizeof(req), 0) < 0) {
		close(fd);
		return -1;
	}
	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		struct nlmsghdr *h;

		if (len <= 0)
			break;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
			struct inet_diag_msg *m;
			struct rtattr *a;
			int alen;

			if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
				goto done;
			m = NLMSG_DATA(h);
			if (ntohs(m->id.idiag_sport) != sport || ntohs(m->id.idiag_dport) != dport)
				continue;
			found = 1;
			alen = h->nlmsg_len - NLMSG_LENGTH(sizeof(*m));
			for (a = (struct rtattr *)(m + 1); RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
				if (a->rta_type == DIAG_MARK) {
					*has_mark = 1;
					memcpy(mark, RTA_DATA(a), 4);
				} else if (a->rta_type == INET_DIAG_INFO) {
					*infolen = RTA_PAYLOAD(a);
					memset(ti, 0, sizeof(*ti));
					memcpy(ti, RTA_DATA(a), *infolen < (int)sizeof(*ti) ? *infolen : (int)sizeof(*ti));
				}
			}
		}
	}
done:
	close(fd);
	return found;
}

static void drop_net_admin(void)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
	struct __user_cap_data_struct d[2];

	syscall(__NR_capget, &h, d);
	d[0].effective &= ~(1u << CAP_NET_ADMIN);
	d[0].permitted &= ~(1u << CAP_NET_ADMIN);
	d[0].inheritable &= ~(1u << CAP_NET_ADMIN);
	if (syscall(__NR_capset, &h, d))
		perror("capset");
}

int main(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t al = sizeof(a);
	int ls, c, s, mark = TEST_MARK, has_mark, infolen;
	uint32_t got_mark = 0;
	static char data[NBYTES];
	struct tcp_info42 ci, si, di;
	socklen_t tl;
	size_t need = offsetof(struct tcp_info42, segs_in) + 4;
	long got = 0;
	uint16_t cport, sport;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ls = socket(AF_INET, SOCK_STREAM, 0);
	bind(ls, (struct sockaddr *)&a, sizeof(a));
	listen(ls, 1);
	getsockname(ls, (struct sockaddr *)&a, &al);
	sport = ntohs(a.sin_port);
	c = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(setsockopt(c, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) == 0, "SO_MARK 0x%x on the client", mark);
	if (connect(c, (struct sockaddr *)&a, sizeof(a))) {
		perror("connect");
		return 1;
	}
	s = accept(ls, NULL, NULL);
	al = sizeof(a);
	getsockname(c, (struct sockaddr *)&a, &al);
	cport = ntohs(a.sin_port);

	memset(data, 0x5a, sizeof(data));
	if (fork() == 0) {
		long off = 0;

		while (off < NBYTES) {
			ssize_t n = write(c, data + off, NBYTES - off);

			if (n <= 0)
				_exit(1);
			off += n;
		}
		_exit(0);
	}
	while (got < NBYTES) {
		ssize_t n = read(s, data, sizeof(data));

		if (n <= 0)
			break;
		got += n;
	}
	wait(NULL);
	usleep(200000);	/* let the last ACKs arrive */

	tl = sizeof(ci);
	memset(&ci, 0, sizeof(ci));
	getsockopt(c, IPPROTO_TCP, TCP_INFO, &ci, &tl);
	CHECK(tl >= need, "getsockopt TCP_INFO returns %u bytes (need %zu for tcpi_segs_in)", tl, need);
	tl = sizeof(si);
	memset(&si, 0, sizeof(si));
	getsockopt(s, IPPROTO_TCP, TCP_INFO, &si, &tl);
	printf("info: client segs_out %u segs_in %u bytes_acked %llu bytes_received %llu pacing %llx\n",
	       ci.segs_out, ci.segs_in, (unsigned long long)ci.bytes_acked,
	       (unsigned long long)ci.bytes_received, (unsigned long long)ci.pacing_rate);
	printf("info: server segs_out %u segs_in %u bytes_acked %llu bytes_received %llu\n",
	       si.segs_out, si.segs_in, (unsigned long long)si.bytes_acked,
	       (unsigned long long)si.bytes_received);
	/* client: 200000 data bytes + 1 for the SYN (upstream counts it too: ss shows bytes_acked:1 when idle) */
	CHECK(ci.bytes_acked == NBYTES + 1, "client bytes_acked == %d + 1 for the SYN (%llu)", NBYTES,
	      (unsigned long long)ci.bytes_acked);
	CHECK(si.bytes_received == NBYTES, "server bytes_received == %d (%llu)", NBYTES,
	      (unsigned long long)si.bytes_received);
	CHECK(ci.segs_out >= 3 && si.segs_in >= ci.segs_out - 1 && si.segs_in <= ci.segs_out + 1,
	      "client segs_out %u ~ server segs_in %u", ci.segs_out, si.segs_in);
	CHECK(si.segs_out >= 1 && ci.segs_in >= 1, "acks counted: server segs_out %u, client segs_in %u",
	      si.segs_out, ci.segs_in);
	CHECK(ci.pacing_rate == ~0ULL && ci.max_pacing_rate == ~0ULL, "pacing rates report unlimited");

	CHECK(diag_find(cport, sport, &has_mark, &got_mark, &infolen, &di) == 1, "sock_diag dump finds the client socket");
	CHECK(has_mark && got_mark == TEST_MARK, "INET_DIAG_MARK present for root: 0x%x", got_mark);
	CHECK(infolen >= (int)need, "INET_DIAG_INFO %d bytes >= %zu (NetworkStack TcpInfo.parse)", infolen, need);
	CHECK(di.segs_out == ci.segs_out && di.bytes_acked == ci.bytes_acked,
	      "diag tcp_info matches getsockopt (segs_out %u, bytes_acked %llu)", di.segs_out,
	      (unsigned long long)di.bytes_acked);

	if (fork() == 0) {
		int r;

		drop_net_admin();
		r = diag_find(cport, sport, &has_mark, &got_mark, &infolen, &di);
		printf("%s sock_diag without CAP_NET_ADMIN: found %d, no INET_DIAG_MARK (%s), info %d bytes\n",
		       (r == 1 && !has_mark && infolen >= (int)need) ? "PASS" : "FAIL", r,
		       has_mark ? "present" : "absent", infolen);
		_exit(r == 1 && !has_mark && infolen >= (int)need ? 0 : 1);
	} else {
		int st;

		wait(&st);
		if (!WIFEXITED(st) || WEXITSTATUS(st))
			fails++;
	}
	printf("fails %d\n", fails);
	return fails != 0;
}
