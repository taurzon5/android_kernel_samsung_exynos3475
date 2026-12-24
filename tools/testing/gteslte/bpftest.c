/*
 * bpftest: on-device checks for the Android 12 kernel features ported to the
 * Samsung 3.10 kernel (eBPF syscall/maps/programs, bpffs, cgroup2 + cgroup BPF,
 * xt_bpf, SO_COOKIE, classic socket filters and seccomp on the eBPF engine).
 * Run as root: bpftest [cgroup2 mount dir]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/if_tun.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <time.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
#define NR_bpf 386
#define BPF_FS_MAGIC 0xcafe4a11
#define CGROUP2_SUPER_MAGIC 0x63677270

static int fails, passes;

static void check(int ok, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	printf("%s ", ok ? "PASS" : "FAIL");
	vprintf(fmt, ap);
	printf("\n");
	va_end(ap);
	if (ok)
		passes++;
	else
		fails++;
	fflush(stdout);
}

static long sys_bpf(int cmd, union bpf_attr *attr)
{
	return syscall(NR_bpf, cmd, attr, sizeof(*attr));
}

/* --- instruction helpers (same encoding as include/linux/filter.h) --- */
#define INSN(c, d, s, o, i) ((struct bpf_insn){ .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) })
#define MOV64_IMM(d, i)		INSN(BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, i)
#define MOV64_REG(d, s)		INSN(BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define ALU64_IMM(op, d, i)	INSN(BPF_ALU64 | (op) | BPF_K, d, 0, 0, i)
#define LDX_MEM(sz, d, s, o)	INSN(BPF_LDX | BPF_MEM | (sz), d, s, o, 0)
#define STX_MEM(sz, d, s, o)	INSN(BPF_STX | BPF_MEM | (sz), d, s, o, 0)
#define ST_MEM(sz, d, o, i)	INSN(BPF_ST | BPF_MEM | (sz), d, 0, o, i)
#define STX_XADD(sz, d, s, o)	INSN(BPF_STX | BPF_XADD | (sz), d, s, o, 0)
#define JMP_IMM(op, d, i, o)	INSN(BPF_JMP | (op) | BPF_K, d, 0, o, i)
#define ALU64_REG(op, d, s)	INSN(BPF_ALU64 | (op) | BPF_X, d, s, 0, 0)
#define ALU32_REG(op, d, s)	INSN(BPF_ALU | (op) | BPF_X, d, s, 0, 0)
/* two-insn 64-bit immediate load */
#define LD_IMM64(d, v)		INSN(BPF_LD | BPF_DW | BPF_IMM, d, 0, 0, (uint32_t)(v)), \
				INSN(0, 0, 0, 0, (uint32_t)((uint64_t)(v) >> 32))
#define CALL(f)			INSN(BPF_JMP | BPF_CALL, 0, 0, 0, f)
#define EXIT()			INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
/* two-insn 64-bit map fd load */
#define LD_MAP_FD(d, fd)	INSN(BPF_LD | BPF_DW | BPF_IMM, d, BPF_PSEUDO_MAP_FD, 0, fd), INSN(0, 0, 0, 0, 0)

static int map_create(int type, int ksz, int vsz, int n)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_type = type;
	a.key_size = ksz;
	a.value_size = vsz;
	a.max_entries = n;
	return sys_bpf(BPF_MAP_CREATE, &a);
}

static int map_update(int fd, const void *k, const void *v, uint64_t flags)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_fd = fd;
	a.key = (uintptr_t)k;
	a.value = (uintptr_t)v;
	a.flags = flags;
	return sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
}

static int map_lookup(int fd, const void *k, void *v)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_fd = fd;
	a.key = (uintptr_t)k;
	a.value = (uintptr_t)v;
	return sys_bpf(BPF_MAP_LOOKUP_ELEM, &a);
}

static uint64_t arr_get(int fd, uint32_t k)
{
	uint64_t v = ~0ULL;

	map_lookup(fd, &k, &v);
	return v;
}

static void arr_set(int fd, uint32_t k, uint64_t v)
{
	map_update(fd, &k, &v, BPF_ANY);
}

static char vlog[65536];

static int prog_load(int type, const struct bpf_insn *insns, int n, const char *name)
{
	union bpf_attr a;
	int fd;

	memset(&a, 0, sizeof(a));
	a.prog_type = type;
	a.insns = (uintptr_t)insns;
	a.insn_cnt = n;
	a.license = (uintptr_t)"GPL";
	a.log_buf = (uintptr_t)vlog;
	a.log_size = sizeof(vlog);
	a.log_level = 1;
	strncpy(a.prog_name, name, sizeof(a.prog_name) - 1);
	vlog[0] = 0;
	fd = sys_bpf(BPF_PROG_LOAD, &a);
	if (fd < 0)
		printf("  load %s: %s\n  verifier log: %.2000s\n", name, strerror(errno), vlog);
	return fd;
}

static int obj_pin(int fd, const char *path)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.bpf_fd = fd;
	a.pathname = (uintptr_t)path;
	return sys_bpf(BPF_OBJ_PIN, &a);
}

static int obj_get(const char *path, uint32_t flags)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.pathname = (uintptr_t)path;
	a.file_flags = flags;
	return sys_bpf(BPF_OBJ_GET, &a);
}

static int prog_attach(int prog, int target, int type, int flags)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.target_fd = target;
	a.attach_bpf_fd = prog;
	a.attach_type = type;
	a.attach_flags = flags;
	return sys_bpf(BPF_PROG_ATTACH, &a);
}

static int prog_detach(int target, int type)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.target_fd = target;
	a.attach_type = type;
	return sys_bpf(BPF_PROG_DETACH, &a);
}

/* loopback UDP pair: rx bound to 127.0.0.1:port, tx connected to it */
static int udp_pair(int *rx, int *tx)
{
	struct sockaddr_in sa = { .sin_family = AF_INET };
	socklen_t len = sizeof(sa);
	struct timeval tv = { 0, 200000 };

	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	*rx = socket(AF_INET, SOCK_DGRAM, 0);
	*tx = socket(AF_INET, SOCK_DGRAM, 0);
	if (*rx < 0 || *tx < 0)
		return -1;
	if (bind(*rx, (struct sockaddr *)&sa, sizeof(sa)))
		return -1;
	getsockname(*rx, (struct sockaddr *)&sa, &len);
	setsockopt(*rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return connect(*tx, (struct sockaddr *)&sa, sizeof(sa));
}

static int send_recv(int rx, int tx, int n)
{
	char buf[64];
	int i, got = 0;

	for (i = 0; i < n; i++)
		if (send(tx, "bpftest-payload", 15, 0) < 0)
			return -errno;
	for (i = 0; i < n; i++)
		if (recv(rx, buf, sizeof(buf), 0) > 0)
			got++;
	return got;
}

static uint64_t sock_cookie(int fd)
{
	uint64_t c = 0;
	socklen_t l = sizeof(c);

	if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &c, &l))
		return 0;
	return c;
}

/* program: arr[0] += 1; arr[1] = socket cookie; arr[2] = socket uid; return @ret */
static int load_counter_prog2(int type, int mapfd, int ret, int with_ids, int atomic, const char *name)
{
	struct bpf_insn p[] = {
		MOV64_REG(BPF_REG_6, BPF_REG_1),		/* r6 = ctx */
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),		/* key 0 */
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, mapfd),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 2),
		MOV64_IMM(BPF_REG_1, 1),
		STX_XADD(BPF_DW, BPF_REG_0, BPF_REG_1, 0),
		/* with_ids: cookie -> arr[1], uid -> arr[2] */
		JMP_IMM(BPF_JEQ, BPF_REG_6, 0, 0),		/* placeholder, patched below */
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		CALL(BPF_FUNC_get_socket_cookie),
		STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -16),
		ST_MEM(BPF_W, BPF_REG_10, -4, 1),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -16),
		MOV64_IMM(BPF_REG_4, BPF_ANY),
		LD_MAP_FD(BPF_REG_1, mapfd),
		CALL(BPF_FUNC_map_update_elem),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		CALL(BPF_FUNC_get_socket_uid),
		STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -16),
		ST_MEM(BPF_W, BPF_REG_10, -4, 2),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -16),
		MOV64_IMM(BPF_REG_4, BPF_ANY),
		LD_MAP_FD(BPF_REG_1, mapfd),
		CALL(BPF_FUNC_map_update_elem),
		MOV64_IMM(BPF_REG_0, ret),
		EXIT(),
	};
	int n = sizeof(p) / sizeof(p[0]);

	/* atomic=0 (with_ids only): count with load/add/store instead of XADD,
	 * using the placeholder slot for the store. The arm32 JIT has no
	 * atomics, so a program with XADD runs in the interpreter. */
	if (!atomic && with_ids) {
		p[7] = JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 3);
		p[8] = LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 0);
		p[9] = ALU64_IMM(BPF_ADD, BPF_REG_1, 1);
		p[10] = STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 0);
		return prog_load(type, p, n, name);
	}
	/* insn 10 is the placeholder; without ids end the program there (the
	 * verifier rejects unreachable instructions, so no jump over them) */
	if (with_ids) {
		p[10] = MOV64_IMM(BPF_REG_0, 0);
	} else {
		p[10] = MOV64_IMM(BPF_REG_0, ret);
		p[11] = EXIT();
		n = 12;
	}
	return prog_load(type, p, n, name);
}

static int load_counter_prog(int type, int mapfd, int ret, int with_ids, const char *name)
{
	return load_counter_prog2(type, mapfd, ret, with_ids, 1, name);
}

static void t_maps(void)
{
	uint64_t k = 7, v = 42, out = 0, next = 0;
	union bpf_attr a;
	int fd = map_create(BPF_MAP_TYPE_HASH, 8, 8, 16);

	check(fd >= 0, "hash map create (%s)", fd < 0 ? strerror(errno) : "ok");
	if (fd < 0)
		return;
	check(map_update(fd, &k, &v, BPF_NOEXIST) == 0, "hash update");
	check(map_update(fd, &k, &v, BPF_NOEXIST) < 0 && errno == EEXIST, "hash update NOEXIST on existing -> EEXIST");
	check(map_lookup(fd, &k, &out) == 0 && out == 42, "hash lookup = %llu", (unsigned long long)out);
	memset(&a, 0, sizeof(a));
	a.map_fd = fd;
	a.key = 0;
	a.next_key = (uintptr_t)&next;
	check(sys_bpf(BPF_MAP_GET_NEXT_KEY, &a) == 0 && next == 7, "hash get_next_key (first) = %llu", (unsigned long long)next);
	memset(&a, 0, sizeof(a));
	a.map_fd = fd;
	a.key = (uintptr_t)&k;
	check(sys_bpf(BPF_MAP_DELETE_ELEM, &a) == 0, "hash delete");
	check(map_lookup(fd, &k, &out) < 0 && errno == ENOENT, "hash lookup after delete -> ENOENT");
	close(fd);

	fd = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	check(fd >= 0, "array map create");
	if (fd >= 0) {
		arr_set(fd, 3, 99);
		check(arr_get(fd, 3) == 99, "array update/lookup");
		close(fd);
	}
	fd = map_create(BPF_MAP_TYPE_LPM_TRIE, 8, 8, 4);
	check(fd < 0, "LPM trie without BPF_F_NO_PREALLOC rejected (upstream semantics)");
	if (fd >= 0)
		close(fd);
}

static void t_socket_filter(void)
{
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int prog, rx, tx, got, one = 1;
	uint64_t ck;

	if (map < 0 || udp_pair(&rx, &tx)) {
		check(0, "socket filter setup");
		return;
	}
	prog = load_counter_prog(BPF_PROG_TYPE_SOCKET_FILTER, map, 0xffff, 1, "t_sockf");
	check(prog >= 0, "SOCKET_FILTER load (map ops, cookie, uid helpers)");
	if (prog < 0)
		return;
	check(setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog)) == 0, "SO_ATTACH_BPF");
	got = send_recv(rx, tx, 3);
	ck = sock_cookie(rx);
	check(got == 3, "packets pass the eBPF socket filter (%d/3)", got);
	check(arr_get(map, 0) == 3, "eBPF socket filter ran 3 times (%llu)", (unsigned long long)arr_get(map, 0));
	check(ck != 0, "SO_COOKIE = %llu", (unsigned long long)ck);
	check(arr_get(map, 1) == ck, "bpf_get_socket_cookie() == SO_COOKIE (%llu)", (unsigned long long)arr_get(map, 1));
	check(arr_get(map, 2) == getuid(), "bpf_get_socket_uid() == uid (%llu)", (unsigned long long)arr_get(map, 2));
	check(sock_cookie(rx) == ck && sock_cookie(tx) != ck && sock_cookie(tx) != 0, "cookies stable and unique");
	(void)one;
	close(rx);
	close(tx);
	close(prog);
	close(map);
}

static void t_classic_filter(void)
{
	struct sock_filter drop[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
	struct sock_filter pass[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),	/* A = skb->len */
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 1000, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0),
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
	};
	struct sock_fprog fd_ = { 1, drop }, fp = { 4, pass };
	struct sock_filter got_f[8];
	socklen_t gl = sizeof(got_f) / sizeof(got_f[0]);
	int rx, tx, got;

	if (udp_pair(&rx, &tx)) {
		check(0, "classic filter setup");
		return;
	}
	check(setsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, &fd_, sizeof(fd_)) == 0, "classic SO_ATTACH_FILTER (drop all)");
	got = send_recv(rx, tx, 2);
	check(got == 0, "classic drop-all filter drops (%d received)", got);
	check(setsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)) == 0, "classic SO_ATTACH_FILTER (len check)");
	got = send_recv(rx, tx, 2);
	check(got == 2, "classic len filter passes (%d/2)", got);
	/* SO_GET_FILTER returns the original classic program (gl counts insns) */
	check(getsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, got_f, &gl) == 0 && gl == 4 &&
	      got_f[1].k == 1000, "SO_GET_FILTER returns the original program (%u insns)", gl);
	{
		int dummy = 0;	/* sock_setsockopt() needs optlen >= sizeof(int) */

		check(setsockopt(rx, SOL_SOCKET, SO_DETACH_FILTER, &dummy, sizeof(dummy)) == 0, "SO_DETACH_FILTER");
	}
	close(rx);
	close(tx);
}

static int mounted_as(const char *dir, long magic)
{
	struct statfs s;

	return statfs(dir, &s) == 0 && s.f_type == magic;
}

static void t_bpffs(void)
{
	const char *dir = "/sys/fs/bpf", *pin = "/sys/fs/bpf/bpftest_map";
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 2), ro, rw;
	uint32_t k = 0;
	uint64_t v = 5;

	if (!mounted_as(dir, BPF_FS_MAGIC))
		mount("bpf", dir, "bpf", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL);
	check(mounted_as(dir, BPF_FS_MAGIC), "bpffs mounted at /sys/fs/bpf");
	unlink(pin);
	check(obj_pin(map, pin) == 0, "BPF_OBJ_PIN map (%s)", strerror(errno));
	ro = obj_get(pin, BPF_F_RDONLY);
	check(ro >= 0, "BPF_OBJ_GET BPF_F_RDONLY");
	check(ro >= 0 && map_lookup(ro, &k, &v) == 0, "lookup through read-only fd");
	errno = 0;
	check(ro >= 0 && map_update(ro, &k, &v, BPF_ANY) < 0 && errno == EPERM, "update through read-only fd -> EPERM (%s)", strerror(errno));
	rw = obj_get(pin, 0);
	v = 77;
	check(rw >= 0 && map_update(rw, &k, &v, BPF_ANY) == 0 && arr_get(map, 0) == 77, "update through pinned read-write fd");
	check(chmod(pin, 0440) == 0 && chown(pin, 1000, 3003) == 0, "chmod/chown pinned object (bpfloader does this)");
	check(unlink(pin) == 0, "unlink pin");
	close(ro);
	close(rw);
	close(map);
}

static const char *cg2;

static void t_cgroup_bpf(void)
{
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int map2 = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int cg, in, out, deny, rx, tx, got;
	char sub[256];
	union bpf_attr q;
	uint32_t ids[4];

	cg = open(cg2, O_DIRECTORY | O_RDONLY);
	check(cg >= 0, "open cgroup2 root %s", cg2);
	if (cg < 0 || map < 0 || map2 < 0)
		return;
	in = load_counter_prog(BPF_PROG_TYPE_CGROUP_SKB, map, 1, 1, "t_cg_in");
	out = load_counter_prog(BPF_PROG_TYPE_CGROUP_SKB, map2, 1, 1, "t_cg_out");
	check(in >= 0 && out >= 0, "CGROUP_SKB load");
	if (in < 0 || out < 0)
		return;
	check(prog_attach(in, cg, BPF_CGROUP_INET_INGRESS, 0) == 0, "attach INGRESS to cgroup2 root (%s)", strerror(errno));
	check(prog_attach(out, cg, BPF_CGROUP_INET_EGRESS, 0) == 0, "attach EGRESS to cgroup2 root (%s)", strerror(errno));
	udp_pair(&rx, &tx);
	got = send_recv(rx, tx, 5);
	check(got == 5, "traffic passes with allow programs (%d/5)", got);
	check(arr_get(map, 0) >= 5, "ingress program counted %llu packets", (unsigned long long)arr_get(map, 0));
	check(arr_get(map2, 0) >= 5, "egress program counted %llu packets", (unsigned long long)arr_get(map2, 0));
	check(arr_get(map, 2) == getuid() && arr_get(map2, 2) == getuid(),
	      "socket uid seen by ingress/egress programs (%llu/%llu)",
	      (unsigned long long)arr_get(map, 2), (unsigned long long)arr_get(map2, 2));
	check(arr_get(map2, 1) == sock_cookie(tx) || arr_get(map2, 1) == sock_cookie(rx),
	      "egress cookie matches a socket of the pair");
	memset(&q, 0, sizeof(q));
	q.query.target_fd = cg;
	q.query.attach_type = BPF_CGROUP_INET_EGRESS;
	q.query.prog_ids = (uintptr_t)ids;
	q.query.prog_cnt = 4;
	check(sys_bpf(BPF_PROG_QUERY, &q) == 0 && q.query.prog_cnt == 1, "BPF_PROG_QUERY reports 1 egress program");
	/* re-attach (netd restart path): replaces */
	check(prog_attach(out, cg, BPF_CGROUP_INET_EGRESS, 0) == 0, "re-attach replaces");
	/* deny program */
	deny = load_counter_prog(BPF_PROG_TYPE_CGROUP_SKB, map2, 0, 0, "t_cg_deny");
	check(deny >= 0 && prog_attach(deny, cg, BPF_CGROUP_INET_EGRESS, 0) == 0, "attach deny-all egress");
	errno = 0;
	got = send(tx, "x", 1, 0);
	check(got < 0 && errno == EPERM, "egress drop -> send() EPERM (%s)", strerror(errno));
	check(prog_detach(cg, BPF_CGROUP_INET_INGRESS) == 0 && prog_detach(cg, BPF_CGROUP_INET_EGRESS) == 0, "detach both");
	check(prog_detach(cg, BPF_CGROUP_INET_EGRESS) < 0 && errno == ENOENT, "detach again -> ENOENT");
	arr_set(map, 0, 0);
	got = send_recv(rx, tx, 3);
	check(got == 3 && arr_get(map, 0) == 0, "after detach traffic flows and programs no longer run");
	/* attach to a child cgroup is not supported */
	snprintf(sub, sizeof(sub), "%s/bpftest_sub", cg2);
	mkdir(sub, 0755);
	{
		int s = open(sub, O_DIRECTORY | O_RDONLY);
		check(s >= 0 && prog_attach(in, s, BPF_CGROUP_INET_INGRESS, 0) < 0 && errno == EOPNOTSUPP,
		      "attach to a non-root cgroup -> EOPNOTSUPP");
		close(s);
	}
	rmdir(sub);
	check(prog_attach(in, open("/proc", O_RDONLY | O_DIRECTORY), BPF_CGROUP_INET_INGRESS, 0) < 0 && errno == EBADF,
	      "attach to a non-cgroup2 fd -> EBADF");
	close(rx);
	close(tx);
	close(in);
	close(out);
	close(deny);
	close(map);
	close(map2);
	close(cg);
}

static void t_cgroup2_groups(void)
{
	char d1[256], d2[256], f[300], buf[256];
	pid_t child;
	int fd, n, st;

	check(mounted_as(cg2, CGROUP2_SUPER_MAGIC), "cgroup2 mount reports CGROUP2_SUPER_MAGIC");
	snprintf(d1, sizeof(d1), "%s/uid_99999", cg2);
	child = fork();
	if (!child) {
		pause();
		_exit(0);
	}
	snprintf(d2, sizeof(d2), "%s/pid_%d", d1, child);
	check(mkdir(d1, 0750) == 0 || errno == EEXIST, "mkdir uid_99999");
	check(mkdir(d2, 0750) == 0, "mkdir pid_%d", child);
	check(chown(d1, 1000, 1000) == 0, "chown process-group dir");
	snprintf(f, sizeof(f), "%s/cgroup.procs", d2);
	fd = open(f, O_WRONLY);
	n = snprintf(buf, sizeof(buf), "%d", child);
	check(fd >= 0 && write(fd, buf, n) == n, "write pid to cgroup.procs");
	close(fd);
	snprintf(f, sizeof(f), "/proc/%d/cgroup", child);
	fd = open(f, O_RDONLY);
	n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : 0;
	buf[n > 0 ? n : 0] = 0;
	close(fd);
	{
		char want[64];

		snprintf(want, sizeof(want), "0::/uid_99999/pid_%d\n", child);
		check(strstr(buf, want) != NULL, "/proc/<pid>/cgroup has \"0::/uid_99999/pid_%d\"", child);
	}
	snprintf(f, sizeof(f), "%s/cgroup.procs", d2);
	fd = open(f, O_RDONLY);
	n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : 0;
	buf[n > 0 ? n : 0] = 0;
	close(fd);
	check(atoi(buf) == child, "cgroup.procs lists the child (%s)", buf);
	check(rmdir(d2) < 0 && errno == EBUSY, "rmdir busy group -> EBUSY");
	kill(child, SIGKILL);
	waitpid(child, &st, 0);
	check(rmdir(d2) == 0 && rmdir(d1) == 0, "rmdir after the process exited");
}

static void t_sched_cls(void)
{
	/* exercises tc helpers clatd/tethering programs use: csum_diff, l3_csum_replace,
	 * csum_update, skb_change_proto, skb_change_head, skb_store_bytes, redirect */
	struct bpf_insn p[] = {
		MOV64_REG(BPF_REG_6, BPF_REG_1),
		ST_MEM(BPF_DW, BPF_REG_10, -8, 0),
		ST_MEM(BPF_DW, BPF_REG_10, -16, 0),
		MOV64_REG(BPF_REG_1, BPF_REG_10),		/* clatd style: two stack buffers */
		ALU64_IMM(BPF_ADD, BPF_REG_1, -16),
		MOV64_IMM(BPF_REG_2, 8),
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -8),
		MOV64_IMM(BPF_REG_4, 8),
		MOV64_IMM(BPF_REG_5, 0),
		CALL(BPF_FUNC_csum_diff),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_REG(BPF_REG_2, BPF_REG_0),
		CALL(BPF_FUNC_csum_update),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_IMM(BPF_REG_2, 24),
		MOV64_IMM(BPF_REG_3, 0),
		MOV64_IMM(BPF_REG_4, 0),
		MOV64_IMM(BPF_REG_5, 2),
		CALL(BPF_FUNC_l3_csum_replace),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_IMM(BPF_REG_2, 0x86dd),
		MOV64_IMM(BPF_REG_3, 0),
		CALL(BPF_FUNC_skb_change_proto),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_IMM(BPF_REG_2, 14),
		MOV64_IMM(BPF_REG_3, 0),
		CALL(BPF_FUNC_skb_change_head),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_IMM(BPF_REG_2, 0),
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -8),
		MOV64_IMM(BPF_REG_4, 4),
		MOV64_IMM(BPF_REG_5, 0),
		CALL(BPF_FUNC_skb_store_bytes),
		MOV64_IMM(BPF_REG_1, 1),
		MOV64_IMM(BPF_REG_2, 0),
		CALL(BPF_FUNC_redirect),
		EXIT(),
	};
	int fd = prog_load(BPF_PROG_TYPE_SCHED_CLS, p, sizeof(p) / sizeof(p[0]), "t_cls");

	check(fd >= 0, "SCHED_CLS load with clat/tethering helpers");
	close(fd);
}

static void t_xt_bpf(void)
{
	const char *pin = "/sys/fs/bpf/bpftest_xt", *pin_cls = "/sys/fs/bpf/bpftest_xt_cls";
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int prog = load_counter_prog(BPF_PROG_TYPE_SOCKET_FILTER, map, 1, 0, "t_xt");
	struct bpf_insn ret1[] = { MOV64_IMM(BPF_REG_0, 0), EXIT() };
	int cls = prog_load(BPF_PROG_TYPE_SCHED_CLS, ret1, 2, "t_xt_cls");
	int rx, tx, got, rc;
	char cmd[256];

	unlink(pin);
	unlink(pin_cls);
	check(prog >= 0 && obj_pin(prog, pin) == 0, "pin socket filter for xt_bpf");
	check(cls >= 0 && obj_pin(cls, pin_cls) == 0, "pin a SCHED_CLS program");
	snprintf(cmd, sizeof(cmd), "iptables -w -I OUTPUT -o lo -p udp -m bpf --object-pinned %s 2>&1", pin);
	rc = system(cmd);
	check(rc == 0, "iptables -m bpf --object-pinned (xt_bpf revision 1)");
	udp_pair(&rx, &tx);
	got = send_recv(rx, tx, 4);
	check(got == 4 && arr_get(map, 0) >= 4, "xt_bpf program ran for %llu packets", (unsigned long long)arr_get(map, 0));
	snprintf(cmd, sizeof(cmd), "iptables -w -D OUTPUT -o lo -p udp -m bpf --object-pinned %s 2>&1", pin);
	system(cmd);
	snprintf(cmd, sizeof(cmd), "iptables -w -I OUTPUT -o lo -m bpf --object-pinned %s >/dev/null 2>&1", pin_cls);
	rc = system(cmd);
	check(rc != 0, "xt_bpf refuses a pinned program of the wrong type");
	if (rc == 0) {
		snprintf(cmd, sizeof(cmd), "iptables -w -D OUTPUT -o lo -m bpf --object-pinned %s", pin_cls);
		system(cmd);
	}
	unlink(pin);
	unlink(pin_cls);
	close(rx);
	close(tx);
	close(prog);
	close(cls);
	close(map);
}

static void t_seccomp(void)
{
	/* errno for getppid, kill for getpgid(12345), allow the rest */
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40000028 /* AUDIT_ARCH_ARM */, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 42),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpgid, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 12345, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { sizeof(f) / sizeof(f[0]), f };
	int st;
	pid_t c = fork();

	if (!c) {
		long r;

		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
			_exit(10);
		r = syscall(__NR_getppid);
		if (!(r == -1 && errno == 42))
			_exit(11);
		if (getpid() <= 0)	/* allowed */
			_exit(12);
		syscall(__NR_getpgid, 12345);	/* killed */
		_exit(13);
	}
	waitpid(c, &st, 0);
	check(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS,
	      "seccomp on eBPF: ERRNO, ALLOW, arg match and KILL (status 0x%x)", st);
	/* too long a filter is refused, a bad load offset is refused */
	{
		struct sock_filter bad[] = {
			BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 1),	/* unaligned */
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog bp = { 2, bad };

		c = fork();
		if (!c) {
			prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
			_exit(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &bp) == -1 && errno == EINVAL ? 0 : 1);
		}
		waitpid(c, &st, 0);
		check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "seccomp refuses an unaligned seccomp_data load");
	}
}

static void t_misc(void)
{
	char buf[16] = { 0 };
	int fd = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_RDONLY);

	check(fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0, "kernel.unprivileged_bpf_disabled = %s", buf);
	close(fd);
	{
		/* a non-zero tail beyond the kernel's bpf_attr must be refused */
		union { union bpf_attr a; char raw[512]; } u;
		int fd;

		memset(&u, 0, sizeof(u));
		u.a.map_type = BPF_MAP_TYPE_ARRAY;
		u.a.key_size = 4;
		u.a.value_size = 4;
		u.a.max_entries = 1;
		fd = syscall(NR_bpf, BPF_MAP_CREATE, &u, sizeof(u));
		check(fd >= 0, "large zero-padded attr accepted");
		close(fd);
		u.raw[400] = 1;
		check(syscall(NR_bpf, BPF_MAP_CREATE, &u, sizeof(u)) < 0 && errno == E2BIG,
		      "non-zero attr tail refused with E2BIG");
	}
}


/* debug: lookup key 0, record the returned pointer in arr[3], then add 1 at it
 * with mode 0 = plain load/add/store, 1 = XADD W, 2 = XADD DW */
static void t_debug_inc(int mode)
{
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4), prog, rx, tx, n, got;
	/* mode 3: arr[3] = lookup(key0) ? 2 : 1 */
	struct bpf_insn flag[] = {
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_lookup_elem),
		MOV64_IMM(BPF_REG_8, 1),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 1),
		MOV64_IMM(BPF_REG_8, 2),
		STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_8, -16),
		ST_MEM(BPF_W, BPF_REG_10, -4, 3),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -16),
		MOV64_IMM(BPF_REG_4, BPF_ANY),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_update_elem),
		MOV64_IMM(BPF_REG_0, 0xffff),
		EXIT(),
	};
	/* modes 0-2: arr[0] += 1 via plain RMW / XADD W / XADD DW */
	struct bpf_insn inc[] = {
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 4),
		MOV64_IMM(BPF_REG_1, 1),
		LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_2, BPF_REG_1, 0, 0),
		STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_2, 0),
		MOV64_IMM(BPF_REG_0, 0xffff),
		EXIT(),
	};
	struct bpf_insn *p = mode == 3 ? flag : inc;

	n = mode == 3 ? sizeof(flag) / sizeof(flag[0]) : sizeof(inc) / sizeof(inc[0]);
	if (mode == 1 || mode == 2) {
		inc[8] = STX_XADD(mode == 1 ? BPF_W : BPF_DW, BPF_REG_0, BPF_REG_1, 0);
		inc[9] = MOV64_IMM(BPF_REG_2, 0);
		inc[10] = MOV64_IMM(BPF_REG_2, 0);
	}
	prog = prog_load(BPF_PROG_TYPE_SOCKET_FILTER, p, n, "t_dbg");
	udp_pair(&rx, &tx);
	setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog));
	got = send_recv(rx, tx, 3);
	printf("debug mode %d: load=%d got=%d arr0=0x%llx arr3=0x%llx\n",
	       mode, prog, got, (unsigned long long)arr_get(map, 0), (unsigned long long)arr_get(map, 3));
	close(rx); close(tx); close(prog); close(map);
}

/* ---------------- JIT ---------------- */
static int prog_jited_len(int fd)
{
	struct bpf_prog_info info;
	union bpf_attr a;

	memset(&info, 0, sizeof(info));
	memset(&a, 0, sizeof(a));
	a.info.bpf_fd = fd;
	a.info.info_len = sizeof(info);
	a.info.info = (uintptr_t)&info;
	if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a))
		return -1;
	return info.jited_prog_len;
}

static long read_long(const char *path)
{
	char buf[32] = { 0 };
	int fd = open(path, O_RDONLY);
	long v = -1;

	if (fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0)
		v = atol(buf);
	if (fd >= 0)
		close(fd);
	return v;
}

static void write_str(const char *path, const char *v)
{
	int fd = open(path, O_WRONLY);

	if (fd >= 0) {
		write(fd, v, strlen(v));
		close(fd);
	}
}

static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

/* ns per getppid() with a seccomp filter of ~@n instructions (allow-all) */
static double seccomp_cost2(int n, int iters, int jge);

static double seccomp_cost(int n, int iters)
{
	return seccomp_cost2(n, iters, 0);
}

static double seccomp_cost2(int n, int iters, int jge)
{
	int pfd[2], st;
	double r = -1;
	pid_t c;

	if (pipe(pfd))
		return -1;
	c = fork();
	if (!c) {
		struct sock_filter *f = calloc(2 * n + 4, sizeof(*f));
		struct sock_fprog prog;
		double t0, t1;
		int i, k = 0;

		f[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
		/* compare chain against syscall numbers that never match, like an app policy */
		for (i = 0; i < n; i++) {
			if (!jge) {
				f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9000 + i, 0, 0);
				continue;
			}
			/* "if (nr >= K) fall through to the deny, else skip it": jt = 0,
			 * the shape genseccomp emits; the kernel converts it to JLT */
			f[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 9000 + i, 0, 1);
			f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
		}
		f[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
		prog.len = k;
		prog.filter = f;
		if (n && (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)))
			_exit(1);
		for (i = 0; i < 1000; i++)
			syscall(__NR_getppid);
		t0 = now_ns();
		for (i = 0; i < iters; i++)
			syscall(__NR_getppid);
		t1 = now_ns();
		r = (t1 - t0) / iters;
		write(pfd[1], &r, sizeof(r));
		_exit(0);
	}
	close(pfd[1]);
	if (read(pfd[0], &r, sizeof(r)) != sizeof(r))
		r = -1;
	close(pfd[0]);
	waitpid(c, &st, 0);
	return r;
}

static void t_jit(void)
{
	long en = read_long("/proc/sys/net/core/bpf_jit_enable");
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int prog, jl, rx, tx, got;

	printf("info: net.core.bpf_jit_enable=%ld bpf_jit_harden=%ld\n", en,
	       read_long("/proc/sys/net/core/bpf_jit_harden"));
	if (en < 0) {
		printf("info: no BPF JIT in this kernel\n");
		return;
	}
	check(en == 1, "BPF JIT enabled by default");
	prog = load_counter_prog(BPF_PROG_TYPE_SOCKET_FILTER, map, 0xffff, 1, "t_jit_xadd");
	jl = prog >= 0 ? prog_jited_len(prog) : -1;
	check(jl > 0, "program with XADD is JIT compiled (%d bytes)", jl);
	if (prog >= 0)
		close(prog);
	prog = load_counter_prog2(BPF_PROG_TYPE_SOCKET_FILTER, map, 0xffff, 1, 0, "t_jit");
	jl = prog >= 0 ? prog_jited_len(prog) : -1;
	check(jl > 0, "socket filter (map + helpers, no XADD) is JIT compiled (%d bytes)", jl);
	udp_pair(&rx, &tx);
	setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog));
	got = send_recv(rx, tx, 5);
	check(got == 5 && arr_get(map, 0) == 5 && arr_get(map, 1) == sock_cookie(rx) &&
	      arr_get(map, 2) == getuid(), "JIT code: counter, cookie and uid helpers correct");
	close(rx); close(tx); close(prog); close(map);
	{
		double base = seccomp_cost(0, 200000), j100, i100;

		j100 = seccomp_cost(100, 200000);
		write_str("/proc/sys/net/core/bpf_jit_enable", "0");
		i100 = seccomp_cost(100, 200000);
		write_str("/proc/sys/net/core/bpf_jit_enable", "1");
		printf("info: getppid() %.0f ns without seccomp; +100-insn filter: %.0f ns JIT, %.0f ns interpreter\n",
		       base, j100, i100);
		check(j100 > 0 && i100 > 0 && j100 < i100, "seccomp filter is cheaper with the JIT");
		/* JGE with jt = 0 (-> JLT): before JLT/JLE support this ran
		 * interpreted even with the JIT on */
		j100 = seccomp_cost2(100, 200000, 1);
		write_str("/proc/sys/net/core/bpf_jit_enable", "0");
		i100 = seccomp_cost2(100, 200000, 1);
		write_str("/proc/sys/net/core/bpf_jit_enable", "1");
		printf("info: genseccomp-style JGE filter (100 compares): %.0f ns JIT, %.0f ns interpreter\n",
		       j100, i100);
		check(j100 > 0 && i100 > 0 && j100 * 3 < i100,
		      "JGE (jt 0) seccomp filter runs JIT compiled (>3x cheaper)");
	}
}

/* ---------------- XADD / 64-bit div ---------------- */
struct xadd_arg {
	int prog, n, got;
};

static void *xadd_worker(void *p)
{
	struct xadd_arg *a = p;
	char buf[64];
	int rx, tx, i;

	if (udp_pair(&rx, &tx) ||
	    setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &a->prog, sizeof(a->prog)))
		return NULL;
	/* lockstep so the receive queue never fills (a full queue drops
	 * before the filter runs, and the count would not be exact) */
	for (i = 0; i < a->n; i++) {
		if (send(tx, "x", 1, 0) == 1 && recv(rx, buf, sizeof(buf), 0) > 0)
			a->got++;
	}
	close(rx);
	close(tx);
	return NULL;
}

/* 4 threads, one counter: returns counter - packets (0 = no lost updates) */
static long xadd_smp(int atomic, int *total)
{
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int prog = load_counter_prog2(BPF_PROG_TYPE_SOCKET_FILTER, map, 0xffff, 1, atomic,
				      atomic ? "t_xadd_smp" : "t_plain_smp");
	struct xadd_arg a[4];
	pthread_t th[4];
	long d;
	int i;

	*total = 0;
	if (map < 0 || prog < 0)
		return -1000000;
	for (i = 0; i < 4; i++) {
		a[i].prog = prog;
		a[i].n = 20000;
		a[i].got = 0;
		pthread_create(&th[i], NULL, xadd_worker, &a[i]);
	}
	for (i = 0; i < 4; i++) {
		pthread_join(th[i], NULL);
		*total += a[i].got;
	}
	d = (long)arr_get(map, 0) - *total;
	close(prog);
	close(map);
	return d;
}

static int load_div_prog(int map)
{
	struct bpf_insn p[] = {
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JNE, BPF_REG_0, 0, 2),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
		MOV64_REG(BPF_REG_7, BPF_REG_0),
		LD_IMM64(BPF_REG_1, 0x123456789abcdef0ULL),
		MOV64_IMM(BPF_REG_2, 0x10001),
		MOV64_IMM(BPF_REG_4, 0),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_REG(BPF_DIV, BPF_REG_3, BPF_REG_2),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 0),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_REG(BPF_MOD, BPF_REG_3, BPF_REG_2),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 8),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_IMM(BPF_DIV, BPF_REG_3, 7),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 16),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_IMM(BPF_MOD, BPF_REG_3, 7),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 24),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_REG(BPF_DIV, BPF_REG_3, BPF_REG_4),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 32),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU64_REG(BPF_MOD, BPF_REG_3, BPF_REG_4),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 40),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU32_REG(BPF_DIV, BPF_REG_3, BPF_REG_4),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 48),
		MOV64_REG(BPF_REG_3, BPF_REG_1), ALU32_REG(BPF_MOD, BPF_REG_3, BPF_REG_4),
		STX_MEM(BPF_DW, BPF_REG_7, BPF_REG_3, 56),
		MOV64_IMM(BPF_REG_0, 0xffff),
		EXIT(),
	};

	return prog_load(BPF_PROG_TYPE_SOCKET_FILTER, p, sizeof(p) / sizeof(p[0]), "t_div64");
}

/* run the div program once; returns its JIT length, fills r[8] */
static int run_div(uint64_t r[8])
{
	int map = map_create(BPF_MAP_TYPE_ARRAY, 4, 64, 1);
	int prog = map >= 0 ? load_div_prog(map) : -1;
	int rx, tx, jl = -1, k = 0;
	uint64_t v[8];

	memset(r, 0xa5, 8 * sizeof(r[0]));
	if (prog >= 0 && !udp_pair(&rx, &tx)) {
		jl = prog_jited_len(prog);
		setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog));
		send_recv(rx, tx, 1);
		if (!map_lookup(map, &k, v))
			memcpy(r, v, sizeof(v));
		close(rx);
		close(tx);
	}
	if (prog >= 0)
		close(prog);
	if (map >= 0)
		close(map);
	return jl;
}

/* XADD DW through a pointer built by the given insns (between lookup and xadd) */
static int load_xadd_variant(int map, const struct bpf_insn *mid, int nmid, int off, const char *name)
{
	struct bpf_insn p[32];
	struct bpf_insn head[] = {
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JNE, BPF_REG_0, 0, 2),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
		MOV64_REG(BPF_REG_1, BPF_REG_0),
	};
	int n = 0, i;

	for (i = 0; i < (int)(sizeof(head) / sizeof(head[0])); i++)
		p[n++] = head[i];
	for (i = 0; i < nmid; i++)
		p[n++] = mid[i];
	p[n++] = MOV64_IMM(BPF_REG_3, 1);
	p[n++] = STX_XADD(BPF_DW, BPF_REG_1, BPF_REG_3, off);
	p[n++] = MOV64_IMM(BPF_REG_0, 0xffff);
	p[n++] = EXIT();
	return prog_load(BPF_PROG_TYPE_SOCKET_FILTER, p, n, name);
}

static void t_xadd(void)
{
	uint64_t a = 0x123456789abcdef0ULL, jr[8], ir[8];
	const uint64_t want[8] = { a / 0x10001, a % 0x10001, a / 7, a % 7, 0, a, 0, (uint32_t)a };
	int total, jl, map, prog, rx, tx;
	long lost;

	if (read_long("/proc/sys/net/core/bpf_jit_enable") != 1) {
		printf("info: JIT off, skipping XADD/div JIT tests\n");
		return;
	}
	lost = xadd_smp(1, &total);
	check(total > 70000 && lost == 0, "XADD counter exact under 4-CPU contention (%d packets, %ld lost)",
	      total, -lost);
	lost = xadd_smp(0, &total);
	printf("info: same with a plain load/add/store counter: %d packets, %ld lost updates\n", total, -lost);

	jl = run_div(jr);
	write_str("/proc/sys/net/core/bpf_jit_enable", "0");
	run_div(ir);
	write_str("/proc/sys/net/core/bpf_jit_enable", "1");
	check(jl > 0, "64-bit div/mod program is JIT compiled (%d bytes)", jl);
	check(!memcmp(jr, want, sizeof(want)),
	      "JIT div/mod: /x %%x /k %%k = %llx %llx %llx %llx, by zero %llx %llx w:%llx %llx",
	      (unsigned long long)jr[0], (unsigned long long)jr[1], (unsigned long long)jr[2],
	      (unsigned long long)jr[3], (unsigned long long)jr[4], (unsigned long long)jr[5],
	      (unsigned long long)jr[6], (unsigned long long)jr[7]);
	check(!memcmp(ir, want, sizeof(want)), "interpreter div/mod gives the same results");

	/* verifier: XADD only where the address alignment is known */
	map = map_create(BPF_MAP_TYPE_ARRAY, 4, 32, 1);
	{
		struct bpf_insn c8[] = { ALU64_IMM(BPF_ADD, BPF_REG_1, 8) };
		struct bpf_insn c4[] = { ALU64_IMM(BPF_ADD, BPF_REG_1, 4) };
		struct bpf_insn var[] = {
			LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_0, 0),
			ALU64_IMM(BPF_AND, BPF_REG_2, 8),
			ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_2),
		};
		struct bpf_insn stk[] = {
			ST_MEM(BPF_DW, BPF_REG_10, -16, 0),
			ST_MEM(BPF_DW, BPF_REG_10, -8, 0),
			MOV64_IMM(BPF_REG_3, 1),
			STX_XADD(BPF_DW, BPF_REG_10, BPF_REG_3, -12),
			MOV64_IMM(BPF_REG_0, 0xffff),
			EXIT(),
		};

		printf("  (the next 3 verifier rejections are expected)\n");
		prog = load_xadd_variant(map, c4, 1, 0, "t_xadd_off4");
		check(prog < 0 && errno == EACCES, "XADD DW at map value + 4 rejected");
		if (prog >= 0)
			close(prog);
		prog = load_xadd_variant(map, var, 3, 0, "t_xadd_var");
		check(prog < 0 && errno == EACCES, "XADD at a variable map value offset rejected");
		if (prog >= 0)
			close(prog);
		prog = prog_load(BPF_PROG_TYPE_SOCKET_FILTER, stk, sizeof(stk) / sizeof(stk[0]), "t_xadd_stk");
		check(prog < 0 && errno == EACCES, "XADD DW at a misaligned stack slot rejected");
		if (prog >= 0)
			close(prog);
		prog = load_xadd_variant(map, c8, 1, 8, "t_xadd_off16");
		jl = prog >= 0 ? prog_jited_len(prog) : -1;
		if (prog >= 0 && !udp_pair(&rx, &tx)) {
			setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog));
			send_recv(rx, tx, 3);
			close(rx);
			close(tx);
		}
		{
			uint64_t v[4] = { 9, 9, 9, 9 };
			int k = 0;

			map_lookup(map, &k, v);
			check(prog >= 0 && jl > 0 && v[2] == 3 && v[0] == 0 && v[1] == 0 && v[3] == 0,
			      "XADD at constant offset (r1 += 8, off 8) accepted, JITed, hit slot 2 (%llu)",
			      (unsigned long long)v[2]);
		}
		if (prog >= 0)
			close(prog);
	}
	close(map);
}

/* ---------------- constant blinding ---------------- */
/* bpf_jit_harden = 1 (release default) blinds programs of loaders without CAP_SYS_ADMIN */
static int drop_sys_admin(void)
{
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct d[2];
	const uint32_t bit = 1u << (CAP_SYS_ADMIN % 32);

	if (syscall(__NR_capget, &h, d))
		return -1;
	d[CAP_SYS_ADMIN / 32].effective &= ~bit;
	d[CAP_SYS_ADMIN / 32].permitted &= ~bit;
	d[CAP_SYS_ADMIN / 32].inheritable &= ~bit;
	if (syscall(__NR_capset, &h, d) || syscall(__NR_capget, &h, d))
		return -1;
	return (d[CAP_SYS_ADMIN / 32].effective & bit) ? -1 : 0;
}

static int send_fd(int s, int fd)
{
	char c = 0, cb[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof(cb) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&m);

	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	return sendmsg(s, &m, 0) == 1 ? 0 : -1;
}

static int recv_fd(int s)
{
	char c, cb[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof(cb) };
	struct cmsghdr *cm;
	int fd;

	if (recvmsg(s, &m, MSG_DONTWAIT) != 1)
		return -1;
	cm = CMSG_FIRSTHDR(&m);
	if (!cm || cm->cmsg_type != SCM_RIGHTS)
		return -1;
	memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	return fd;
}

static void t_blind(void)
{
	uint64_t a = 0x123456789abcdef0ULL, rr[8];
	const uint64_t want[8] = { a / 0x10001, a % 0x10001, a / 7, a % 7, 0, a, 0, (uint32_t)a };
	struct blind_res { uint64_t r[8]; int dropped, load_err, total; long lost; } *sh;
	int sp[2], jl_root, jl_blind, fd, st;
	pid_t pid;

	if (read_long("/proc/sys/net/core/bpf_jit_enable") != 1 ||
	    read_long("/proc/sys/net/core/bpf_jit_harden") < 1 ||
	    read_long("/proc/sys/kernel/unprivileged_bpf_disabled") != 0) {
		printf("info: needs JIT on, bpf_jit_harden >= 1, unprivileged bpf allowed: skipping blinding tests\n");
		return;
	}
	jl_root = run_div(rr);
	sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED || socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) {
		check(0, "blinding test setup (%s)", strerror(errno));
		return;
	}
	memset(sh, 0, sizeof(*sh));
	memset(sh->r, 0xa5, sizeof(sh->r));
	pid = fork();
	if (pid == 0) {
		int map, prog, rx, tx, k = 0;

		close(sp[0]);
		sh->dropped = !drop_sys_admin();
		if (!sh->dropped)
			_exit(1);
		map = map_create(BPF_MAP_TYPE_ARRAY, 4, 64, 1);
		prog = map >= 0 ? load_div_prog(map) : -1;
		sh->load_err = prog < 0 ? errno : 0;
		if (prog >= 0 && !udp_pair(&rx, &tx)) {
			setsockopt(rx, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof(prog));
			send_recv(rx, tx, 1);
			map_lookup(map, &k, sh->r);
			send_fd(sp[1], prog);
		}
		sh->lost = xadd_smp(1, &sh->total);
		_exit(0);
	}
	close(sp[1]);
	waitpid(pid, &st, 0);
	fd = recv_fd(sp[0]);
	jl_blind = fd >= 0 ? prog_jited_len(fd) : -1;
	check(sh->dropped, "child runs without CAP_SYS_ADMIN");
	check(fd >= 0 && jl_root > 0 && jl_blind > jl_root,
	      "div/mod program loaded without CAP_SYS_ADMIN is blinded (JIT %d bytes vs %d unblinded, load %s)",
	      jl_blind, jl_root, sh->load_err ? strerror(sh->load_err) : "ok");
	check(!memcmp(sh->r, want, sizeof(want)),
	      "blinded JIT div/mod: /x %%x /k %%k = %llx %llx %llx %llx, by zero %llx %llx w:%llx %llx",
	      (unsigned long long)sh->r[0], (unsigned long long)sh->r[1], (unsigned long long)sh->r[2],
	      (unsigned long long)sh->r[3], (unsigned long long)sh->r[4], (unsigned long long)sh->r[5],
	      (unsigned long long)sh->r[6], (unsigned long long)sh->r[7]);
	check(sh->total > 70000 && sh->lost == 0, "blinded XADD counter exact under 4-CPU contention (%d packets, %ld lost)",
	      sh->total, -sh->lost);
	if (fd >= 0)
		close(fd);
	close(sp[0]);
	munmap(sh, 4096);
}

/* ---------------- PSI ---------------- */
static void *spin(void *arg)
{
	volatile unsigned long x = 0;
	double end = now_ns() + 2.5e9;

	while (now_ns() < end)
		x++;
	return NULL;
}

static void t_psi(void)
{
	const char *t = "some 100000 1000000";	/* 100 ms of 1 s window */
	struct pollfd pfd;
	pthread_t th[12];
	char buf[256];
	int fd, n, i, rc;

	fd = open("/proc/pressure/cpu", O_RDONLY);
	if (fd < 0) {
		printf("info: no /proc/pressure in this kernel\n");
		return;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	close(fd);
	check(strstr(buf, "some avg10=") != NULL, "/proc/pressure/cpu readable: %.60s", buf);
	fd = open("/proc/pressure/memory", O_RDONLY);
	n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : 0;
	buf[n > 0 ? n : 0] = 0;
	close(fd);
	check(strstr(buf, "full avg10=") != NULL, "/proc/pressure/memory has some and full lines");
	fd = open("/proc/pressure/memory", O_RDWR | O_NONBLOCK);
	check(fd >= 0 && write(fd, "some 70000 1000000", strlen("some 70000 1000000") + 1) > 0,
	      "lmkd-style memory trigger accepted");
	close(fd);
	fd = open("/proc/pressure/cpu", O_RDWR | O_NONBLOCK);
	check(fd >= 0 && write(fd, t, strlen(t) + 1) > 0, "cpu trigger \"%s\" accepted", t);
	check(write(fd, t, strlen(t) + 1) < 0 && errno == EBUSY, "second trigger on the same fd -> EBUSY");
	for (i = 0; i < 12; i++)
		pthread_create(&th[i], NULL, spin, NULL);
	pfd.fd = fd;
	pfd.events = POLLPRI;
	rc = poll(&pfd, 1, 3000);
	check(rc == 1 && (pfd.revents & POLLPRI), "trigger fired under CPU contention (poll rc=%d revents=0x%x)",
	      rc, pfd.revents);
	for (i = 0; i < 12; i++)
		pthread_join(th[i], NULL);
	close(fd);
}

/* ---------------- tc: clsact + cls_bpf over raw netlink (like netd) ---------------- */
struct nlreq {
	struct nlmsghdr n;
	struct tcmsg t;
	char buf[512];
};

static void addattr(struct nlmsghdr *n, int type, const void *data, int len)
{
	struct rtattr *rta = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));

	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(rta), data, len);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static int nl_talk(struct nlmsghdr *n)
{
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	char rbuf[1024];
	struct nlmsghdr *r = (struct nlmsghdr *)rbuf;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), len, err = -EIO;

	n->nlmsg_flags |= NLM_F_ACK | NLM_F_REQUEST;
	if (fd < 0 || sendto(fd, n, n->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		goto out;
	len = recv(fd, rbuf, sizeof(rbuf), 0);
	if (len >= (int)NLMSG_LENGTH(sizeof(struct nlmsgerr)) && r->nlmsg_type == NLMSG_ERROR)
		err = ((struct nlmsgerr *)NLMSG_DATA(r))->error;
out:
	if (fd >= 0)
		close(fd);
	return err;
}

static int tc_qdisc(int ifindex, int add)
{
	struct nlreq req;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req.n.nlmsg_type = add ? RTM_NEWQDISC : RTM_DELQDISC;
	req.n.nlmsg_flags = add ? NLM_F_CREATE | NLM_F_EXCL : 0;
	req.t.tcm_family = AF_UNSPEC;
	req.t.tcm_ifindex = ifindex;
	req.t.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
	req.t.tcm_parent = TC_H_CLSACT;
	addattr(&req.n, TCA_KIND, "clsact", sizeof("clsact"));
	return nl_talk(&req.n);
}

static int tc_filter(int ifindex, int ingress, int prog, uint16_t proto)
{
	struct nlreq req;
	struct rtattr *opts;
	uint32_t flags = TCA_BPF_FLAG_ACT_DIRECT, fd = prog;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg));
	req.n.nlmsg_type = RTM_NEWTFILTER;
	req.n.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
	req.t.tcm_family = AF_UNSPEC;
	req.t.tcm_ifindex = ifindex;
	req.t.tcm_parent = TC_H_MAKE(TC_H_CLSACT, ingress ? TC_H_MIN_INGRESS : TC_H_MIN_EGRESS);
	req.t.tcm_info = TC_H_MAKE(1 << 16, htons(proto));	/* prio 1 */
	addattr(&req.n, TCA_KIND, "bpf", sizeof("bpf"));
	opts = (struct rtattr *)((char *)&req.n + NLMSG_ALIGN(req.n.nlmsg_len));
	addattr(&req.n, TCA_OPTIONS, NULL, 0);
	addattr(&req.n, TCA_BPF_FD, &fd, sizeof(fd));
	addattr(&req.n, TCA_BPF_NAME, "bpftest", sizeof("bpftest"));
	addattr(&req.n, TCA_BPF_FLAGS, &flags, sizeof(flags));
	opts->rta_len = (char *)&req.n + req.n.nlmsg_len - (char *)opts;
	return nl_talk(&req.n);
}

/*
 * SCHED_CLS direct-action program: for UDP to @port (IPv4, data at @l3off),
 * arr[slot] += 1 and return @verdict (after bpf_redirect(@ifindex, BPF_F_INGRESS)
 * when @ifindex); everything else TC_ACT_OK.
 */
static int load_tc_prog(int map, int slot, int l3off, uint16_t port, int verdict, int ifindex)
{
	struct bpf_insn p[] = {
		MOV64_REG(BPF_REG_6, BPF_REG_1),
		MOV64_REG(BPF_REG_1, BPF_REG_6),
		MOV64_IMM(BPF_REG_2, 0),				/* offset, patched */
		MOV64_REG(BPF_REG_3, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_3, -8),
		MOV64_IMM(BPF_REG_4, 2),
		CALL(BPF_FUNC_skb_load_bytes),
		JMP_IMM(BPF_JNE, BPF_REG_0, 0, 2),			/* 7: too short -> ok */
		LDX_MEM(BPF_H, BPF_REG_1, BPF_REG_10, -8),
		JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 2),			/* 9: port, patched */
		MOV64_IMM(BPF_REG_0, TC_ACT_OK),
		EXIT(),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),			/* 12: slot, patched */
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
		LD_MAP_FD(BPF_REG_1, map),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 2),
		MOV64_IMM(BPF_REG_1, 1),
		STX_XADD(BPF_DW, BPF_REG_0, BPF_REG_1, 0),
		MOV64_IMM(BPF_REG_1, 0),				/* 21: ifindex, patched */
		MOV64_IMM(BPF_REG_2, BPF_F_INGRESS),
		JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 1),
		CALL(BPF_FUNC_redirect),
		MOV64_IMM(BPF_REG_0, 0),				/* 25: verdict, patched */
		EXIT(),
	};

	p[2] = MOV64_IMM(BPF_REG_2, l3off + 20 + 2);	/* IPv4 without options: UDP dport */
	p[9] = JMP_IMM(BPF_JEQ, BPF_REG_1, htons(port), 2);
	p[12] = ST_MEM(BPF_W, BPF_REG_10, -4, slot);
	p[21] = MOV64_IMM(BPF_REG_1, ifindex);
	p[25] = MOV64_IMM(BPF_REG_0, verdict);
	return prog_load(BPF_PROG_TYPE_SCHED_CLS, p, sizeof(p) / sizeof(p[0]), "t_tc");
}

static int udp_port_of(int fd)
{
	struct sockaddr_in sa;
	socklen_t l = sizeof(sa);

	getsockname(fd, (struct sockaddr *)&sa, &l);
	return ntohs(sa.sin_port);
}

static int tun_open(const char *name)
{
	struct ifreq ifr;
	int fd = open("/dev/tun", O_RDWR | O_CLOEXEC), s;

	if (fd < 0)
		fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr)) {
		close(fd);
		return -1;
	}
	s = socket(AF_INET, SOCK_DGRAM, 0);
	ioctl(s, SIOCGIFFLAGS, &ifr);
	ifr.ifr_flags |= IFF_UP;
	ioctl(s, SIOCSIFFLAGS, &ifr);
	close(s);
	return fd;
}

static void t_tc(void)
{
	int lo = if_nametoindex("lo"), map = map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 4);
	int rx, tx, port, pin, pout, pdrop, predir, ptun, tunfd, tunidx, got, rc;

	udp_pair(&rx, &tx);
	port = udp_port_of(rx);
	rc = tc_qdisc(lo, 1);
	check(rc == 0, "RTM_NEWQDISC clsact on lo (%s)", strerror(-rc));
	if (rc)
		return;
	check(tc_qdisc(lo, 1) == -EEXIST, "second clsact on lo -> EEXIST (netd tolerates)");
	/* lo: data at L2 on egress (eth header 14), at L3 on ingress (cls_bpf pushes mac back: 14) */
	pin = load_tc_prog(map, 0, 14, port, TC_ACT_OK, 0);
	pout = load_tc_prog(map, 1, 14, port, TC_ACT_OK, 0);
	check(pin >= 0 && pout >= 0, "SCHED_CLS direct-action programs load");
	rc = tc_filter(lo, 1, pin, ETH_P_IP);
	check(rc == 0, "cls_bpf ingress filter (fd, name, direct-action) (%s)", strerror(-rc));
	rc = tc_filter(lo, 0, pout, ETH_P_IP);
	check(rc == 0, "cls_bpf egress filter (%s)", strerror(-rc));
	got = send_recv(rx, tx, 4);
	check(got == 4 && arr_get(map, 0) == 4 && arr_get(map, 1) == 4,
	      "ingress/egress tc programs saw 4/4 packets (%llu/%llu), traffic passed (%d)",
	      (unsigned long long)arr_get(map, 0), (unsigned long long)arr_get(map, 1), got);
	tc_qdisc(lo, 0);
	arr_set(map, 0, 0);
	arr_set(map, 1, 0);
	got = send_recv(rx, tx, 2);
	check(got == 2 && arr_get(map, 0) == 0, "after RTM_DELQDISC the programs are gone");

	/* drop on egress */
	tc_qdisc(lo, 1);
	pdrop = load_tc_prog(map, 1, 14, port, TC_ACT_SHOT, 0);
	tc_filter(lo, 0, pdrop, ETH_P_IP);
	got = send_recv(rx, tx, 3);
	check(got == 0 && arr_get(map, 1) == 3, "egress TC_ACT_SHOT drops (%d received, %llu seen)",
	      got, (unsigned long long)arr_get(map, 1));
	tc_qdisc(lo, 0);

	/* redirect to a tun (no mac header, like clat's v4- interface) */
	tunfd = tun_open("bpft0");
	tunidx = tunfd >= 0 ? (int)if_nametoindex("bpft0") : 0;
	check(tunidx > 0, "tun device bpft0 created");
	if (tunidx > 0) {
		arr_set(map, 2, 0);
		arr_set(map, 3, 0);
		tc_qdisc(lo, 1);
		rc = tc_qdisc(tunidx, 1);
		check(rc == 0, "clsact on the tun device (%s)", strerror(-rc));
		predir = load_tc_prog(map, 2, 14, port, TC_ACT_REDIRECT, tunidx);
		ptun = load_tc_prog(map, 3, 0, port, TC_ACT_SHOT, 0);	/* tun: no l2 */
		check(tc_filter(lo, 0, predir, ETH_P_IP) == 0 && tc_filter(tunidx, 1, ptun, ETH_P_IP) == 0,
		      "lo egress redirect + tun ingress filters attached");
		got = send_recv(rx, tx, 3);
		check(got == 0 && arr_get(map, 2) == 3 && arr_get(map, 3) == 3,
		      "bpf_redirect(tun, BPF_F_INGRESS) reached tun ingress without a mac header (%llu -> %llu, %d leaked)",
		      (unsigned long long)arr_get(map, 2), (unsigned long long)arr_get(map, 3), got);
		tc_qdisc(lo, 0);
		tc_qdisc(tunidx, 0);
		close(tunfd);
	}
	got = send_recv(rx, tx, 2);
	check(got == 2, "loopback traffic normal after the tc tests");
	close(rx); close(tx); close(map);
}

/* ---------------- socket destroy broadcast ---------------- */
static void t_sock_destroy(void)
{
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK,
		.nl_groups = 1 << (SKNLGRP_INET_TCP_DESTROY - 1) | 1 << (SKNLGRP_INET_UDP_DESTROY - 1) |
			     1 << (SKNLGRP_INET6_TCP_DESTROY - 1) | 1 << (SKNLGRP_INET6_UDP_DESTROY - 1) };
	struct timeval tv = { 1, 0 };
	char buf[4096];
	int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG), s, len, found = 0, i;
	uint64_t ck;

	check(nl >= 0 && bind(nl, (struct sockaddr *)&sa, sizeof(sa)) == 0,
	      "subscribe to SKNLGRP_*_DESTROY (%s)", strerror(errno));
	setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	s = socket(AF_INET, SOCK_DGRAM, 0);
	ck = sock_cookie(s);
	close(s);
	for (i = 0; i < 20 && !found; i++) {
		struct nlmsghdr *h;

		len = recv(nl, buf, sizeof(buf), 0);
		if (len <= 0)
			break;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len)) {
			struct inet_diag_msg *m = NLMSG_DATA(h);
			uint64_t c = m->id.idiag_cookie[0] | ((uint64_t)m->id.idiag_cookie[1] << 32);

			if (h->nlmsg_type == SOCK_DIAG_BY_FAMILY && c == ck)
				found = 1;
		}
	}
	check(found, "destroy event for the closed UDP socket carries its cookie (%llu)", (unsigned long long)ck);
	close(nl);
}

int main(int argc, char **argv)
{
	int we_mounted = 0;

	cg2 = argc > 1 ? argv[1] : "/sys/fs/cgroup";
	if (!mounted_as(cg2, CGROUP2_SUPER_MAGIC)) {
		mkdir(cg2, 0755);
		if (mount("none", cg2, "cgroup2", MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL))
			printf("note: mount cgroup2 on %s: %s\n", cg2, strerror(errno));
		else
			we_mounted = 1;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (getenv("BPFTEST_DEBUG")) {
		t_debug_inc(3);
		t_debug_inc(0);
		t_debug_inc(1);
		t_debug_inc(2);
		return 0;
	}
	t_maps();
	t_socket_filter();
	t_classic_filter();
	t_bpffs();
	t_cgroup_bpf();
	t_cgroup2_groups();
	t_sched_cls();
	t_xt_bpf();
	t_seccomp();
	t_misc();
	t_jit();
	t_xadd();
	t_blind();
	t_psi();
	t_tc();
	t_sock_destroy();
	if (we_mounted)
		umount(cg2);
	printf("bpftest: %d passed, %d failed\n", passes, fails);
	return fails ? 1 : 0;
}
