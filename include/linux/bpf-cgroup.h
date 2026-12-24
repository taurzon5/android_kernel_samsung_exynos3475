#ifndef _BPF_CGROUP_H
#define _BPF_CGROUP_H

/*
 * cgroup eBPF hooks for this 3.10 kernel.
 *
 * Upstream (4.10+) attaches programs to any cgroup v2 directory and every socket
 * remembers its cgroup. Here "cgroup2" is a controller-less hierarchy on the 3.10
 * cgroup core (kernel/cgroup.c) and programs can only be attached to its root.
 * Every socket belongs to the root's subtree, so running the root's programs for
 * all sockets gives the same result as upstream for root attachments, which is
 * the only kind Android (netd) makes. The programs stay attached when cgroup2
 * is unmounted.
 */

#include <linux/jump_label.h>
#include <linux/errno.h>
#include <uapi/linux/bpf.h>

struct sock;
struct cgroup;
struct sk_buff;
struct bpf_prog;
union bpf_attr;

#ifdef CONFIG_CGROUP_BPF

extern struct static_key cgroup_bpf_enabled_key;
#define cgroup_bpf_enabled static_key_false(&cgroup_bpf_enabled_key)

/* cgroup v2 directory fd -> cgroup (reference held until cgroup_put()) */
struct cgroup *cgroup_get_from_fd(int fd);
void cgroup_put(struct cgroup *cgrp);

int cgroup_bpf_attach(struct cgroup *cgrp, struct bpf_prog *prog,
		      enum bpf_attach_type type, u32 flags);
int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,
		      enum bpf_attach_type type, u32 flags);
int cgroup_bpf_query(struct cgroup *cgrp, const union bpf_attr *attr,
		     union bpf_attr __user *uattr);

int __cgroup_bpf_run_filter(struct sock *sk, struct sk_buff *skb,
			    enum bpf_attach_type type);
int __cgroup_bpf_run_filter_sk(struct sock *sk, enum bpf_attach_type type);

/* Wrappers for __cgroup_bpf_run_filter() guarded by cgroup_bpf_enabled. */
#define BPF_CGROUP_RUN_PROG_INET_INGRESS(sk, skb)			\
({									\
	int __ret = 0;							\
	if (cgroup_bpf_enabled)						\
		__ret = __cgroup_bpf_run_filter(sk, skb,		\
						BPF_CGROUP_INET_INGRESS); \
	__ret;								\
})

#define BPF_CGROUP_RUN_PROG_INET_EGRESS(sock, skb)			\
({									\
	int __ret = 0;							\
	if (cgroup_bpf_enabled && sock && sock == skb->sk) {		\
		if (sk_fullsock(sock))					\
			__ret = __cgroup_bpf_run_filter(sock, skb,	\
						BPF_CGROUP_INET_EGRESS); \
	}								\
	__ret;								\
})

#define BPF_CGROUP_RUN_PROG_INET_SOCK(sk)				\
({									\
	int __ret = 0;							\
	if (cgroup_bpf_enabled && sk)					\
		__ret = __cgroup_bpf_run_filter_sk(sk,			\
					BPF_CGROUP_INET_SOCK_CREATE);	\
	__ret;								\
})

#else

#define cgroup_bpf_enabled (0)
#define BPF_CGROUP_RUN_PROG_INET_INGRESS(sk, skb) ({ 0; })
#define BPF_CGROUP_RUN_PROG_INET_EGRESS(sock, skb) ({ 0; })
#define BPF_CGROUP_RUN_PROG_INET_SOCK(sk) ({ 0; })

#endif /* CONFIG_CGROUP_BPF */

#endif /* _BPF_CGROUP_H */
