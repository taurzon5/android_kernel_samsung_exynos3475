/*
 * Functions to manage eBPF programs attached to cgroups (root-only variant)
 *
 * Based on the upstream kernel/bpf/cgroup.c (4.10-4.15, Daniel Mack and
 * Alexei Starovoitov), reduced for this 3.10 kernel:
 *
 * - programs can only be attached to the root of the "cgroup2" compatibility
 *   hierarchy (CONFIG_CGROUP_V2_COMPAT). Attaching to a descendant returns
 *   -EOPNOTSUPP.
 * - the root's programs run for every inet socket, which is exactly what
 *   upstream does for programs attached to the v2 root (all sockets belong to
 *   the root's subtree and inherit its effective programs). Android's netd only
 *   attaches to the root.
 * - supported hooks: BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS,
 *   BPF_CGROUP_INET_SOCK_CREATE.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 as published
 * by the Free Software Foundation.
 */
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/slab.h>
#include <linux/bpf.h>
#include <linux/bpf-cgroup.h>
#include <linux/filter.h>
#include <linux/mutex.h>
#include <linux/skbuff.h>
#include <linux/uaccess.h>
#include <net/sock.h>

/* the upstream limit for BPF_F_ALLOW_MULTI */
#define BPF_CGROUP_MAX_PROGS 64

struct static_key cgroup_bpf_enabled_key = STATIC_KEY_INIT_FALSE;
EXPORT_SYMBOL(cgroup_bpf_enabled_key);

struct bpf_prog_list {
	struct list_head node;
	struct bpf_prog *prog;
};

/* attached programs and flags of the cgroup2 root, per attach type */
static struct list_head root_progs[MAX_BPF_ATTACH_TYPE];
static u32 root_flags[MAX_BPF_ATTACH_TYPE];
static struct bpf_prog_array __rcu *root_effective[MAX_BPF_ATTACH_TYPE];
static DEFINE_MUTEX(cgroup_bpf_mutex);

static int __init cgroup_bpf_init(void)
{
	int i;

	for (i = 0; i < MAX_BPF_ATTACH_TYPE; i++)
		INIT_LIST_HEAD(&root_progs[i]);
	return 0;
}
core_initcall(cgroup_bpf_init);

static bool cgroup_bpf_type_supported(enum bpf_attach_type type)
{
	switch (type) {
	case BPF_CGROUP_INET_INGRESS:
	case BPF_CGROUP_INET_EGRESS:
	case BPF_CGROUP_INET_SOCK_CREATE:
		return true;
	default:
		return false;
	}
}

static u32 prog_list_length(struct list_head *head)
{
	struct bpf_prog_list *pl;
	u32 cnt = 0;

	list_for_each_entry(pl, head, node) {
		if (!pl->prog)
			continue;
		cnt++;
	}
	return cnt;
}

/* rebuild the effective array of @type from root_progs; cgroup_bpf_mutex held */
static int update_effective_progs(enum bpf_attach_type type)
{
	struct bpf_prog_array *progs, *old;
	struct bpf_prog_list *pl;
	u32 cnt = prog_list_length(&root_progs[type]);
	int i = 0;

	progs = bpf_prog_array_alloc(cnt, GFP_KERNEL);
	if (!progs)
		return -ENOMEM;

	list_for_each_entry(pl, &root_progs[type], node) {
		if (!pl->prog)
			continue;
		progs->progs[i++] = pl->prog;
	}

	old = rcu_dereference_protected(root_effective[type],
					lockdep_is_held(&cgroup_bpf_mutex));
	rcu_assign_pointer(root_effective[type], progs);
	bpf_prog_array_free(old);
	return 0;
}

static int check_root(struct cgroup *cgrp)
{
	return cgrp->parent ? -EOPNOTSUPP : 0;
}

/**
 * cgroup_bpf_attach() - attach a program to the cgroup2 root
 * @cgrp: the cgroup (must be the root)
 * @prog: program to attach (the caller's reference is taken over on success)
 * @type: attach type
 * @flags: 0, BPF_F_ALLOW_OVERRIDE or BPF_F_ALLOW_MULTI
 *
 * Same semantics as upstream for the root: without BPF_F_ALLOW_MULTI there is
 * at most one program and attaching again replaces it; the flags of an
 * attach type cannot change while programs are attached.
 */
int cgroup_bpf_attach(struct cgroup *cgrp, struct bpf_prog *prog,
		      enum bpf_attach_type type, u32 flags)
{
	struct list_head *progs = &root_progs[type];
	struct bpf_prog *old_prog = NULL;
	struct bpf_prog_list *pl;
	bool pl_was_allocated;
	int ret;

	if (!cgroup_bpf_type_supported(type))
		return -EINVAL;
	ret = check_root(cgrp);
	if (ret)
		return ret;

	mutex_lock(&cgroup_bpf_mutex);

	if (!list_empty(progs) && root_flags[type] != flags) {
		/* the flags of an attach type cannot change */
		ret = -EPERM;
		goto out;
	}

	if (prog_list_length(progs) >= BPF_CGROUP_MAX_PROGS) {
		ret = -E2BIG;
		goto out;
	}

	if (flags & BPF_F_ALLOW_MULTI) {
		list_for_each_entry(pl, progs, node) {
			if (pl->prog == prog) {
				/* disallow attaching the same prog twice */
				ret = -EINVAL;
				goto out;
			}
		}

		pl = kmalloc(sizeof(*pl), GFP_KERNEL);
		if (!pl) {
			ret = -ENOMEM;
			goto out;
		}
		pl_was_allocated = true;
		pl->prog = prog;
		list_add_tail(&pl->node, progs);
	} else {
		if (list_empty(progs)) {
			pl = kmalloc(sizeof(*pl), GFP_KERNEL);
			if (!pl) {
				ret = -ENOMEM;
				goto out;
			}
			pl_was_allocated = true;
			list_add_tail(&pl->node, progs);
		} else {
			pl = list_first_entry(progs, typeof(*pl), node);
			old_prog = pl->prog;
			pl_was_allocated = false;
		}
		pl->prog = prog;
	}

	root_flags[type] = flags;

	ret = update_effective_progs(type);
	if (ret) {
		/* undo */
		if (pl_was_allocated) {
			list_del(&pl->node);
			kfree(pl);
		} else {
			pl->prog = old_prog;
		}
		if (list_empty(progs))
			root_flags[type] = 0;
		goto out;
	}

	if (old_prog)
		bpf_prog_put(old_prog);
	else
		static_key_slow_inc(&cgroup_bpf_enabled_key);
out:
	mutex_unlock(&cgroup_bpf_mutex);
	return ret;
}

/**
 * cgroup_bpf_detach() - detach a program from the cgroup2 root
 * @cgrp: the cgroup (must be the root)
 * @prog: program to detach; may be NULL when the attach type does not use
 *        BPF_F_ALLOW_MULTI (then the single attached program is detached)
 * @type: attach type
 * @unused_flags: unused
 */
int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,
		      enum bpf_attach_type type, u32 unused_flags)
{
	struct list_head *progs = &root_progs[type];
	struct bpf_prog *old_prog = NULL;
	struct bpf_prog_list *pl;
	u32 flags;
	int ret;

	if (!cgroup_bpf_type_supported(type))
		return -EINVAL;
	ret = check_root(cgrp);
	if (ret)
		return ret;

	mutex_lock(&cgroup_bpf_mutex);
	flags = root_flags[type];

	if (flags & BPF_F_ALLOW_MULTI) {
		if (!prog) {
			/* to detach MULTI prog the user has to specify valid FD
			 * of the program to be detached
			 */
			ret = -EINVAL;
			goto out;
		}
	} else {
		if (list_empty(progs)) {
			/* report error when trying to detach and nothing is attached */
			ret = -ENOENT;
			goto out;
		}
	}

	ret = -ENOENT;
	list_for_each_entry(pl, progs, node) {
		/* without ALLOW_MULTI the single program goes, whatever @prog is */
		if ((flags & BPF_F_ALLOW_MULTI) && pl->prog != prog)
			continue;
		/* mark it deleted, so it's ignored while recomputing effective */
		old_prog = pl->prog;
		pl->prog = NULL;
		ret = 0;
		break;
	}
	if (ret)
		goto out;

	ret = update_effective_progs(type);
	if (ret) {
		/* restore the program */
		pl->prog = old_prog;
		goto out;
	}

	list_del(&pl->node);
	kfree(pl);
	if (list_empty(progs))
		/* last program was detached, reset flags to zero */
		root_flags[type] = 0;

	bpf_prog_put(old_prog);
	static_key_slow_dec(&cgroup_bpf_enabled_key);
out:
	mutex_unlock(&cgroup_bpf_mutex);
	return ret;
}

/* BPF_PROG_QUERY: attach flags and ids of the programs attached to the root */
int cgroup_bpf_query(struct cgroup *cgrp, const union bpf_attr *attr,
		     union bpf_attr __user *uattr)
{
	__u32 __user *prog_ids = u64_to_user_ptr(attr->query.prog_ids);
	enum bpf_attach_type type = attr->query.attach_type;
	struct list_head *progs;
	struct bpf_prog_list *pl;
	int cnt, ret = 0, i;
	u32 flags;

	if (!cgroup_bpf_type_supported(type))
		return -EINVAL;

	mutex_lock(&cgroup_bpf_mutex);
	progs = &root_progs[type];
	/* only the root carries programs: descendants report none attached */
	if (cgrp->parent && !(attr->query.query_flags & BPF_F_QUERY_EFFECTIVE)) {
		cnt = 0;
		flags = 0;
	} else {
		cnt = prog_list_length(progs);
		flags = root_flags[type];
	}

	if (copy_to_user(&uattr->query.attach_flags, &flags, sizeof(flags))) {
		ret = -EFAULT;
		goto out;
	}
	if (copy_to_user(&uattr->query.prog_cnt, &cnt, sizeof(cnt))) {
		ret = -EFAULT;
		goto out;
	}
	if (attr->query.prog_cnt == 0 || !prog_ids || !cnt)
		/* return early if user requested only program count + flags */
		goto out;
	if (attr->query.prog_cnt < cnt) {
		cnt = attr->query.prog_cnt;
		ret = -ENOSPC;
	}

	i = 0;
	list_for_each_entry(pl, progs, node) {
		u32 id;

		if (!pl->prog)
			continue;
		if (i >= cnt)
			break;
		id = pl->prog->aux->id;
		if (copy_to_user(prog_ids + i, &id, sizeof(id))) {
			ret = -EFAULT;
			break;
		}
		i++;
	}
out:
	mutex_unlock(&cgroup_bpf_mutex);
	return ret;
}

/**
 * __cgroup_bpf_run_filter() - run the root's programs on a socket buffer
 * @sk: the socket the skb belongs to
 * @skb: the skb, data at the transport (ingress) or network (egress) header
 * @type: BPF_CGROUP_INET_INGRESS or BPF_CGROUP_INET_EGRESS
 *
 * The programs see the packet from the network header and skb->sk set to
 * @sk (needed for bpf_get_socket_uid()/cookie() on ingress, as in 4.15+).
 * Returns 0 if the packet may pass, -EPERM if a program dropped it.
 */
int __cgroup_bpf_run_filter(struct sock *sk, struct sk_buff *skb,
			    enum bpf_attach_type type)
{
	unsigned int offset = skb->data - skb_network_header(skb);
	struct sock *save_sk;
	int ret;

	if (!sk || !sk_fullsock(sk))
		return 0;

	if (sk->sk_family != AF_INET && sk->sk_family != AF_INET6)
		return 0;

	save_sk = skb->sk;
	skb->sk = sk;
	__skb_push(skb, offset);
	/* _CHECK: attach types that never had a program have no array */
	ret = BPF_PROG_RUN_ARRAY_CHECK(root_effective[type], skb,
				       bpf_prog_run_save_cb);
	__skb_pull(skb, offset);
	skb->sk = save_sk;
	return ret == 1 ? 0 : -EPERM;
}
EXPORT_SYMBOL(__cgroup_bpf_run_filter);

/**
 * __cgroup_bpf_run_filter_sk() - run the root's programs on a new socket
 * @sk: socket being created (inet/inet6, user created)
 * @type: BPF_CGROUP_INET_SOCK_CREATE
 *
 * Returns 0 if the socket may be created, -EPERM otherwise.
 */
int __cgroup_bpf_run_filter_sk(struct sock *sk, enum bpf_attach_type type)
{
	int ret;

	ret = BPF_PROG_RUN_ARRAY_CHECK(root_effective[type], sk, BPF_PROG_RUN);
	return ret == 1 ? 0 : -EPERM;
}
EXPORT_SYMBOL(__cgroup_bpf_run_filter_sk);
