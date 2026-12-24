/* net/sched/sch_ingress.c - Ingress qdisc
 *              This program is free software; you can redistribute it and/or
 *              modify it under the terms of the GNU General Public License
 *              as published by the Free Software Foundation; either version
 *              2 of the License, or (at your option) any later version.
 *
 * Authors:     Jamal Hadi Salim 1999
 */

#include <linux/module.h>
#include <linux/types.h>
#include <linux/list.h>
#include <linux/skbuff.h>
#include <linux/rtnetlink.h>
#include <net/netlink.h>
#include <net/pkt_sched.h>


struct ingress_qdisc_data {
	struct tcf_proto	*filter_list;
};

/* ------------------------- Class/flow operations ------------------------- */

static struct Qdisc *ingress_leaf(struct Qdisc *sch, unsigned long arg)
{
	return NULL;
}

static unsigned long ingress_get(struct Qdisc *sch, u32 classid)
{
	return TC_H_MIN(classid) + 1;
}

static unsigned long ingress_bind_filter(struct Qdisc *sch,
					 unsigned long parent, u32 classid)
{
	return ingress_get(sch, classid);
}

static void ingress_put(struct Qdisc *sch, unsigned long cl)
{
}

static void ingress_walk(struct Qdisc *sch, struct qdisc_walker *walker)
{
}

static struct tcf_proto **ingress_find_tcf(struct Qdisc *sch, unsigned long cl)
{
	struct ingress_qdisc_data *p = qdisc_priv(sch);

	return &p->filter_list;
}

/* --------------------------- Qdisc operations ---------------------------- */

static int ingress_enqueue(struct sk_buff *skb, struct Qdisc *sch)
{
	struct ingress_qdisc_data *p = qdisc_priv(sch);
	struct tcf_result res;
	int result;

	result = tc_classify(skb, p->filter_list, &res);

	qdisc_bstats_update(sch, skb);
	switch (result) {
	case TC_ACT_SHOT:
		result = TC_ACT_SHOT;
		sch->qstats.drops++;
		break;
	case TC_ACT_STOLEN:
	case TC_ACT_QUEUED:
		result = TC_ACT_STOLEN;
		break;
	case TC_ACT_RECLASSIFY:
	case TC_ACT_OK:
		skb->tc_index = TC_H_MIN(res.classid);
	default:
		result = TC_ACT_OK;
		break;
	}

	return result;
}

/* ------------------------------------------------------------- */

static void ingress_destroy(struct Qdisc *sch)
{
	struct ingress_qdisc_data *p = qdisc_priv(sch);

	tcf_destroy_chain(&p->filter_list);
}

static int ingress_dump(struct Qdisc *sch, struct sk_buff *skb)
{
	struct nlattr *nest;

	nest = nla_nest_start(skb, TCA_OPTIONS);
	if (nest == NULL)
		goto nla_put_failure;
	nla_nest_end(skb, nest);
	return skb->len;

nla_put_failure:
	nla_nest_cancel(skb, nest);
	return -1;
}

static const struct Qdisc_class_ops ingress_class_ops = {
	.leaf		=	ingress_leaf,
	.get		=	ingress_get,
	.put		=	ingress_put,
	.walk		=	ingress_walk,
	.tcf_chain	=	ingress_find_tcf,
	.bind_tcf	=	ingress_bind_filter,
	.unbind_tcf	=	ingress_put,
};

static struct Qdisc_ops ingress_qdisc_ops __read_mostly = {
	.cl_ops		=	&ingress_class_ops,
	.id		=	"ingress",
	.priv_size	=	sizeof(struct ingress_qdisc_data),
	.enqueue	=	ingress_enqueue,
	.destroy	=	ingress_destroy,
	.dump		=	ingress_dump,
	.owner		=	THIS_MODULE,
};

/*
 * clsact (backport of the 4.5 qdisc for the 3.10 ingress machinery): attached
 * like "ingress" (parent ffff:fff1), with two filter chains, ingress
 * (ffff:fff2, run by handle_ing() like the ingress qdisc) and egress
 * (ffff:fff3, run from dev_queue_xmit() through clsact_egress_classify()).
 * Filter changes take the qdisc lock (tcf_tree_lock), so do both classifiers.
 * Unlike "ingress", the ingress verdict TC_ACT_REDIRECT is passed back to
 * handle_ing() for eBPF bpf_redirect() (direct-action cls_bpf).
 */
struct clsact_sched_data {
	struct tcf_proto	*ingress_list;
	struct tcf_proto	*egress_list;
};

static unsigned long clsact_get(struct Qdisc *sch, u32 classid)
{
	switch (TC_H_MIN(classid)) {
	case TC_H_MIN(TC_H_MIN_INGRESS):
	case TC_H_MIN(TC_H_MIN_EGRESS):
		return TC_H_MIN(classid);
	default:
		return 0;
	}
}

static unsigned long clsact_bind_filter(struct Qdisc *sch,
					unsigned long parent, u32 classid)
{
	return clsact_get(sch, classid);
}

static struct tcf_proto **clsact_find_tcf(struct Qdisc *sch, unsigned long cl)
{
	struct clsact_sched_data *q = qdisc_priv(sch);

	switch (cl) {
	case TC_H_MIN(TC_H_MIN_INGRESS):
		return &q->ingress_list;
	case TC_H_MIN(TC_H_MIN_EGRESS):
		return &q->egress_list;
	default:
		return NULL;
	}
}

/*
 * Both classifiers run under the qdisc lock. A filter that transmits from
 * inside the chain (bpf_clone_redirect(), mirred) to a device with clsact
 * egress filters would take a second such lock and could deadlock, so
 * clsact_egress_classify() drops those packets. bpf_redirect() is fine: it
 * transmits after the lock is released.
 */
static DEFINE_PER_CPU(int, clsact_running);

static int clsact_verdict(struct Qdisc *sch, struct sk_buff *skb,
			  struct tcf_proto *list)
{
	struct tcf_result res;
	int result;

	qdisc_skb_cb(skb)->pkt_len = skb->len;
	__this_cpu_inc(clsact_running);
	result = tc_classify(skb, list, &res);
	__this_cpu_dec(clsact_running);
	qdisc_bstats_update(sch, skb);

	switch (result) {
	case TC_ACT_SHOT:
		sch->qstats.drops++;
		break;
	case TC_ACT_STOLEN:
	case TC_ACT_QUEUED:
		result = TC_ACT_STOLEN;
		break;
	case TC_ACT_REDIRECT:
		break;
	case TC_ACT_RECLASSIFY:
	case TC_ACT_OK:
		skb->tc_index = TC_H_MIN(res.classid);
	default:
		result = TC_ACT_OK;
		break;
	}
	return result;
}

/* ingress side: called by ing_filter() with the qdisc lock held */
static int clsact_enqueue(struct sk_buff *skb, struct Qdisc *sch)
{
	struct clsact_sched_data *q = qdisc_priv(sch);

	return clsact_verdict(sch, skb, q->ingress_list);
}

/* egress side: called from dev_queue_xmit() (BH disabled, RCU held) */
int clsact_egress_classify(struct Qdisc *sch, struct sk_buff *skb)
{
	struct clsact_sched_data *q = qdisc_priv(sch);
	int result = TC_ACT_OK;

	if (!ACCESS_ONCE(q->egress_list))
		return TC_ACT_OK;
	if (unlikely(__this_cpu_read(clsact_running)))
		return TC_ACT_SHOT;

	spin_lock(qdisc_lock(sch));
	if (likely(!test_bit(__QDISC_STATE_DEACTIVATED, &sch->state)))
		result = clsact_verdict(sch, skb, q->egress_list);
	spin_unlock(qdisc_lock(sch));

	return result;
}

static int clsact_init(struct Qdisc *sch, struct nlattr *opt)
{
	sch->flags |= TCQ_F_CLSACT;
	net_inc_egress_queue();
	return 0;
}

static void clsact_destroy(struct Qdisc *sch)
{
	struct clsact_sched_data *q = qdisc_priv(sch);

	tcf_destroy_chain(&q->egress_list);
	tcf_destroy_chain(&q->ingress_list);
	net_dec_egress_queue();
}

static const struct Qdisc_class_ops clsact_class_ops = {
	.leaf		=	ingress_leaf,
	.get		=	clsact_get,
	.put		=	ingress_put,
	.walk		=	ingress_walk,
	.tcf_chain	=	clsact_find_tcf,
	.bind_tcf	=	clsact_bind_filter,
	.unbind_tcf	=	ingress_put,
};

static struct Qdisc_ops clsact_qdisc_ops __read_mostly = {
	.cl_ops		=	&clsact_class_ops,
	.id		=	"clsact",
	.priv_size	=	sizeof(struct clsact_sched_data),
	.enqueue	=	clsact_enqueue,
	.init		=	clsact_init,
	.destroy	=	clsact_destroy,
	.dump		=	ingress_dump,
	.owner		=	THIS_MODULE,
};

static int __init ingress_module_init(void)
{
	int ret;

	ret = register_qdisc(&ingress_qdisc_ops);
	if (!ret) {
		ret = register_qdisc(&clsact_qdisc_ops);
		if (ret)
			unregister_qdisc(&ingress_qdisc_ops);
	}
	return ret;
}

static void __exit ingress_module_exit(void)
{
	unregister_qdisc(&ingress_qdisc_ops);
	unregister_qdisc(&clsact_qdisc_ops);
}

module_init(ingress_module_init)
module_exit(ingress_module_exit)
MODULE_LICENSE("GPL");
