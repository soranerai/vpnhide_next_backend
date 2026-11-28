// SPDX-License-Identifier: GPL-2.0
#include <linux/version.h>
#include <linux/netdevice.h>
#include <net/fib_rules.h>
#include <net/route.h>
#include <net/sock.h>
#include "vpnhide.h"

/* Return a private rewritten request, preserving the original skb. */
struct sk_buff *vpnhide_rewrite_getroute(struct sk_buff *skb, struct nlmsghdr *nlh)
{
	struct rtmsg *rtm;
	struct rtattr *attr, *oif;
	struct flowi4 fl = {};
	struct rtable *rt;
	struct sk_buff *copy;
	struct nlmsghdr *copy_nlh;
	int cover;
	bool hidden;
	uid_t uid = from_kuid(&init_user_ns, current_uid());

	if (!skb || !skb->sk || !nlh || !is_hook_active(HOOK_RT_FILL, uid) ||
	    !is_target_uid_val(uid))
		return NULL;
	cover = atomic_read(&global_cover_ifindex);
	if (cover <= 0 || is_active_vpn_ifindex(cover) ||
	    (void *)nlh != (void *)skb->data || skb_is_nonlinear(skb) ||
	    nlh->nlmsg_type != RTM_GETROUTE || (nlh->nlmsg_flags & NLM_F_DUMP) ||
	    nlh->nlmsg_len != NLMSG_LENGTH(sizeof(struct rtmsg)) + RTA_LENGTH(sizeof(__be32)) ||
	    NLMSG_ALIGN(nlh->nlmsg_len) != skb->len)
		return NULL;
	rtm = NLMSG_DATA(nlh);
	attr = RTM_RTA(rtm);
	if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 32 ||
	    rtm->rtm_src_len || rtm->rtm_tos ||
	    (attr->rta_type & NLA_TYPE_MASK) != RTA_DST ||
	    attr->rta_len != RTA_LENGTH(sizeof(__be32)))
		return NULL;
	memcpy(&fl.daddr, RTA_DATA(attr), sizeof(fl.daddr));
#ifdef flowi4_uid
	fl.flowi4_uid = current_uid();
#endif
	fl.flowi4_proto = IPPROTO_UDP;
	rt = ip_route_output_key(sock_net(skb->sk), &fl);
	if (IS_ERR(rt))
		return NULL;
	hidden = rt->dst.dev && is_active_vpn_ifindex(rt->dst.dev->ifindex);
	ip_rt_put(rt);
	if (!hidden)
		return NULL;
	copy = skb_copy_expand(skb, skb_headroom(skb), RTA_SPACE(sizeof(u32)), GFP_KERNEL);
	if (!copy)
		return NULL;
	copy->sk = skb->sk;
	copy_nlh = (struct nlmsghdr *)copy->data;
	oif = (struct rtattr *)skb_put(copy, RTA_SPACE(sizeof(u32)));
	oif->rta_type = RTA_OIF;
	oif->rta_len = RTA_LENGTH(sizeof(u32));
	memcpy(RTA_DATA(oif), &cover, sizeof(u32));
	copy_nlh->nlmsg_len += RTA_SPACE(sizeof(u32));
	return copy;
}
EXPORT_SYMBOL_GPL(vpnhide_rewrite_getroute);
/* Point replies that were not rewritten must not expose a hidden OIF. */
bool vpnhide_hidden_route_reply(struct sk_buff *skb)
{
	struct nlmsghdr hdr;
	struct rtmsg route;
	unsigned int pos, end;
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	if (!is_hook_active(HOOK_RT_FILL, uid) || !is_target_uid_val(uid) ||
	    !skb || skb_copy_bits(skb, 0, &hdr, sizeof(hdr)) ||
	    hdr.nlmsg_type != RTM_NEWROUTE ||
	    hdr.nlmsg_len < NLMSG_LENGTH(sizeof(route)) || hdr.nlmsg_len > skb->len ||
	    skb_copy_bits(skb, NLMSG_HDRLEN, &route, sizeof(route)) ||
	    route.rtm_family != AF_INET)
		return false;
	pos = NLMSG_LENGTH(sizeof(route));
	end = hdr.nlmsg_len;
	while (pos + sizeof(struct rtattr) <= end) {
		struct rtattr attr;
		u32 ifindex;
		unsigned int step;
		if (skb_copy_bits(skb, pos, &attr, sizeof(attr)) ||
		    attr.rta_len < sizeof(attr) || attr.rta_len > end - pos)
			return false;
		if ((attr.rta_type & NLA_TYPE_MASK) == RTA_OIF &&
		    attr.rta_len >= RTA_LENGTH(sizeof(ifindex)) &&
		    !skb_copy_bits(skb, pos + RTA_LENGTH(0), &ifindex, sizeof(ifindex)) &&
		    is_active_vpn_ifindex(ifindex)) {
			record_kmod_intercept(uid, HOOK_RT_FILL);
			return true;
		}
		step = RTA_ALIGN(attr.rta_len);
		if (step > end - pos)
			break;
		pos += step;
	}
	return false;
}
EXPORT_SYMBOL_GPL(vpnhide_hidden_route_reply);

static bool vpnhide_should_hide_dev_for_hook(const struct net_device *dev, int hook)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	if (!dev || !is_hook_active(hook, uid) || !is_target_uid_val(uid) ||
	    !is_active_vpn_ifindex(dev->ifindex))
		return false;
	record_kmod_intercept(uid, hook);
	return true;
}

bool vpnhide_should_hide_dev_hook(const struct net_device *dev, int hook)
{
	return vpnhide_should_hide_dev_for_hook(dev, hook);
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_dev_hook);

bool vpnhide_should_hide_ioctl_name(const char *name)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	if (!name || !is_hook_active(HOOK_DEV_IOCTL, uid) ||
	    !is_target_uid_val(uid) || !is_active_vpn_ifname(name))
		return false;
	record_kmod_intercept(uid, HOOK_DEV_IOCTL);
	return true;
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_ioctl_name);

bool vpnhide_should_hide_ioctl(const struct net_device *dev)
{
	return vpnhide_should_hide_dev_for_hook(dev, HOOK_DEV_IOCTL);
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_ioctl);

bool vpnhide_should_hide_ifconf(const struct net_device *dev)
{
	return vpnhide_should_hide_dev_for_hook(dev, HOOK_SOCK_IOCTL);
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_ifconf);

bool vpnhide_should_hide_qdisc(const struct net_device *dev)
{
	return vpnhide_should_hide_dev_for_hook(dev, HOOK_TC_FILL_QDISC);
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_qdisc);

bool vpnhide_should_hide_dev(const struct net_device *dev)
{
	uid_t uid;

	if (!(vpnhide_active_hooks_mask() & BIT(HOOK_RTNL_FILL)))
		return false;
	uid = from_kuid(&init_user_ns, current_uid());
	if (!is_hook_active(HOOK_RTNL_FILL, uid))
		return false;
	if (!is_target_uid_val(uid))
		return false;
	if (!is_active_vpn_ifindex(dev->ifindex))
		return false;

	record_kmod_intercept(uid, HOOK_RTNL_FILL);
	return true;
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_dev);

bool vpnhide_skip_fib_rule(struct sk_buff *skb, struct fib_rule *rule)
{
	uid_t uid;

	if (!(vpnhide_active_hooks_mask() & BIT(HOOK_FIB_RULE_FILL)))
		return false;
	uid = from_kuid(&init_user_ns, current_uid());
	if (!is_hook_active(HOOK_FIB_RULE_FILL, uid))
		return false;
	if (!is_target_uid_val(uid))
		return false;

	rcu_read_lock();

	/* Hide rules that reference a VPN interface by name */
	if ((rule->iifname[0] != '\0' && is_active_vpn_ifname(rule->iifname)) ||
	    (rule->oifname[0] != '\0' && is_active_vpn_ifname(rule->oifname))) {
		rcu_read_unlock();
		record_kmod_intercept(uid, HOOK_FIB_RULE_FILL);
		return true;
	}

	/* Hide UID split-routing rules — covers "RTM_GETRULE UID route leak":
	 * any rule with a uid_range that includes the target or any app UID
	 * (>= 10000) pointing to a non-main/default/local table. */
	#ifdef VPNHIDE_FIB_RULE_HAS_UID_RANGE
	{
		uid_t start = from_kuid(&init_user_ns, rule->uid_range.start);
		uid_t end   = from_kuid(&init_user_ns, rule->uid_range.end);

		if (end != (uid_t)~0 &&
		    (start >= 10000 || end >= 10000 ||
		     is_target_uid_val(start) || is_target_uid_val(end)) &&
		    rule->table != 253 && rule->table != 254 &&
		    rule->table != 255 && rule->table > 100) {
			rcu_read_unlock();
			record_kmod_intercept(uid, HOOK_FIB_RULE_FILL);
			return true;
		}
	}
	#endif

	rcu_read_unlock();
	return false;
}
EXPORT_SYMBOL_GPL(vpnhide_skip_fib_rule);
