// SPDX-License-Identifier: GPL-2.0
#include <linux/version.h>
#include <linux/netdevice.h>
#include <linux/if_addrlabel.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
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
	int cover, remaining;
	unsigned int offset;
	bool hidden, have_dst = false;
	uid_t uid = from_kuid(&init_user_ns, current_uid());

	if (!skb || !skb->sk || !nlh || !is_hook_active(HOOK_RT_FILL, uid) ||
	    !is_target_uid_val(uid))
		return NULL;
	cover = atomic_read(&global_cover_ifindex);
	if (cover <= 0 || is_active_vpn_ifindex(cover) || skb_is_nonlinear(skb) ||
	    (unsigned long)nlh < (unsigned long)skb->data)
		return NULL;
	offset = (unsigned long)nlh - (unsigned long)skb->data;
	if (offset > skb->len || skb->len - offset < sizeof(*nlh) ||
	    nlh->nlmsg_type != RTM_GETROUTE || (nlh->nlmsg_flags & NLM_F_DUMP) ||
	    nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)) ||
	    NLMSG_ALIGN(nlh->nlmsg_len) > skb->len - offset)
		return NULL;
	rtm = NLMSG_DATA(nlh);
	if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 32 ||
	    rtm->rtm_src_len || rtm->rtm_tos)
		return NULL;
	remaining = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm));
	for (attr = RTM_RTA(rtm); RTA_OK(attr, remaining); attr = RTA_NEXT(attr, remaining)) {
		__be32 value;
		int type = attr->rta_type & NLA_TYPE_MASK;
		if (RTA_PAYLOAD(attr) != sizeof(value))
			return NULL;
		memcpy(&value, RTA_DATA(attr), sizeof(value));
		if (type == RTA_DST) {
			if (have_dst && value != fl.daddr)
				return NULL;
			fl.daddr = value;
			have_dst = true;
		} else if (type != RTA_MARK || value != 0) {
			return NULL;
		}
	}
	if (!have_dst || remaining)
		return NULL;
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
	skb_pull(copy, offset);
	skb_trim(copy, NLMSG_ALIGN(nlh->nlmsg_len));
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

bool vpnhide_should_hide_ifindex(u32 ifindex)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());

	if (!ifindex || !is_hook_active(HOOK_RTNL_FILL, uid) ||
	    !is_target_uid_val(uid) || !is_active_vpn_ifindex(ifindex))
		return false;
	record_kmod_intercept(uid, HOOK_RTNL_FILL);
	return true;
}
EXPORT_SYMBOL_GPL(vpnhide_should_hide_ifindex);

bool vpnhide_point_route_hidden(const struct nlmsghdr *nlh, bool ipv6)
{
	const struct rtmsg *rtm;
	struct rtattr *a;
	int rem;
	uid_t uid = from_kuid(&init_user_ns, current_uid());

	if (!nlh || nlh->nlmsg_type != RTM_GETROUTE ||
	    (nlh->nlmsg_flags & NLM_F_DUMP) ||
	    nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)) ||
	    !is_hook_active(HOOK_RT_FILL, uid) || !is_target_uid_val(uid))
		return false;
	rtm = NLMSG_DATA(nlh);
	if (rtm->rtm_family != (ipv6 ? AF_INET6 : AF_INET))
		return false;
	rem = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm));
	for (a = RTM_RTA(rtm); RTA_OK(a, rem); a = RTA_NEXT(a, rem)) {
		u32 index;
		int type = a->rta_type & NLA_TYPE_MASK;
		if (type != RTA_IIF && (ipv6 || type != RTA_OIF))
			continue;
		if (RTA_PAYLOAD(a) != sizeof(index))
			continue;
		memcpy(&index, RTA_DATA(a), sizeof(index));
		if (index && is_active_vpn_ifindex(index)) {
			record_kmod_intercept(uid, HOOK_RT_FILL);
			return true;
		}
	}
	return false;
}
EXPORT_SYMBOL_GPL(vpnhide_point_route_hidden);

int vpnhide_point_query_error(const struct nlmsghdr *nlh)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	u32 index;
	int error = -ENODEV;

	if (!nlh || (nlh->nlmsg_flags & NLM_F_DUMP))
		return 0;
	switch (nlh->nlmsg_type) {
	case RTM_GETADDRLABEL:
		if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrlblmsg)))
			return 0;
		index = ((struct ifaddrlblmsg *)NLMSG_DATA(nlh))->ifal_index;
		error = -EINVAL;
		break;
	case RTM_GETSTATS: {
		const struct if_stats_msg *stats;
		if (nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*stats)))
			return 0;
		stats = NLMSG_DATA(nlh);
		if (stats->filter_mask)
			return 0;
		index = stats->ifindex;
		break;
	}
	case RTM_GETMDB: {
		const struct br_port_msg *port;
		if (nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*port)))
			return 0;
		port = NLMSG_DATA(nlh);
		if (port->family != AF_BRIDGE)
			return 0;
		index = port->ifindex;
		break;
	}
	case RTM_GETNEIGH: {
		const struct ndmsg *neigh;
		struct rtattr *a;
		int rem;
		if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*neigh)))
			return 0;
		neigh = NLMSG_DATA(nlh);
		if (neigh->ndm_family == AF_BRIDGE) {
			rem = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*neigh));
			a = (struct rtattr *)((char *)neigh + NLMSG_ALIGN(sizeof(*neigh)));
			if (!RTA_OK(a, rem) || a->rta_type != NDA_LLADDR ||
			    RTA_PAYLOAD(a) != ETH_ALEN || RTA_ALIGN(a->rta_len) != rem)
				return 0;
		} else if ((neigh->ndm_family != AF_INET && neigh->ndm_family != AF_INET6) ||
		           nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*neigh))) {
			return 0;
		}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		if (neigh->ndm_family != AF_BRIDGE)
			return 0;
#endif
		index = neigh->ndm_ifindex;
		break;
	}
	default:
		return 0;
	}
	return vpnhide_should_hide_ifindex(index) ? error : 0;
#else
	return 0;
#endif
}
EXPORT_SYMBOL_GPL(vpnhide_point_query_error);

int vpnhide_netconf_missing_error(bool ipv6)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
	return -EINVAL;
#else
	return ipv6 ? -EINVAL : -ENODEV;
#endif
}
EXPORT_SYMBOL_GPL(vpnhide_netconf_missing_error);

bool vpnhide_should_hide_ioctl_name(const char *name)
{
	uid_t uid = from_kuid(&init_user_ns, current_uid());
	char base[IFNAMSIZ];
	char *alias;

	if (!name || !is_hook_active(HOOK_DEV_IOCTL, uid) ||
	    !is_target_uid_val(uid))
		return false;
	strscpy(base, name, sizeof(base));
	alias = strchr(base, ':');
	if (alias)
		*alias = '\0';
	if (!is_active_vpn_ifname(base))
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

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	/* Android netd explicit-network rules associate table 1000 + ifindex
	 * with the interface. Limit this heuristic to the known rule shape. */
	if (rule->pref == 13000 && rule->mark_mask == 0xcffff &&
	    (rule->mark & 0xc0000) == 0xc0000 && rule->table > 1000 &&
	    is_active_vpn_ifindex(rule->table - 1000)) {
		rcu_read_unlock();
		record_kmod_intercept(uid, HOOK_FIB_RULE_FILL);
		return true;
	}

#endif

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
