#include "vpnhide_kmod.h"
#include <linux/compat.h>
#include <linux/if_addrlabel.h>
#include <linux/if_bridge.h>
#include <linux/neighbour.h>
#include <linux/if_link.h>
#include <linux/pkt_sched.h>

/* --- dev_ioctl hook --- */

struct dev_ioctl_data {
  unsigned int cmd;
  struct ifreq *kifr;
  char input_name[IFNAMSIZ];
};

static int dev_ioctl_entry(struct kretprobe_instance *ri,
                           struct pt_regs *regs) {
  struct dev_ioctl_data *data;
  if (!is_hook_active(HOOK_DEV_IOCTL, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->cmd = (unsigned int)regs->regs[1];
  data->kifr = (struct ifreq *)regs->regs[2];
  memset(data->input_name, 0, sizeof(data->input_name));
  if (data->kifr) {
    memcpy(data->input_name, data->kifr->ifr_name, IFNAMSIZ);
    data->input_name[IFNAMSIZ - 1] = '\0';
  }

  vpnhide_dbg("dev_ioctl_entry: uid=%u cmd=0x%x\n",
              from_kuid(&init_user_ns, current_uid()), data->cmd);
  return 0;
}

static int dev_ioctl_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct dev_ioctl_data *data = (void *)ri->data;
  char name[IFNAMSIZ];
  char *alias;
  int ret = (int)regs_return_value(regs);
  if (ret != 0 && ret != -EADDRNOTAVAIL)
    return 0;

  if (!data->kifr)
    return 0;

  /* SIOCGIFNAME supplies an index, not an input name. Other ioctls
   * must match the original name even when the kernel returns an error. */
  if (data->cmd == SIOCGIFNAME && ret == 0)
    memcpy(name, data->kifr->ifr_name, IFNAMSIZ);
  else
    memcpy(name, data->input_name, IFNAMSIZ);
  name[IFNAMSIZ - 1] = '\0';
  alias = strchr(name, ':');
  if (alias)
    *alias = '\0';

  if (is_active_vpn_ifname(name)) {
    vpnhide_dbg("dev_ioctl_ret: hiding iface=%s cmd=0x%x\n", name, data->cmd);
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 0);
    regs_set_return_value(regs, -ENODEV);
  }

  return 0;
}

struct kretprobe dev_ioctl_krp = {
    .handler = dev_ioctl_ret,
    .entry_handler = dev_ioctl_entry,
    .data_size = sizeof(struct dev_ioctl_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "dev_ioctl",
};

/* IPv4 address ioctls are handled by devinet_ioctl with a kernel-space
 * ifreq. Return ENODEV there, before inet_ioctl can copy the successful
 * result to userspace. A return probe on inet_ioctl is too late: it can
 * change errno but cannot undo the already-visible address. */
struct kretprobe devinet_ioctl_krp = {
    .handler = dev_ioctl_ret,
    .entry_handler = dev_ioctl_entry,
    .data_size = sizeof(struct dev_ioctl_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "devinet_ioctl",
};

/* SIOCGIFCONF must filter before the kernel writes any entries. Redirect the
 * socket file callbacks rather than inlineable dev_ifconf/inet_gifconf. */
typedef long (*vh_sock_ioctl_fn)(struct file *, unsigned int, unsigned long);
typedef int (*vh_inet_gifconf_fn)(struct net_device *, char __user *, int, int);
static vh_sock_ioctl_fn vh_orig_sock_ioctl;
#ifdef CONFIG_COMPAT
static vh_sock_ioctl_fn vh_orig_compat_sock_ioctl;
#endif
static vh_inet_gifconf_fn vh_inet_gifconf;
static bool vh_ifconf_ready;

static noinline __nocfi long vh_call_sock_ioctl(vh_sock_ioctl_fn fn, struct file *file,
                                                unsigned int cmd, unsigned long arg)
{
  long ret = fn(file, cmd, arg);
  barrier();
  return ret;
}
static noinline __nocfi int vh_call_inet_gifconf(struct net_device *dev,
                                                  char __user *buf, int len, int size)
{
  int ret = vh_inet_gifconf(dev, buf, len, size);
  barrier();
  return ret;
}

static long vh_ifconf(struct file *file, unsigned long arg, bool compat)
{
  struct socket *sock = file ? file->private_data : NULL;
  struct net_device *dev;
  struct ifconf ifc;
  char __user *buf;
  int len, total = 0, done, size;
#ifdef CONFIG_COMPAT
  struct compat_ifconf ifc32;
#endif
  if (!sock || !sock->sk)
    return -ENOTSOCK;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
  /* Older native sock_ioctl first gives the protocol its ioctl. Compat has
   * a separate SIOCGIFCONF dispatch and does not do this. */
  if (!compat) {
    int err = READ_ONCE(sock->ops)->ioctl(sock, SIOCGIFCONF, arg);
    if (err != -ENOIOCTLCMD)
      return err;
  }
#endif
#ifdef CONFIG_COMPAT
  if (compat) {
    if (copy_from_user(&ifc32, (void __user *)arg, sizeof(ifc32)))
      return -EFAULT;
    buf = compat_ptr(ifc32.ifcbuf);
    len = ifc32.ifc_len;
    size = sizeof(struct compat_ifreq);
  } else
#endif
  {
    if (copy_from_user(&ifc, (void __user *)arg, sizeof(ifc)))
      return -EFAULT;
    buf = ifc.ifc_buf;
    len = ifc.ifc_len;
    size = sizeof(struct ifreq);
  }
  rtnl_lock();
  for_each_netdev(sock_net(sock->sk), dev) {
    if (is_active_vpn_ifindex(dev->ifindex)) {
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 0);
      continue;
    }
    done = vh_call_inet_gifconf(dev, buf ? buf + total : NULL,
                                buf ? len - total : 0, size);
    if (done < 0) {
      rtnl_unlock();
      return -EFAULT;
    }
    total += done;
  }
  rtnl_unlock();
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
#ifdef CONFIG_COMPAT
  if (compat) {
    ifc32.ifc_len = total;
    return copy_to_user((void __user *)arg, &ifc32, sizeof(ifc32)) ? -EFAULT : 0;
  }
#endif
  ifc.ifc_len = total;
  return copy_to_user((void __user *)arg, &ifc, sizeof(ifc)) ? -EFAULT : 0;
#else
  return put_user(total, (int __user *)arg) ? -EFAULT : 0;
#endif
}

static noinline long vh_sock_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
  uid_t uid = from_kuid(&init_user_ns, current_uid());
  if (cmd == SIOCGIFCONF && is_hook_active(HOOK_SOCK_IOCTL, uid) && is_target_uid_val(uid))
    return vh_ifconf(file, arg, in_compat_syscall());
  return vh_call_sock_ioctl(vh_orig_sock_ioctl, file, cmd, arg);
}
#ifdef CONFIG_COMPAT
static noinline long vh_compat_sock_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
  uid_t uid = from_kuid(&init_user_ns, current_uid());
  if (cmd == SIOCGIFCONF && is_hook_active(HOOK_SOCK_IOCTL, uid) && is_target_uid_val(uid))
    return vh_ifconf(file, arg, true);
  return vh_call_sock_ioctl(vh_orig_compat_sock_ioctl, file, cmd, arg);
}
#endif
static int vh_ifconf_pre(struct kprobe *kp, struct pt_regs *regs)
{
  if (!READ_ONCE(vh_ifconf_ready) || within_module(regs->regs[30], THIS_MODULE))
    return 0;
#ifdef CONFIG_COMPAT
  if (kp->addr == (kprobe_opcode_t *)vh_orig_compat_sock_ioctl)
    instruction_pointer_set(regs, (unsigned long)vh_compat_sock_ioctl);
  else
#endif
    instruction_pointer_set(regs, (unsigned long)vh_sock_ioctl);
  return 1;
}
static void vh_ifconf_post(struct kprobe *kp, struct pt_regs *regs, unsigned long flags)
{
  (void)kp; (void)regs; (void)flags;
}
static struct kprobe vh_ifconf_kp = {
  .symbol_name = "sock_ioctl", .pre_handler = vh_ifconf_pre, .post_handler = vh_ifconf_post,
};
#ifdef CONFIG_COMPAT
static struct kprobe vh_compat_ifconf_kp = {
  .symbol_name = "compat_sock_ioctl", .pre_handler = vh_ifconf_pre, .post_handler = vh_ifconf_post,
};
#endif
int register_ifconf_redirect(void)
{
  struct kprobe lookup = { .symbol_name = "inet_gifconf" };
  int ret = register_kprobe(&lookup);
  if (ret)
    return ret;
  vh_inet_gifconf = (vh_inet_gifconf_fn)lookup.addr;
  unregister_kprobe(&lookup);
  ret = register_kprobe(&vh_ifconf_kp);
  if (ret)
    return ret;
  vh_orig_sock_ioctl = (vh_sock_ioctl_fn)vh_ifconf_kp.addr;
#ifdef CONFIG_COMPAT
  ret = register_kprobe(&vh_compat_ifconf_kp);
  if (ret) {
    unregister_kprobe(&vh_ifconf_kp);
    return ret;
  }
  vh_orig_compat_sock_ioctl = (vh_sock_ioctl_fn)vh_compat_ifconf_kp.addr;
#endif
  return 0;
}
void enable_ifconf_redirect(void) { WRITE_ONCE(vh_ifconf_ready, true); }
void rollback_ifconf_redirect(void)
{
#ifdef CONFIG_COMPAT
  unregister_kprobe(&vh_compat_ifconf_kp);
#endif
  unregister_kprobe(&vh_ifconf_kp);
}

/* --- Netlink link/address info hooks --- */

struct rtnl_fill_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int rtnl_fill_entry(struct kretprobe_instance *ri,
                           struct pt_regs *regs) {
  struct rtnl_fill_data *data;
  struct net_device *dev;

  if (!is_hook_active(HOOK_RTNL_FILL, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  dev = (struct net_device *)regs->regs[1];
  if (!dev || !is_active_vpn_ifindex(dev->ifindex))
    return 1;

  data = (void *)ri->data;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->saved_len = data->skb ? data->skb->len : 0;
  data->should_filter = true;

  vpnhide_dbg("rtnl_fill_entry: uid=%u target=1 iface=%s -> filter\n",
              from_kuid(&init_user_ns, current_uid()), dev->name);

  return 0;
}

static int rtnl_fill_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct rtnl_fill_data *data = (void *)ri->data;

  if (!data->should_filter || !data->skb)
    return 0;

  vpnhide_dbg("rtnl_fill_ret: trimming skb %u -> %u\n", data->skb->len,
              data->saved_len);
  record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  skb_trim(data->skb, data->saved_len);
  regs_set_return_value(regs, 0);
  return 0;
}

struct kretprobe rtnl_fill_krp = {
    .handler = rtnl_fill_ret,
    .entry_handler = rtnl_fill_entry,
    .data_size = sizeof(struct rtnl_fill_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "rtnl_fill_ifinfo",
};

struct inet6_fill_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int inet6_fill_entry(struct kretprobe_instance *ri,
                            struct pt_regs *regs) {
  struct inet6_fill_data *data;
  struct inet6_ifaddr *ifa;

  if (!is_hook_active(HOOK_INET6_FILL, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  ifa = (struct inet6_ifaddr *)regs->regs[1];
  if (!ifa || !ifa->idev || !ifa->idev->dev ||
      !is_active_vpn_ifindex(ifa->idev->dev->ifindex))
    return 1;

  data = (void *)ri->data;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->saved_len = data->skb ? data->skb->len : 0;
  data->should_filter = true;
  vpnhide_dbg("inet6_fill_entry: uid=%u iface=%s -> filter\n",
              from_kuid(&init_user_ns, current_uid()), ifa->idev->dev->name);

  return 0;
}

static int inet6_fill_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct inet6_fill_data *data = (void *)ri->data;

  if (!data->should_filter || !data->skb)
    return 0;

  vpnhide_dbg("inet6_fill_ret: trimming skb %u -> %u\n", data->skb->len,
              data->saved_len);
  record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  skb_trim(data->skb, data->saved_len);
  regs_set_return_value(regs, 0);
  return 0;
}

struct kretprobe inet6_fill_krp = {
    .handler = inet6_fill_ret,
    .entry_handler = inet6_fill_entry,
    .data_size = sizeof(struct inet6_fill_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "inet6_fill_ifaddr",
};

struct inet_fill_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int inet_fill_entry(struct kretprobe_instance *ri,
                           struct pt_regs *regs) {
  struct inet_fill_data *data;
  struct in_ifaddr *ifa;

  if (!is_hook_active(HOOK_INET_FILL, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  ifa = (struct in_ifaddr *)regs->regs[1];
  if (!ifa || !ifa->ifa_dev || !ifa->ifa_dev->dev ||
      !is_active_vpn_ifindex(ifa->ifa_dev->dev->ifindex))
    return 1;

  data = (void *)ri->data;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->saved_len = data->skb ? data->skb->len : 0;
  data->should_filter = true;
  vpnhide_dbg("inet_fill_entry: uid=%u iface=%s -> filter\n",
              from_kuid(&init_user_ns, current_uid()), ifa->ifa_dev->dev->name);

  return 0;
}

static int inet_fill_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct inet_fill_data *data = (void *)ri->data;

  if (!data->should_filter || !data->skb)
    return 0;

  vpnhide_dbg("inet_fill_ret: trimming skb %u -> %u\n", data->skb->len,
              data->saved_len);
  record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  skb_trim(data->skb, data->saved_len);
  regs_set_return_value(regs, 0);
  return 0;
}

struct kretprobe inet_fill_krp = {
    .handler = inet_fill_ret,
    .entry_handler = inet_fill_entry,
    .data_size = sizeof(struct inet_fill_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "inet_fill_ifaddr",
};

/* Filter stats and netconf records for the same interfaces as link dumps.
 * Point replies need an error: trimming them and reporting success would
 * leave the requester waiting for a message that can never arrive. */
struct vh_ifindex_fill_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  int missing_errno;
};

static int vh_ifindex_fill_entry(struct kretprobe_instance *ri,
                                 struct pt_regs *regs, int kind) {
  struct vh_ifindex_fill_data *data = (void *)ri->data;
  struct net_device *dev;
  int index;

  if (!is_hook_active(HOOK_RTNL_FILL, from_kuid(&init_user_ns, current_uid())) ||
      !is_target_uid())
    return 1;
  if (kind == 0) {
    dev = (struct net_device *)regs->regs[1];
    if (!dev)
      return 1;
    index = dev->ifindex;
    data->missing_errno = ENODEV;
  } else {
    index = (int)regs->regs[1];
    /* Older IPv4 netconf handlers return EINVAL for an unknown ifindex;
     * current kernels return ENODEV. IPv6 returns EINVAL on both. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    data->missing_errno = EINVAL;
#else
    data->missing_errno = kind == 2 ? EINVAL : ENODEV;
#endif
  }
  if (index <= 0 || !is_active_vpn_ifindex(index))
    return 1;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->saved_len = data->skb ? data->skb->len : 0;
  return data->skb ? 0 : 1;
}

static int vh_ifindex_fill_ret(struct kretprobe_instance *ri,
                               struct pt_regs *regs) {
  struct vh_ifindex_fill_data *data = (void *)ri->data;
  struct nlmsghdr hdr;
  bool multipart;

  if ((int)regs_return_value(regs) < 0 ||
      data->skb->len < data->saved_len + sizeof(hdr) ||
      skb_copy_bits(data->skb, data->saved_len, &hdr, sizeof(hdr)))
    return 0;
  multipart = !!(hdr.nlmsg_flags & NLM_F_MULTI);
  skb_trim(data->skb, data->saved_len);
  record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  regs_set_return_value(regs, multipart ? 0 : -data->missing_errno);
  return 0;
}

#define VH_IFINDEX_FILL_PROBE(var, symbol, kind) \
static int var##_entry(struct kretprobe_instance *ri, struct pt_regs *regs) \
{ return vh_ifindex_fill_entry(ri, regs, kind); } \
struct kretprobe var = { \
  .handler = vh_ifindex_fill_ret, .entry_handler = var##_entry, \
  .data_size = sizeof(struct vh_ifindex_fill_data), \
  .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE, .kp.symbol_name = symbol, \
}
VH_IFINDEX_FILL_PROBE(vh_stats_fill_krp, "rtnl_fill_statsinfo", 0);
VH_IFINDEX_FILL_PROBE(vh_netconf4_fill_krp, "inet_netconf_fill_devconf", 1);
VH_IFINDEX_FILL_PROBE(vh_netconf6_fill_krp, "inet6_netconf_fill_devconf", 2);

/* IPv6 multicast and anycast records both carry an ifaddrmsg; inspect the
 * serialized index so the probe does not depend on private address layouts. */
static int vh_group_fill_entry(struct kretprobe_instance *ri,
                               struct pt_regs *regs) {
  struct vh_ifindex_fill_data *data = (void *)ri->data;

  if (!is_hook_active(HOOK_INET6_FILL, from_kuid(&init_user_ns, current_uid())) ||
      !is_target_uid())
    return 1;
  data->skb = (struct sk_buff *)regs->regs[0];
  if (!data->skb)
    return 1;
  data->saved_len = data->skb->len;
  return 0;
}

static int vh_group_fill_ret(struct kretprobe_instance *ri,
                             struct pt_regs *regs) {
  struct vh_ifindex_fill_data *data = (void *)ri->data;
  struct { struct nlmsghdr hdr; struct ifaddrmsg addr; } msg;

  if ((int)regs_return_value(regs) < 0 ||
      data->skb->len < data->saved_len + sizeof(msg) ||
      skb_copy_bits(data->skb, data->saved_len, &msg, sizeof(msg)) ||
      msg.hdr.nlmsg_len < NLMSG_LENGTH(sizeof(msg.addr)) ||
      !is_active_vpn_ifindex(msg.addr.ifa_index))
    return 0;
  skb_trim(data->skb, data->saved_len);
  record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  return 0;
}

#define VH_GROUP_FILL_PROBE(var, symbol) \
struct kretprobe var = { \
  .handler = vh_group_fill_ret, .entry_handler = vh_group_fill_entry, \
  .data_size = sizeof(struct vh_ifindex_fill_data), \
  .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE, .kp.symbol_name = symbol, \
}
VH_GROUP_FILL_PROBE(vh_multicast_fill_krp, "inet6_fill_ifmcaddr");
VH_GROUP_FILL_PROBE(vh_anycast_fill_krp, "inet6_fill_ifacaddr");

/* Some LTO kernels inline the individual group serializers. Their shared
 * per-device dump still exists and appends all records for one interface. */
static int vh_in6_dump_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
  struct vh_ifindex_fill_data *data = (void *)ri->data;
  const struct inet6_dev *idev = (const struct inet6_dev *)regs->regs[0];
  uid_t uid = from_kuid(&init_user_ns, current_uid());

  if (!is_hook_active(HOOK_INET6_FILL, uid) || !is_target_uid_val(uid) ||
      !idev || !idev->dev || !is_active_vpn_ifindex(idev->dev->ifindex))
    return 1;
  data->skb = (struct sk_buff *)regs->regs[1];
  if (!data->skb)
    return 1;
  data->saved_len = data->skb->len;
  return 0;
}

static int vh_in6_dump_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
  struct vh_ifindex_fill_data *data = (void *)ri->data;

  if (data->skb->len > data->saved_len) {
    skb_trim(data->skb, data->saved_len);
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  }
  return 0;
}

struct kretprobe vh_in6_dump_krp = {
  .handler = vh_in6_dump_ret, .entry_handler = vh_in6_dump_entry,
  .data_size = sizeof(struct vh_ifindex_fill_data),
  .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE, .kp.symbol_name = "in6_dump_addrs",
};

/* Reject point lookups before their handler can serialize a reply or change
 * state. Dump requests and all write operations continue through the kernel. */
static noinline int vh_point_missing_device(struct sk_buff *skb,
                                             struct nlmsghdr *nlh,
                                             struct netlink_ext_ack *extack)
{
  return -ENODEV;
}

static noinline int vh_point_missing_label(struct sk_buff *skb,
                                            struct nlmsghdr *nlh,
                                            struct netlink_ext_ack *extack)
{
  return -EINVAL;
}

typedef int (*vh_point_getaddr_fn)(struct sk_buff *, struct nlmsghdr *,
                                    struct netlink_ext_ack *);
static vh_point_getaddr_fn vh_original_getaddr6;

static noinline __nocfi int vh_call_point_getaddr(struct sk_buff *skb,
    struct nlmsghdr *nlh, struct netlink_ext_ack *extack)
{
  int ret = vh_original_getaddr6(skb, nlh, extack);
  barrier();
  return ret;
}

/* The IPv6 GETADDR lookup may ignore an absent index. Re-run it with an
 * absent index to preserve the kernel's own lookup and validation semantics. */
static noinline int vh_point_getaddr6(struct sk_buff *skb, struct nlmsghdr *nlh,
                                     struct netlink_ext_ack *extack)
{
  unsigned int offset = (unsigned char *)nlh - skb->data;
  struct sk_buff *copy = skb_copy(skb, GFP_KERNEL);
  struct nlmsghdr *copy_nlh;
  int ret;

  if (!copy)
    return -ENOMEM;
  copy->sk = skb->sk;
  copy_nlh = (struct nlmsghdr *)(copy->data + offset);
  ((struct ifaddrmsg *)NLMSG_DATA(copy_nlh))->ifa_index = INT_MAX;
  ret = vh_call_point_getaddr(copy, copy_nlh, extack);
  copy->sk = NULL;
  kfree_skb(copy);
  return ret;
}

static bool vh_route_hidden_index(const struct nlmsghdr *nlh, bool ipv6)
{
  const struct rtmsg *rtm;
  struct rtattr *a;
  int remaining;

  if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)))
    return false;
  rtm = NLMSG_DATA(nlh);
  if (rtm->rtm_family != (ipv6 ? AF_INET6 : AF_INET))
    return false;
  remaining = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm));
  for (a = RTM_RTA(rtm); RTA_OK(a, remaining); a = RTA_NEXT(a, remaining)) {
    u32 index;
    int type = a->rta_type & NLA_TYPE_MASK;
    if (type != RTA_IIF && (ipv6 || type != RTA_OIF))
      continue;
    if (RTA_PAYLOAD(a) != sizeof(index))
      continue;
    memcpy(&index, RTA_DATA(a), sizeof(index));
    if (index && is_active_vpn_ifindex(index))
      return true;
  }
  return false;
}

static int vh_point_index_pre(struct kprobe *kp, struct pt_regs *regs)
{
  struct sk_buff *skb = (struct sk_buff *)regs->regs[0];
  struct nlmsghdr *nlh = (struct nlmsghdr *)regs->regs[1];
  unsigned int index;
  uid_t uid = from_kuid(&init_user_ns, current_uid());
  unsigned long nlh_offset;

  if (within_module(regs->regs[30], THIS_MODULE) ||
      !skb || !nlh || skb_is_nonlinear(skb) || !is_target_uid_val(uid) ||
      !is_hook_active(HOOK_RTNL_FILL, uid) ||
      (unsigned long)nlh < (unsigned long)skb->data)
    return 0;
  nlh_offset = (unsigned long)nlh - (unsigned long)skb->data;
  if (nlh_offset > skb->len || skb->len - nlh_offset < sizeof(*nlh) ||
      nlh->nlmsg_len > skb->len - nlh_offset || (nlh->nlmsg_flags & NLM_F_DUMP))
    return 0;
  switch (nlh->nlmsg_type) {
  case RTM_GETADDR:
    if (!vh_original_getaddr6 ||
        nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg)) ||
        ((struct ifaddrmsg *)NLMSG_DATA(nlh))->ifa_family != AF_INET6)
      return 0;
    index = ((struct ifaddrmsg *)NLMSG_DATA(nlh))->ifa_index;
    if (!index || !is_active_vpn_ifindex(index))
      return 0;
    record_kmod_intercept(uid, 1);
    instruction_pointer_set(regs, (unsigned long)vh_point_getaddr6);
    return 1;
  case RTM_GETROUTE:
    if (!vh_route_hidden_index(nlh, true))
      return 0;
    record_kmod_intercept(uid, 1);
    instruction_pointer_set(regs, (unsigned long)vh_point_missing_device);
    return 1;
  case RTM_GETSTATS: {
    struct if_stats_msg *stats;
    if (nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*stats)))
      return 0;
    stats = NLMSG_DATA(nlh);
    if (stats->filter_mask)
      return 0;
    index = stats->ifindex;
    break;
  }
  case RTM_GETMDB: {
    struct br_port_msg *port;
    if (nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*port)))
      return 0;
    port = NLMSG_DATA(nlh);
    if (port->family != AF_BRIDGE)
      return 0;
    index = port->ifindex;
    break;
  }
  case RTM_GETNEIGH: {
    struct ndmsg *neigh;
    if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*neigh)))
      return 0;
    neigh = NLMSG_DATA(nlh);
    if (neigh->ndm_family == AF_BRIDGE) {
      struct rtattr *a;
      int rem = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*neigh));
      a = (struct rtattr *)((char *)neigh + NLMSG_ALIGN(sizeof(*neigh)));
      if (!RTA_OK(a, rem) || a->rta_type != NDA_LLADDR ||
          RTA_PAYLOAD(a) != ETH_ALEN || RTA_ALIGN(a->rta_len) != rem)
        return 0;
    } else if ((neigh->ndm_family != AF_INET && neigh->ndm_family != AF_INET6) ||
               nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*neigh))) {
      return 0;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    /* On 6.18 the unadorned IP request is rejected before device lookup. */
    if (neigh->ndm_family != AF_BRIDGE)
      return 0;
#endif
    index = neigh->ndm_ifindex;
    break;
  }
  case RTM_GETADDRLABEL:
    if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrlblmsg)))
      return 0;
    index = ((struct ifaddrlblmsg *)NLMSG_DATA(nlh))->ifal_index;
    break;
  case RTM_GETQDISC:
  case RTM_GETTCLASS:
  case RTM_GETTFILTER:
    if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct tcmsg)))
      return 0;
    index = ((struct tcmsg *)NLMSG_DATA(nlh))->tcm_ifindex;
    break;
  default:
    return 0;
  }
  if (!index || !is_active_vpn_ifindex(index))
    return 0;
  record_kmod_intercept(uid, 1);
  instruction_pointer_set(regs, (unsigned long)(nlh->nlmsg_type == RTM_GETADDRLABEL ?
                          vh_point_missing_label : vh_point_missing_device));
  return 1;
}

static void vh_point_index_post(struct kprobe *kp, struct pt_regs *regs,
                                unsigned long flags) { }

/* A filtered strict dump otherwise succeeds even when all of the hidden
 * interface's records were removed. Reject it before the dump callback runs. */
static noinline int vh_strict_dump_missing(struct sk_buff *skb,
                                          struct netlink_callback *cb)
{
  return -ENODEV;
}

static int vh_strict_dump_pre(struct kprobe *kp, struct pt_regs *regs)
{
  struct netlink_callback *cb = (struct netlink_callback *)regs->regs[1];
  const struct nlmsghdr *nlh;
  const struct ifaddrmsg *ifa;
  uid_t uid = from_kuid(&init_user_ns, current_uid());

  if (!is_target_uid_val(uid) || !is_hook_active(HOOK_RTNL_FILL, uid) ||
      !cb || !cb->strict_check || !(nlh = cb->nlh))
    return 0;
  if (nlh->nlmsg_type == RTM_GETNEIGH) {
    const struct ndmsg *ndm;
    struct rtattr *a;
    int rem;
    u32 index;
    if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ndm)))
      return 0;
    ndm = NLMSG_DATA(nlh);
    rem = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm));
    a = (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm)));
    if (ndm->ndm_family != AF_BRIDGE || !RTA_OK(a, rem) ||
        a->rta_type != NDA_MASTER || RTA_PAYLOAD(a) != sizeof(index) ||
        RTA_ALIGN(a->rta_len) != rem)
      return 0;
    memcpy(&index, RTA_DATA(a), sizeof(index));
    if (!index || !is_active_vpn_ifindex(index))
      return 0;
    record_kmod_intercept(uid, 1);
    instruction_pointer_set(regs, (unsigned long)vh_strict_dump_missing);
    return 1;
  }
  if (nlh->nlmsg_len != NLMSG_LENGTH(sizeof(*ifa)))
    return 0;
  if (nlh->nlmsg_type != RTM_GETADDR && nlh->nlmsg_type != RTM_GETMULTICAST &&
      nlh->nlmsg_type != RTM_GETANYCAST)
    return 0;
  ifa = NLMSG_DATA(nlh);
  if ((ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) ||
      ifa->ifa_prefixlen || ifa->ifa_flags || ifa->ifa_scope ||
      !ifa->ifa_index || !is_active_vpn_ifindex(ifa->ifa_index))
    return 0;
  record_kmod_intercept(uid, 1);
  instruction_pointer_set(regs, (unsigned long)vh_strict_dump_missing);
  return 1;
}

static struct kprobe vh_point_index_probes[] = {
  { .symbol_name = "rtnl_fdb_dump", .pre_handler = vh_strict_dump_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "inet_dump_ifaddr", .pre_handler = vh_strict_dump_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "inet6_dump_addr", .pre_handler = vh_strict_dump_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "rtnl_stats_get", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "rtnl_mdb_get", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "rtnl_fdb_get", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "neigh_get", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "inet6_rtm_getaddr", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "inet6_rtm_getroute", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "ip6addrlbl_get", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "tc_get_qdisc", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "tc_ctl_tclass", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "tc_get_tfilter", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
  { .symbol_name = "tc_ctl_tfilter", .pre_handler = vh_point_index_pre, .post_handler = vh_point_index_post },
};
static bool vh_point_index_registered[ARRAY_SIZE(vh_point_index_probes)];

void register_point_index_probes(void)
{
  int i, ret;
  for (i = 0; i < ARRAY_SIZE(vh_point_index_probes); i++) {
    ret = register_kprobe(&vh_point_index_probes[i]);
    if (!ret) {
      vh_point_index_registered[i] = true;
      if (!strcmp(vh_point_index_probes[i].symbol_name, "inet6_rtm_getaddr"))
        vh_original_getaddr6 = (vh_point_getaddr_fn)vh_point_index_probes[i].addr;
    } else
      pr_warn(MODNAME ": point probe(%s) unavailable: %d\n",
              vh_point_index_probes[i].symbol_name, ret);
  }
}

void unregister_point_index_probes(void)
{
  int i;
  for (i = 0; i < ARRAY_SIZE(vh_point_index_probes); i++)
    if (vh_point_index_registered[i]) {
      unregister_kprobe(&vh_point_index_probes[i]);
      vh_point_index_registered[i] = false;
    }
}

/* ethtool generic netlink serializes an interface header before the reply.
 * Returning EOPNOTSUPP makes its dump handler cancel this device's message
 * and continue, while leaving its normal error/cleanup path responsible. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
/* Older dump loops leave EOPNOTSUPP as the terminal result if the last
 * device was skipped. Track nested callbacks by task so a filtered final
 * device does not turn an otherwise successful dump into an error. */
struct vh_ethtool_dump_data {
  struct list_head node;
  struct task_struct *task;
  struct sk_buff *skb;
  bool filtered;
};
static LIST_HEAD(vh_ethtool_dumps);
static DEFINE_SPINLOCK(vh_ethtool_dumps_lock);

static int vh_ethtool_dump_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
  struct vh_ethtool_dump_data *data = (void *)ri->data;
  uid_t uid = from_kuid(&init_user_ns, current_uid());
  if (!is_hook_active(HOOK_RTNL_FILL, uid) || !is_target_uid_val(uid))
    return 1;
  data->task = current;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->filtered = false;
  spin_lock(&vh_ethtool_dumps_lock);
  list_add(&data->node, &vh_ethtool_dumps);
  spin_unlock(&vh_ethtool_dumps_lock);
  return 0;
}

static int vh_ethtool_dump_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
  struct vh_ethtool_dump_data *data = (void *)ri->data;
  spin_lock(&vh_ethtool_dumps_lock);
  list_del(&data->node);
  spin_unlock(&vh_ethtool_dumps_lock);
  if (data->filtered && (int)regs_return_value(regs) == -EOPNOTSUPP)
    regs_set_return_value(regs, data->skb ? data->skb->len : 0);
  return 0;
}

struct kretprobe vh_ethtool_dump_krp = {
  .handler = vh_ethtool_dump_ret, .entry_handler = vh_ethtool_dump_entry,
  .data_size = sizeof(struct vh_ethtool_dump_data),
  .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
  .kp.symbol_name = "ethnl_default_dumpit",
};
#endif

static int vh_ethtool_header_entry(struct kretprobe_instance *ri,
                                   struct pt_regs *regs)
{
  struct net_device *dev = (struct net_device *)regs->regs[1];
  uid_t uid = from_kuid(&init_user_ns, current_uid());

  if (!is_hook_active(HOOK_RTNL_FILL, uid) || !is_target_uid_val(uid) ||
      !dev || !is_active_vpn_ifindex(dev->ifindex))
    return 1;
  return 0;
}

static int vh_ethtool_header_ret(struct kretprobe_instance *ri,
                                 struct pt_regs *regs)
{
  if ((int)regs_return_value(regs) >= 0) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
    struct vh_ethtool_dump_data *dump;
    spin_lock(&vh_ethtool_dumps_lock);
    list_for_each_entry(dump, &vh_ethtool_dumps, node)
      if (dump->task == current)
        dump->filtered = true;
    spin_unlock(&vh_ethtool_dumps_lock);
#endif
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
    regs_set_return_value(regs, -EOPNOTSUPP);
  }
  return 0;
}

struct kretprobe vh_ethtool_header_krp = {
  .handler = vh_ethtool_header_ret, .entry_handler = vh_ethtool_header_entry,
  .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
  .kp.symbol_name = "ethnl_fill_reply_header",
};

/* --- Routing seq show hooks --- */

struct fib_route_data {
  struct seq_file *seq;
  size_t start_count;
};

static int fib_route_entry(struct kretprobe_instance *ri,
                           struct pt_regs *regs) {
  struct fib_route_data *data;
  if (!is_hook_active(HOOK_FIB_ROUTE, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->seq = (struct seq_file *)regs->regs[0];
  data->start_count = data->seq ? data->seq->count : 0;

  vpnhide_dbg("fib_route_entry: uid=%u target=1\n",
              from_kuid(&init_user_ns, current_uid()));

  return 0;
}

static int fib_route_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data = (void *)ri->data;
  struct seq_file *seq = data->seq;
  char *buf, *src, *dst, *end;
  char ifname[IFNAMSIZ];
  int j;

  if (!seq || !seq->buf)
    return 0;

  if (seq->count <= data->start_count)
    return 0;

  buf = seq->buf;
  src = buf + data->start_count;
  dst = src;
  end = buf + seq->count;

  while (src < end) {
    char *nl = memchr(src, '\n', end - src);
    char *line_end = nl ? nl + 1 : end;
    size_t line_len = line_end - src;

    for (j = 0; j < IFNAMSIZ - 1 && j < (int)line_len && src[j] != '\t' &&
                src[j] != '\n';
         j++)
      ifname[j] = src[j];
    ifname[j] = '\0';

    if (is_active_vpn_ifname(ifname)) {
      vpnhide_dbg("fib_route_ret: hiding route for %s\n", ifname);
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 2);
      src = line_end;
      continue;
    }

    if (dst != src)
      memmove(dst, src, line_len);
    dst += line_len;
    src = line_end;
  }

  seq->count = dst - buf;
  return 0;
}

struct kretprobe fib_route_krp = {
    .handler = fib_route_ret,
    .entry_handler = fib_route_entry,
    .data_size = sizeof(struct fib_route_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "fib_route_seq_show",
};

static int ipv6_route_entry(struct kretprobe_instance *ri,
                            struct pt_regs *regs) {
  struct fib_route_data *data;
  if (!is_hook_active(HOOK_IPV6_ROUTE, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->seq = (struct seq_file *)regs->regs[0];
  data->start_count = data->seq ? data->seq->count : 0;

  vpnhide_dbg("ipv6_route_entry: uid=%u target=1\n",
              from_kuid(&init_user_ns, current_uid()));

  return 0;
}

static int ipv6_route_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data = (void *)ri->data;
  struct seq_file *seq = data->seq;
  char *buf, *src, *dst, *end;
  char ifname[IFNAMSIZ];
  int j;

  if (!seq || !seq->buf)
    return 0;

  if (seq->count <= data->start_count)
    return 0;

  buf = seq->buf;
  src = buf + data->start_count;
  dst = src;
  end = buf + seq->count;

  while (src < end) {
    char *nl = memchr(src, '\n', end - src);
    char *line_end = nl ? nl + 1 : end;
    size_t line_len = line_end - src;
    char *p;

    p = line_end - 1;
    while (p >= src && (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t'))
      p--;

    j = 0;
    while (p >= src && *p != ' ' && *p != '\t' && j < IFNAMSIZ - 1) {
      j++;
      p--;
    }
    p++;

    for (j = 0; j < IFNAMSIZ - 1 && (p + j) < line_end && p[j] != ' ' &&
                p[j] != '\t' && p[j] != '\n';
         j++)
      ifname[j] = p[j];
    ifname[j] = '\0';

    if (is_active_vpn_ifname(ifname)) {
      vpnhide_dbg("ipv6_route_ret: hiding IPv6 route for %s\n", ifname);
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 2);
      src = line_end;
      continue;
    }

    if (dst != src)
      memmove(dst, src, line_len);
    dst += line_len;
    src = line_end;
  }

  seq->count = dst - buf;
  return 0;
}

struct kretprobe ipv6_route_krp = {
    .handler = ipv6_route_ret,
    .entry_handler = ipv6_route_entry,
    .data_size = sizeof(struct fib_route_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "ipv6_route_seq_show",
};

static int dev_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data;
  if (!is_hook_active(HOOK_DEV_SEQ, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->seq = (struct seq_file *)regs->regs[0];
  data->start_count = data->seq ? data->seq->count : 0;

  vpnhide_dbg("dev_seq_entry: uid=%u target=1\n",
              from_kuid(&init_user_ns, current_uid()));

  return 0;
}

static int dev_seq_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data = (void *)ri->data;
  struct seq_file *seq = data->seq;
  char *buf, *src, *dst, *end;
  char ifname[IFNAMSIZ];
  int j;

  if (!seq || !seq->buf)
    return 0;

  if (seq->count <= data->start_count)
    return 0;

  buf = seq->buf;
  src = buf + data->start_count;
  dst = src;
  end = buf + seq->count;

  while (src < end) {
    char *nl = memchr(src, '\n', end - src);
    char *line_end = nl ? nl + 1 : end;
    size_t line_len = line_end - src;
    char *p = src;

    while (p < line_end && (*p == ' ' || *p == '\t'))
      p++;

    j = 0;
    while (p < line_end && *p != ':' && *p != ' ' && *p != '\t' && *p != '\n' &&
           j < IFNAMSIZ - 1) {
      ifname[j++] = *p++;
    }
    ifname[j] = '\0';

    if (j > 0 && is_active_vpn_ifname(ifname)) {
      vpnhide_dbg("dev_seq_ret: hiding statistics for %s\n", ifname);
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 2);
      src = line_end;
      continue;
    }

    if (dst != src)
      memmove(dst, src, line_len);
    dst += line_len;
    src = line_end;
  }

  seq->count = dst - buf;
  return 0;
}

struct kretprobe dev_seq_krp = {
    .handler = dev_seq_ret,
    .entry_handler = dev_seq_entry,
    .data_size = sizeof(struct fib_route_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "dev_seq_show",
};

static int if6_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data;
  if (!is_hook_active(HOOK_IF6_SEQ, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->seq = (struct seq_file *)regs->regs[0];
  data->start_count = data->seq ? data->seq->count : 0;

  vpnhide_dbg("if6_seq_entry: uid=%u target=1\n",
              from_kuid(&init_user_ns, current_uid()));

  return 0;
}

static int if6_seq_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_route_data *data = (void *)ri->data;
  struct seq_file *seq = data->seq;
  char *buf, *src, *dst, *end;
  char ifname[IFNAMSIZ];
  int j;

  if (!seq || !seq->buf)
    return 0;

  if (seq->count <= data->start_count)
    return 0;

  buf = seq->buf;
  src = buf + data->start_count;
  dst = src;
  end = buf + seq->count;

  while (src < end) {
    char *nl = memchr(src, '\n', end - src);
    char *line_end = nl ? nl + 1 : end;
    size_t line_len = line_end - src;
    char *p;

    p = line_end - 1;
    while (p >= src && (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t'))
      p--;

    j = 0;
    while (p >= src && *p != ' ' && *p != '\t' && j < IFNAMSIZ - 1) {
      j++;
      p--;
    }
    p++;

    for (j = 0; j < IFNAMSIZ - 1 && (p + j) < line_end && p[j] != ' ' &&
                p[j] != '\t' && p[j] != '\n';
         j++)
      ifname[j] = p[j];
    ifname[j] = '\0';

    if (is_active_vpn_ifname(ifname)) {
      vpnhide_dbg("if6_seq_ret: hiding interface %s\n", ifname);
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 2);
      src = line_end;
      continue;
    }

    if (dst != src)
      memmove(dst, src, line_len);
    dst += line_len;
    src = line_end;
  }

  seq->count = dst - buf;
  return 0;
}

struct kretprobe if6_seq_krp = {
    .handler = if6_seq_ret,
    .entry_handler = if6_seq_entry,
    .data_size = sizeof(struct fib_route_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "if6_seq_show",
};

struct fib_trie_data {
  struct seq_file *seq;
  size_t start_count;
};

static int fib_trie_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_trie_data *data;

  if (!is_hook_active(HOOK_FIB_TRIE, from_kuid(&init_user_ns, current_uid())))
    return 1;
  if (!is_target_uid())
    return 1;

  data = (void *)ri->data;
  data->seq = (struct seq_file *)regs->regs[0];
  data->start_count = data->seq ? data->seq->count : 0;
  return 0;
}

static int fib_trie_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_trie_data *data = (void *)ri->data;
  struct seq_file *seq = data->seq;
  char *buf, *src, *dst, *end;

  if (!seq || !seq->buf)
    return 0;
  if (seq->count <= data->start_count)
    return 0;

  buf = seq->buf;
  src = buf + data->start_count;
  dst = src;
  end = buf + seq->count;

  while (src < end) {
    char *nl = memchr(src, '\n', end - src);
    char *line_end = nl ? nl + 1 : end;
    size_t line_len = line_end - src;
    char word[IFNAMSIZ];
    char *p = src;
    bool has_vpn = false;

    while (p < line_end && !has_vpn) {
      int j = 0;

      while (p < line_end &&
             (*p == ' ' || *p == '\t' || *p == '|' || *p == '+' || *p == '-'))
        p++;
      while (p < line_end && j < IFNAMSIZ - 1 && *p != ' ' && *p != '\t' &&
             *p != '\n' && *p != '/' && *p != '|')
        word[j++] = *p++;
      word[j] = '\0';
      if (j > 0 && is_active_vpn_ifname(word))
        has_vpn = true;
    }

    if (has_vpn) {
      vpnhide_dbg("fib_trie_ret: suppressing line with VPN iface\n");
      record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 2);
      src = line_end;
      continue;
    }
    if (dst != src)
      memmove(dst, src, line_len);
    dst += line_len;
    src = line_end;
  }
  seq->count = dst - buf;
  return 0;
}

struct kretprobe fib_trie_krp = {
    .handler = fib_trie_ret,
    .entry_handler = fib_trie_entry,
    .data_size = sizeof(struct fib_trie_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "fib_trie_seq_show",
};

/* --- FIB info and rule/route dumps hooks --- */

static struct net_device *vpnhide_get_fib_info_dev(struct fib_info *fi) {
  struct net_device *dev = NULL;

  if (!fi)
    return NULL;

  rcu_read_lock();
  {
    struct nexthop *nh = NULL;
    if (copy_from_kernel_nofault(&nh, &fi->nh, sizeof(nh)) == 0 && nh) {
      bool is_group = false;
      copy_from_kernel_nofault(&is_group, &nh->is_group, sizeof(is_group));
      if (is_group) {
        struct nh_group *nh_grp = NULL;
        if (copy_from_kernel_nofault(&nh_grp, &nh->nh_grp, sizeof(nh_grp)) ==
                0 &&
            nh_grp) {
          u16 num_nh = 0;
          copy_from_kernel_nofault(&num_nh, &nh_grp->num_nh, sizeof(num_nh));
          if (num_nh > 0) {
            struct nexthop *nhe = NULL;
            if (copy_from_kernel_nofault(&nhe, &nh_grp->nh_entries[0].nh,
                                         sizeof(nhe)) == 0 &&
                nhe) {
              struct nh_info *nhi = NULL;
              if (copy_from_kernel_nofault(&nhi, &nhe->nh_info, sizeof(nhi)) ==
                      0 &&
                  nhi) {
                copy_from_kernel_nofault(&dev, &nhi->fib_nhc.nhc_dev,
                                         sizeof(dev));
              }
            }
          }
        }
      } else {
        struct nh_info *nhi = NULL;
        if (copy_from_kernel_nofault(&nhi, &nh->nh_info, sizeof(nhi)) == 0 &&
            nhi) {
          copy_from_kernel_nofault(&dev, &nhi->fib_nhc.nhc_dev, sizeof(dev));
        }
      }
    } else {
      int fib_nhs = 0;
      copy_from_kernel_nofault(&fib_nhs, &fi->fib_nhs, sizeof(fib_nhs));
      if (fib_nhs > 0) {
        copy_from_kernel_nofault(&dev, &fi->fib_nh[0].nh_common.nhc_dev,
                                 sizeof(dev));
      }
    }
  }
  rcu_read_unlock();

  return dev;
}

struct fib_dump_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int fib_dump_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_dump_data *data;
  struct fib_info *fi = NULL;
  struct fib_rt_info *fri;
  struct fib_rt_info fri_copy;
  struct net_device *dev = NULL;

  if (!is_hook_active(HOOK_FIB_DUMP, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  fri = (struct fib_rt_info *)regs->regs[4];
  if (fri && copy_from_kernel_nofault(&fri_copy, fri, sizeof(fri_copy)) == 0) {
    fi = fri_copy.fi;
  }

  if (!fi)
    return 1;

  rcu_read_lock();
  dev = vpnhide_get_fib_info_dev(fi);
  if (dev && is_active_vpn_ifindex(dev->ifindex)) {
    data = (void *)ri->data;
    data->skb = (struct sk_buff *)regs->regs[0];
    data->saved_len = data->skb ? data->skb->len : 0;
    data->should_filter = true;
    vpnhide_dbg("fib_dump_entry: hiding route via %s\n", dev->name);
    rcu_read_unlock();
    return 0;
  }
  rcu_read_unlock();

  return 1;
}

static int fib_dump_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct fib_dump_data *data = (void *)ri->data;
  struct nlmsghdr hdr;
  bool single = false;

  if (!data->should_filter || !data->skb)
    return 0;

  if (regs_return_value(regs) >= 0) {
    /* Dump messages are multipart. A non-multipart message is a point
     * RTM_F_FIB_MATCH reply: return an error rather than send an empty skb. */
    if (data->skb->len >= data->saved_len + sizeof(hdr) &&
        !skb_copy_bits(data->skb, data->saved_len, &hdr, sizeof(hdr)) &&
        hdr.nlmsg_type == RTM_NEWROUTE && !(hdr.nlmsg_flags & NLM_F_MULTI))
      single = true;
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
    skb_trim(data->skb, data->saved_len);
    regs_set_return_value(regs, single ? -ENETUNREACH : 0);
  }
  return 0;
}

struct kretprobe fib_dump_krp = {
    .handler = fib_dump_ret,
    .entry_handler = fib_dump_entry,
    .data_size = sizeof(struct fib_dump_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "fib_dump_info",
};

struct fib_rule_dump_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int fib_rule_fill_entry(struct kretprobe_instance *ri,
                               struct pt_regs *regs) {
  struct fib_rule_dump_data *data;
  struct fib_rule *rule;
  uid_t my_uid;
  bool filter = false;

  if (!is_hook_active(HOOK_FIB_RULE_FILL,
                      from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  rule = (struct fib_rule *)regs->regs[1];
  if (!rule)
    return 1;

  my_uid = from_kuid(&init_user_ns, current_uid());

  rcu_read_lock();
  if ((rule->iifname[0] != '\0' && is_active_vpn_ifname(rule->iifname)) ||
      (rule->oifname[0] != '\0' && is_active_vpn_ifname(rule->oifname))) {
    filter = true;
    vpnhide_dbg("fib_rule_fill_entry: hiding rule via VPN interface %s / %s\n",
                rule->iifname, rule->oifname);
  } else if (rule->pref == 13000 && rule->mark_mask == 0xcffff &&
             (rule->mark & 0xc0000) == 0xc0000 && rule->table > 1000 &&
             is_active_vpn_ifindex(rule->table - 1000)) {
    /* Android netd's explicit-network fwmark rule uses this table scheme.
     * Restrict the heuristic to that rule shape; table numbers alone have
     * no portable relationship to interface indexes. */
    filter = true;
  } else {
    uid_t start = from_kuid(&init_user_ns, rule->uid_range.start);
    uid_t end = from_kuid(&init_user_ns, rule->uid_range.end);
    if (((start >= 10000 || end >= 10000) || is_target_uid_val(start) ||
         is_target_uid_val(end)) &&
        end != (uid_t)~0) {
      if (rule->table != 254 && rule->table != 255 && rule->table != 253 &&
          rule->table > 100) {
        filter = true;
        vpnhide_dbg("fib_rule_fill_entry: hiding UID split-routing rule range %u-%u, table %u\n",
                    start, end, rule->table);
      }
    }
  }
  rcu_read_unlock();

  if (!filter)
    return 1;

  data = (void *)ri->data;
  data->skb = (struct sk_buff *)regs->regs[0];
  data->saved_len = data->skb ? data->skb->len : 0;
  data->should_filter = true;

  return 0;
}

static int fib_rule_fill_ret(struct kretprobe_instance *ri,
                             struct pt_regs *regs) {
  struct fib_rule_dump_data *data = (void *)ri->data;

  if (!data->should_filter || !data->skb)
    return 0;

  if (regs_return_value(regs) >= 0) {
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
    skb_trim(data->skb, data->saved_len);
    regs_set_return_value(regs, 0);
  }
  return 0;
}

struct kretprobe fib_rule_fill_krp = {
    .handler = fib_rule_fill_ret,
    .entry_handler = fib_rule_fill_entry,
    .data_size = sizeof(struct fib_rule_dump_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "fib_nl_fill_rule",
};

struct rt6_fill_data {
  struct sk_buff *skb;
  unsigned int saved_len;
  bool should_filter;
};

static int rt6_fill_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct rt6_fill_data *data;
  struct fib6_info *rt;
  struct dst_entry *dst;
  bool is_vpn = false;
  const char *ifname = NULL;

  if (!is_hook_active(HOOK_RT6_FILL, from_kuid(&init_user_ns, current_uid())))
    return 1;

  if (!is_target_uid())
    return 1;

  rt = (struct fib6_info *)regs->regs[2];
  dst = (struct dst_entry *)regs->regs[3];

  rcu_read_lock();
  if (rt) {
    struct net_device *dev = rt->fib6_nh->nh_common.nhc_dev;
    if (dev && is_active_vpn_ifindex(dev->ifindex)) {
      is_vpn = true;
      ifname = dev->name;
    }
  } else if (dst && dst->dev && is_active_vpn_ifindex(dst->dev->ifindex)) {
    is_vpn = true;
    ifname = dst->dev->name;
  }

  if (is_vpn) {
    data = (void *)ri->data;
    data->skb = (struct sk_buff *)regs->regs[1];
    data->saved_len = data->skb ? data->skb->len : 0;
    data->should_filter = true;
    vpnhide_dbg("rt6_fill_entry: hiding IPv6 route via %s\n", ifname);
    rcu_read_unlock();
    return 0;
  }
  rcu_read_unlock();

  return 1;
}

static int rt6_fill_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct rt6_fill_data *data = (void *)ri->data;

  if (!data->should_filter || !data->skb)
    return 0;

  if (regs_return_value(regs) >= 0) {
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
    skb_trim(data->skb, data->saved_len);
    regs_set_return_value(regs, 0);
  }
  return 0;
}

struct kretprobe rt6_fill_krp = {
    .handler = rt6_fill_ret,
    .entry_handler = rt6_fill_entry,
    .data_size = sizeof(struct rt6_fill_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "rt6_fill_node",
};

/* Re-run a simple IPv4 route query through the cover interface before the
 * kernel builds its reply. The cloned request preserves netlink metadata and
 * leaves the caller's request intact. */
typedef int (*vh_getroute_fn)(struct sk_buff *, struct nlmsghdr *, struct netlink_ext_ack *);
typedef struct rtable *(*vh_route_lookup_fn)(struct net *, struct flowi4 *, const struct sk_buff *);
static vh_getroute_fn vh_original_getroute;
static vh_route_lookup_fn vh_route_lookup;
static bool vh_getroute_ready;

static noinline __nocfi int vh_call_getroute(struct sk_buff *skb, struct nlmsghdr *nlh,
                                           struct netlink_ext_ack *extack)
{
  int ret = vh_original_getroute(skb, nlh, extack);
  barrier();
  return ret;
}

static noinline __nocfi struct rtable *vh_call_route_lookup(struct net *net,
                                                             struct flowi4 *fl)
{
  struct rtable *rt = vh_route_lookup(net, fl, NULL);
  barrier();
  return rt;
}

static noinline int vh_getroute(struct sk_buff *skb, struct nlmsghdr *nlh,
                                struct netlink_ext_ack *extack)
{
  struct rtmsg *rtm;
  struct rtattr *attr;
  struct flowi4 fl = {};
  struct rtable *rt;
  struct sk_buff *copy;
  struct nlmsghdr *copy_nlh;
  struct rtattr *oif;
  struct net *net;
  int cover, ret, remaining;
  unsigned int offset;
  bool hidden, have_dst = false;
  uid_t uid = from_kuid(&init_user_ns, current_uid());

  if (!skb || !skb->sk || !nlh || !vh_route_lookup ||
      !is_hook_active(HOOK_RT_FILL, uid) || !is_target_uid_val(uid))
    goto original;
  /* Explicitly selected hidden interfaces must behave as absent, including
   * requests that do not qualify for cover-route rewriting below. */
  if (!skb_is_nonlinear(skb) && (unsigned long)nlh >= (unsigned long)skb->data &&
      (unsigned long)nlh - (unsigned long)skb->data <= skb->len &&
      skb->len - ((unsigned long)nlh - (unsigned long)skb->data) >= sizeof(*nlh) &&
      nlh->nlmsg_len <= skb->len - ((unsigned long)nlh - (unsigned long)skb->data) &&
      nlh->nlmsg_type == RTM_GETROUTE && !(nlh->nlmsg_flags & NLM_F_DUMP) &&
      vh_route_hidden_index(nlh, false)) {
    record_kmod_intercept(uid, 1);
    return -ENODEV;
  }
  cover = atomic_read(&global_cover_ifindex);
  if (cover <= 0 || is_active_vpn_ifindex(cover) || skb_is_nonlinear(skb) ||
      (unsigned long)nlh < (unsigned long)skb->data)
    goto original;
  offset = (unsigned long)nlh - (unsigned long)skb->data;
  if (offset > skb->len || skb->len - offset < sizeof(*nlh) ||
      nlh->nlmsg_type != RTM_GETROUTE || (nlh->nlmsg_flags & NLM_F_DUMP) ||
      nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)) ||
      NLMSG_ALIGN(nlh->nlmsg_len) > skb->len - offset)
    goto original;
  rtm = NLMSG_DATA(nlh);
  if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 32 ||
      rtm->rtm_src_len || rtm->rtm_tos)
    goto original;
  remaining = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm));
  for (attr = RTM_RTA(rtm); RTA_OK(attr, remaining); attr = RTA_NEXT(attr, remaining)) {
    __be32 value;
    int type = attr->rta_type & NLA_TYPE_MASK;
    if (RTA_PAYLOAD(attr) != sizeof(value))
      goto original;
    memcpy(&value, RTA_DATA(attr), sizeof(value));
    if (type == RTA_DST) {
      if (have_dst && value != fl.daddr)
        goto original;
      fl.daddr = value;
      have_dst = true;
    } else if (type != RTA_MARK || value != 0) {
      goto original;
    }
  }
  if (!have_dst || remaining)
    goto original;
  fl.flowi4_uid = current_uid();
  fl.flowi4_proto = IPPROTO_UDP;
  net = sock_net(skb->sk);
  rt = vh_call_route_lookup(net, &fl);
  if (IS_ERR(rt))
    goto original;
  hidden = rt->dst.dev && is_active_vpn_ifindex(rt->dst.dev->ifindex);
  ip_rt_put(rt);
  if (!hidden)
    goto original;
  copy = skb_copy_expand(skb, skb_headroom(skb), RTA_SPACE(sizeof(u32)), GFP_KERNEL);
  if (!copy)
    goto original;
  copy->sk = skb->sk;
  skb_pull(copy, offset);
  skb_trim(copy, NLMSG_ALIGN(nlh->nlmsg_len));
  copy_nlh = (struct nlmsghdr *)copy->data;
  oif = (struct rtattr *)skb_put(copy, RTA_SPACE(sizeof(u32)));
  oif->rta_type = RTA_OIF;
  oif->rta_len = RTA_LENGTH(sizeof(u32));
  memcpy(RTA_DATA(oif), &cover, sizeof(u32));
  copy_nlh->nlmsg_len += RTA_SPACE(sizeof(u32));
  ret = vh_call_getroute(copy, copy_nlh, extack);
  copy->sk = NULL;
  kfree_skb(copy);
  return ret;
original:
  return vh_call_getroute(skb, nlh, extack);
}

static int vh_getroute_pre(struct kprobe *kp, struct pt_regs *regs)
{
  (void)kp;
  if (!READ_ONCE(vh_getroute_ready) || within_module(regs->regs[30], THIS_MODULE))
    return 0;
  instruction_pointer_set(regs, (unsigned long)vh_getroute);
  return 1;
}
static void vh_getroute_post(struct kprobe *kp, struct pt_regs *regs, unsigned long flags)
{
  (void)kp; (void)regs; (void)flags;
}
static struct kprobe vh_getroute_kp = {
  .symbol_name = "inet_rtm_getroute", .pre_handler = vh_getroute_pre,
  .post_handler = vh_getroute_post,
};
int register_getroute_redirect(void)
{
  struct kprobe lookup = { .symbol_name = "ip_route_output_key_hash" };
  int ret = register_kprobe(&lookup);
  if (ret)
    return ret;
  vh_route_lookup = (vh_route_lookup_fn)lookup.addr;
  unregister_kprobe(&lookup);
  ret = register_kprobe(&vh_getroute_kp);
  if (ret)
    return ret;
  vh_original_getroute = (vh_getroute_fn)vh_getroute_kp.addr;
  return 0;
}
void enable_getroute_redirect(void) { WRITE_ONCE(vh_getroute_ready, true); }
void rollback_getroute_redirect(void) { unregister_kprobe(&vh_getroute_kp); }

/* Point route replies are serialized before netlink_unicast, avoiding the
 * LTO-dependent rt_fill_info and inlined rtnl_unicast ABIs. */
static bool vh_route_reply_has_hidden_oif(struct sk_buff *skb)
{
  struct nlmsghdr hdr;
  struct rtmsg route;
  unsigned int pos, end;

  if (!skb || skb_copy_bits(skb, 0, &hdr, sizeof(hdr)) ||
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
        is_active_vpn_ifindex(ifindex))
      return true;
    step = RTA_ALIGN(attr.rta_len);
    if (step > end - pos)
      break;
    pos += step;
  }
  return false;
}

static int vh_rtnl_unicast_pre(struct kprobe *kp, struct pt_regs *regs)
{
  struct sock *sender = (struct sock *)regs->regs[0];
  struct sk_buff *skb = (struct sk_buff *)regs->regs[1];
  uid_t uid = from_kuid(&init_user_ns, current_uid());
  (void)kp;
  /* Limit interception to the network namespace's kernel routing socket. */
  if (!sender || sender->sk_protocol != NETLINK_ROUTE ||
      sock_net(sender)->rtnl != sender ||
      !is_hook_active(HOOK_RT_FILL, uid) || !is_target_uid_val(uid) ||
      !vh_route_reply_has_hidden_oif(skb))
    return 0;
  record_kmod_intercept(uid, 1);
  kfree_skb(skb);
  regs_set_return_value(regs, -ENETUNREACH);
  instruction_pointer_set(regs, regs->regs[30]);
  return 1;
}

static void vh_rtnl_unicast_post(struct kprobe *kp, struct pt_regs *regs,
                                 unsigned long flags)
{
  (void)kp; (void)regs; (void)flags;
}

struct kprobe rt_unicast_kp = {
  .symbol_name = "netlink_unicast",
  .pre_handler = vh_rtnl_unicast_pre,
  .post_handler = vh_rtnl_unicast_post,
};

/* --- TC fill qdisc hook --- */

struct tc_fill_qdisc_data {
  struct sk_buff *skb;
  int saved_len;
};

static int tc_fill_qdisc_entry(struct kretprobe_instance *ri,
                               struct pt_regs *regs) {
  struct tc_fill_qdisc_data *data;
  struct sk_buff *skb;

  if (!is_hook_active(HOOK_TC_FILL_QDISC,
                      from_kuid(&init_user_ns, current_uid())))
    return 1;
  if (!is_target_uid())
    return 1;

  skb = (struct sk_buff *)regs->regs[0];
  data = (void *)ri->data;
  data->skb = skb;
  data->saved_len = skb ? skb->len : 0;
  return 0;
}

static int tc_fill_qdisc_ret(struct kretprobe_instance *ri,
                             struct pt_regs *regs) {
  struct tc_fill_qdisc_data *data = (void *)ri->data;
  struct sk_buff *skb = data->skb;
  const size_t ifindex_off = sizeof(struct nlmsghdr) + 4;
  int ifindex = 0;

  /* tc_fill_qdisc returns the resulting skb length on success, not zero. */
  if ((long)regs_return_value(regs) < 0)
    return 0;
  if (!skb || !skb->data)
    return 0;
  if (skb->len < data->saved_len + (int)(ifindex_off + sizeof(int)))
    return 0;

  if (copy_from_kernel_nofault(&ifindex,
                               skb->data + data->saved_len + ifindex_off,
                               sizeof(ifindex)) != 0)
    return 0;

  if (ifindex > 0 && is_active_vpn_ifindex((u32)ifindex)) {
    vpnhide_dbg("tc_fill_qdisc_ret: hiding qdisc for VPN ifindex=%d\n",
                ifindex);
    skb_trim(skb, data->saved_len);
    record_kmod_intercept(from_kuid(&init_user_ns, current_uid()), 1);
  }
  return 0;
}

struct kretprobe tc_fill_qdisc_krp = {
    .handler = tc_fill_qdisc_ret,
    .entry_handler = tc_fill_qdisc_entry,
    .data_size = sizeof(struct tc_fill_qdisc_data),
    .maxactive = VPNHIDE_KRETPROBE_MAXACTIVE,
    .kp.symbol_name = "tc_fill_qdisc",
};
