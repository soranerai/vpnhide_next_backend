/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_VPNHIDE_H
#define _LINUX_VPNHIDE_H

/*
 * Public vpnhide API included by patched kernel subsystems.
 * When CONFIG_VPNHIDE=n every function compiles to an immediate
 * false/0/void so the compiler optimises the call sites away.
 */

#ifdef CONFIG_VPNHIDE

#include <linux/version.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/seq_file.h>
#include <linux/bpf.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/ipv6.h>

/* sockptr_t was introduced after the 5.4 kernel line.  Keep the public
 * call-site API source-compatible with pre-sockptr kernels. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
#define VPNHIDE_SOCKPTR_T sockptr_t
#define VPNHIDE_USER_SOCKPTR(p) USER_SOCKPTR(p)
#define VPNHIDE_COPY_FROM_SOCKPTR(d, s, n) copy_from_sockptr((d), (s), (n))
#else
#define VPNHIDE_SOCKPTR_T char __user *
#define VPNHIDE_USER_SOCKPTR(p) (p)
#define VPNHIDE_COPY_FROM_SOCKPTR(d, s, n) copy_from_user((d), (s), (n))
#endif

/* ------------------------------------------------------------------ */
/* Netlink / routing                                                    */
/* ------------------------------------------------------------------ */

struct sk_buff *vpnhide_rewrite_getroute(struct sk_buff *skb, struct nlmsghdr *nlh);
bool vpnhide_hidden_route_reply(struct sk_buff *skb);
bool vpnhide_should_hide_ifindex(u32 ifindex);
int vpnhide_point_query_error(const struct nlmsghdr *nlh);
bool vpnhide_point_route_hidden(const struct nlmsghdr *nlh, bool ipv6);
int vpnhide_netconf_missing_error(bool ipv6);
bool vpnhide_should_hide_ioctl_name(const char *name);
bool vpnhide_should_hide_ioctl(const struct net_device *dev);
bool vpnhide_should_hide_ifconf(const struct net_device *dev);
bool vpnhide_should_hide_qdisc(const struct net_device *dev);
bool vpnhide_should_hide_dev(const struct net_device *dev);
bool vpnhide_should_hide_dev_hook(const struct net_device *dev, int hook);
struct fib_rule;
bool vpnhide_skip_fib_rule(struct sk_buff *skb, struct fib_rule *rule);
#define VPNHIDE_HOOK_RTNL_FILL 2
#define VPNHIDE_HOOK_INET_FILL 4
#define VPNHIDE_HOOK_INET6_FILL 3
#define VPNHIDE_HOOK_FIB_ROUTE 5
#define VPNHIDE_HOOK_IPV6_ROUTE 6
#define VPNHIDE_HOOK_FIB_DUMP 7
#define VPNHIDE_HOOK_RT6_FILL 9
#define VPNHIDE_HOOK_DEV_SEQ 26
#define VPNHIDE_HOOK_IF6_SEQ 27
#define VPNHIDE_HOOK_FIB_TRIE 30
bool vpnhide_should_hide_ifname(const char *ifname);
bool is_target_uid_val(uid_t uid);
bool is_target_uid(void);

/* ------------------------------------------------------------------ */
/* Socket                                                               */
/* ------------------------------------------------------------------ */

bool vpnhide_deny_bind_index(struct sock *sk, int ifindex);
bool vpnhide_should_hide_sock_ifindex(int ifindex);
bool vpnhide_pktoptions_hidden(const void *control, size_t length);
int  vpnhide_setsockopt_sock(struct socket *sock, int level, int optname,
				     VPNHIDE_SOCKPTR_T optval, unsigned int optlen);
void vpnhide_getsockopt_post(struct socket *sock, int level, int optname,
			     char __user *optval, int __user *optlen);
int  vpnhide_connect_pre(struct socket *sock,
			 struct sockaddr *addr, int addrlen);
int  vpnhide_bind_pre(struct socket *sock,
		      struct sockaddr *addr, int addrlen);
void vpnhide_bind_post(struct socket *sock, int error);
void vpnhide_listen_post(struct socket *sock, int error);
void vpnhide_getname_post(struct socket *sock, struct sockaddr *addr, int peer);
void vpnhide_pktinfo4_post(struct in_pktinfo *info);
void vpnhide_pktinfo6_post(struct in6_pktinfo *info);
/* Wrappers matching patch_kernel.py injection names */
void vpnhide_bind(struct socket *sock, struct sockaddr __user *umyaddr,
		  int addrlen);
bool vpnhide_connect(struct socket *sock, struct sockaddr __user *uservaddr,
		     int addrlen, int *ret);
void vpnhide_getname(struct socket *sock, struct sockaddr *addr,
		     int peer, int *err);
bool vpnhide_setsockopt(int fd, int level, int optname,
			char __user *user_optval, unsigned int optlen, int *ret);
void vpnhide_getsockopt(struct socket *sock, int level, int optname,
			char __user *optval, int __user *optlen, int *err);
int  vpnhide_inet6_bind_ll(struct sock *sk,
			   struct sockaddr *uaddr, int addr_len);
bool vpnhide_udpv6_sendmsg_ll(struct sock *sk, struct msghdr *msg);
bool vpnhide_udp_sendmsg(struct sock *sk);
bool vpnhide_udp_sendmsg_pre(struct sock *sk, struct msghdr *msg,
			     size_t len, int *err);

/* ------------------------------------------------------------------ */
/* BPF                                                                  */
/* ------------------------------------------------------------------ */

void vpnhide_bpf_lookup_elem(struct bpf_map *map, void *key, void *value);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
void vpnhide_bpf_lookup_batch(struct bpf_map *map,
				      const union bpf_attr *attr,
				      union bpf_attr __user *uattr);
#endif

#else /* !CONFIG_VPNHIDE */

#include <linux/types.h>
#include <linux/version.h>

struct msghdr;
struct sk_buff;
struct net_device;
struct seq_file;
struct socket;
struct sockaddr;
struct sock;
struct bpf_map;
union bpf_attr;
struct in_pktinfo;
struct in6_pktinfo;

static inline bool vpnhide_should_hide_dev(const struct net_device *d)
	{ return false; }
static inline bool vpnhide_should_hide_ifname(const char *n) { return false; }
static inline bool is_target_uid_val(uid_t uid) { return false; }
static inline bool is_target_uid(void) { return false; }
static inline int vpnhide_setsockopt_sock(struct socket *sock, int lv, int opt,
	VPNHIDE_SOCKPTR_T v, unsigned int l) { return 0; }
static inline void vpnhide_getsockopt_post(struct socket *sock, int lv,
	int opt, char __user *v, int __user *l) {}
static inline int vpnhide_connect_pre(struct socket *sock,
	struct sockaddr *a, int l) { return 0; }
static inline int vpnhide_bind_pre(struct socket *sock,
	struct sockaddr *a, int l) { return 0; }
static inline void vpnhide_bind_post(struct socket *sock, int error) {}
static inline void vpnhide_listen_post(struct socket *sock, int error) {}
static inline void vpnhide_getname_post(struct socket *sock,
	struct sockaddr *a, int p) {}
static inline void vpnhide_pktinfo4_post(struct in_pktinfo *i) {}
static inline void vpnhide_pktinfo6_post(struct in6_pktinfo *i) {}
static inline void vpnhide_bind(struct socket *sock,
	struct sockaddr __user *u, int l) {}
static inline bool vpnhide_connect(struct socket *sock,
	struct sockaddr __user *u, int l, int *r) { return false; }
static inline void vpnhide_getname(struct socket *sock,
	struct sockaddr *a, int p, int *e) {}
static inline bool vpnhide_setsockopt(int fd, int lv, int opt,
	char __user *v, unsigned int l, int *r) { return false; }
static inline void vpnhide_getsockopt(struct socket *sock, int lv, int opt,
	char __user *v, int __user *l, int *e) {}
static inline int vpnhide_inet6_bind_ll(struct sock *sk,
	struct sockaddr *a, int l) { return 0; }
static inline bool vpnhide_udpv6_sendmsg_ll(struct sock *sk, struct msghdr *msg) { return false; }
static inline bool vpnhide_udp_sendmsg(struct sock *sk) { return false; }
static inline bool vpnhide_udp_sendmsg_pre(struct sock *sk,
	struct msghdr *msg, size_t len, int *err) { return false; }
static inline void vpnhide_bpf_lookup_elem(struct bpf_map *m,
	void *k, void *v) {}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static inline void vpnhide_bpf_lookup_batch(struct bpf_map *m,
	const union bpf_attr *a, union bpf_attr __user *u) {}
#endif
#endif /* CONFIG_VPNHIDE */
#endif /* _LINUX_VPNHIDE_H */
