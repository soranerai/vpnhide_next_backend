#!/usr/bin/env python3
"""Validate structural insertion for route and socket bind hooks."""
from pathlib import Path
import tempfile
import unittest

import inject_modern as modern
import inject_legacy as legacy


class NetworkInjectionTests(unittest.TestCase):
    def source(self, directory, rel, text):
        modern.ROOT = Path(directory)
        path = modern.ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#include <linux/net.h>\n' + text)
        return path

    def test_ipv6_group_injection_before_outer_lock(self):
        for lock in (True, False):
            with self.subTest(lock=lock), tempfile.TemporaryDirectory() as tmp:
                path = self.source(tmp, 'net/ipv6/addrconf.c',
                    'static int in6_dump_addrs(void)\n{\n'
                    + ('\tread_lock_bh(&idev->lock);\n' if lock else '') +
                    '\tswitch (fillargs->type) {\n'
                    '\tcase 1:\n\t\tread_lock_bh(&idev->lock);\n\t}\n}\n')
                modern.inject_ipv6_group_dumps()
                modern.inject_ipv6_group_dumps()
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_should_hide_dev_hook(idev->dev, VPNHIDE_HOOK_INET6_FILL)'), 1)
                self.assertLess(text.index('vpnhide_should_hide_dev_hook'), text.index('switch (fillargs->type)'))
                if lock:
                    self.assertLess(text.index('vpnhide_should_hide_dev_hook'), text.index('read_lock_bh'))

    def test_ipv6_point_addr_preserves_native_absent_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/ipv6/addrconf.c',
                'static int inet6_rtm_getaddr(void)\n{\n'
                '\tif (ifm->ifa_index)\n\t\tdev = dev_get_by_index(tgt_net, ifm->ifa_index);\n}\n')
            modern.inject_ipv6_point_addr()
            modern.inject_ipv6_point_addr()
            text = path.read_text()
            self.assertEqual(text.count('vpnhide_should_hide_ifindex(ifm->ifa_index)'), 1)
            self.assertIn('#else\n\tif (ifm->ifa_index)\n#endif', text)

    def test_fdb_strict_dump_filters_after_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/core/rtnetlink.c',
                'static int rtnl_fdb_dump(void)\n{\n'
                '\terr = validate(nlh);\n\tif (br_idx) {\n\t}\n}\n')
            modern.inject_fdb_dump()
            modern.inject_fdb_dump()
            text = path.read_text()
            self.assertEqual(text.count('vpnhide_should_hide_ifindex(br_idx)'), 1)
            self.assertLess(text.index('validate(nlh)'), text.index('vpnhide_should_hide_ifindex'))

    def test_ipv6_route_point_injection_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/ipv6/route.c',
                'static int inet6_rtm_getroute(void)\n{\n'
                '\terr = inet6_rtm_valid_getroute_req(nlh);\n}\n')
            modern.inject_point_route6()
            modern.inject_point_route6()
            self.assertEqual(path.read_text().count('vpnhide_point_route_hidden(nlh, true)'), 1)

    def test_ip_interface_options_use_native_lock_exit(self):
        for locked in (True, False):
            with self.subTest(locked=locked), tempfile.TemporaryDirectory() as tmp:
                self.source(tmp, 'net/ipv4/ip_sockglue.c',
                    'static int do_ip_setsockopt(void)\n{\n'
                    '\t\tifindex = (__force int)ntohl((__force __be32)val);\n'
                    '\t\tif (!mreq.imr_ifindex) {\n\t\t}\n}\n')
                path = self.source(tmp, 'net/ipv6/ipv6_sockglue.c',
                    'static int do_ipv6_setsockopt(void)\n{\n'
                    + ('\tlock_sock(sk);\n' if locked else '') +
                    '\tcase IPV6_2292PKTOPTIONS:\n'
                    '\t\tretv = ip6_datagram_send_ctl(net, sk, &msg, &fl6, &ipc6);\n'
                    '\tcase IPV6_UNICAST_IF:\n'
                    '\t\tifindex = (__force int)ntohl((__force __be32)val);\n'
                    '\tcase IPV6_MULTICAST_IF:\n'
                    '\t\tif (val) {\n\t\t}\n\tcase IPV6_OTHER:\n}\n')
                modern.inject_ip_interface_options()
                modern.inject_ip_interface_options()
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_pktoptions_hidden(opt + 1, optlen)'), 1)
                self.assertEqual(text.count('vpnhide_should_hide_sock_ifindex(val)'), 1)
                self.assertIn('retv = -ENODEV; break;' if locked else 'return -ENODEV;', text)

    def test_ethtool_dump_injection_tracks_each_layout(self):
        for statement, branch in (("\tfor_each_netdev_dump(net, dev, ctx->pos_ifindex) {", "continue;"),
                                  ("\t\thlist_for_each_entry(dev, head, index_hlist) {", "goto cont;")):
            with self.subTest(statement=statement), tempfile.TemporaryDirectory() as tmp:
                path = self.source(tmp, 'net/ethtool/netlink.c',
                    'static int ethnl_default_dumpit(void)\n{\n' + statement + '\n}\n}\n')
                modern.inject_ethtool_dump()
                modern.inject_ethtool_dump()
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_should_hide_dev_hook(dev, VPNHIDE_HOOK_RTNL_FILL)'), 1)
                self.assertIn(branch, text)

    def test_point_query_injection_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = self.source(tmp, 'net/core/rtnetlink.c', ''.join(
                'static int ' + name + '(void)\n{\n\tint err;\n\terr = validate(nlh);\n}\n'
                for name in ('rtnl_stats_get', 'rtnl_mdb_get', 'rtnl_fdb_get')))
            neigh = self.source(tmp, 'net/core/neighbour.c',
                'static int neigh_get(void)\n{\n\tint err;\n\terr = validate(nlh);\n}\n')
            label = self.source(tmp, 'net/ipv6/addrlabel.c',
                'static int ip6addrlbl_get(void)\n{\n\tint err;\n\terr = validate(nlh);\n}\n')
            modern.inject_point_index_queries()
            modern.inject_point_index_queries()
            self.assertEqual(core.read_text().count('vpnhide_point_query_error(nlh)'), 3)
            for path in (neigh, label):
                self.assertEqual(path.read_text().count('vpnhide_point_query_error(nlh)'), 1)

    def test_tc_point_queries_are_read_only_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = self.source(tmp, 'net/sched/sch_api.c',
                'static int tc_get_qdisc(void)\n{\n\tdev = __dev_get_by_index(net, tcm->tcm_ifindex);\n}\n'
                'static int tc_ctl_tclass(void)\n{\n\tdev = __dev_get_by_index(net, tcm->tcm_ifindex);\n}\n')
            f = self.source(tmp, 'net/sched/cls_api.c',
                'static int tc_get_tfilter(void)\n{\n\tt = nlmsg_data(n);\n}\n')
            modern.inject_tc_point_queries()
            modern.inject_tc_point_queries()
            self.assertEqual(q.read_text().count('vpnhide_should_hide_ifindex(tcm->tcm_ifindex)'), 2)
            self.assertIn('n->nlmsg_type == RTM_GETTCLASS', q.read_text())
            self.assertEqual(f.read_text().count('vpnhide_should_hide_ifindex(t->tcm_ifindex)'), 1)

    def test_stats_netconf_injection_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [self.source(tmp, rel, 'static int ' + fn + '(void)\n{\n'
                     '\tnlh = nlmsg_put(skb);\n\treturn 0;\n}\n')
                     for rel, fn in (("net/core/rtnetlink.c", "rtnl_fill_statsinfo"),
                                     ("net/ipv4/devinet.c", "inet_netconf_fill_devconf"),
                                     ("net/ipv6/addrconf.c", "inet6_netconf_fill_devconf"))]
            modern.inject_stats_netconf()
            modern.inject_stats_netconf()
            for path in paths:
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_should_hide_ifindex('), 1)
                self.assertLess(text.index('vpnhide_should_hide_ifindex'), text.index('nlh = nlmsg_put'))

    def test_strict_address_dump_injection_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [self.source(tmp, rel, 'static int ' + fn + '(void)\n{\n'
                     '\tif (cb->strict_check) {\n'
                     '\t\tif (err < 0) goto done;\n'
                     '\t\tif (fillargs.ifindex) {\n\t\t}\n\t}\n'
                     'done:\n\treturn err;\n}\n')
                     for rel, fn in (("net/ipv4/devinet.c", "inet_dump_ifaddr"),
                                     ("net/ipv6/addrconf.c", "inet6_dump_addr"))]
            modern.inject_strict_address_dumps()
            modern.inject_strict_address_dumps()
            for path in paths:
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_should_hide_ifindex(fillargs.ifindex)'), 1)
                self.assertLess(text.index('vpnhide_should_hide_ifindex'), text.index('if (fillargs.ifindex)'))

    def test_strict_dump_respects_existing_cleanup_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [self.source(tmp, rel, 'static int ' + fn + '(void)\n{\n'
                     '\tif (cb->strict_check) {\n'
                     '\t\tif (err < 0) goto put_tgt_net;\n'
                     '\t\tif (fillargs.ifindex) {\n\t\t}\n\t}\n'
                     'put_tgt_net:\n\treturn err;\n}\n')
                     for rel, fn in (("net/ipv4/devinet.c", "inet_dump_ifaddr"),
                                     ("net/ipv6/addrconf.c", "inet6_dump_addr"))]
            modern.inject_strict_address_dumps()
            for path in paths:
                self.assertIn('err = -ENODEV;\n\t\t\tgoto put_tgt_net;', path.read_text())

    def test_bind_modern_both_layouts_idempotent(self):
        for statement in ('sk->sk_bound_dev_if = ifindex;',
                          'WRITE_ONCE(sk->sk_bound_dev_if, ifindex);'):
            with self.subTest(statement=statement), tempfile.TemporaryDirectory() as tmp:
                path = self.source(tmp, 'net/core/sock.c',
                    'static int sock_bindtoindex_locked(void)\n{\n\t' + statement + '\n}\n')
                modern.inject_socket_bind_index()
                modern.inject_socket_bind_index()
                text = path.read_text()
                self.assertEqual(text.count('vpnhide_deny_bind_index(sk, ifindex)'), 1)
                self.assertLess(text.index('vpnhide_deny_bind_index'), text.index(statement))

    def test_bind_legacy_after_copy_and_before_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/core/sock.c',
                'static int sock_setbindtodevice(void)\n{\n\tindex = 1;\n\tlock_sock(sk);\n}\n')
            legacy.inject_socket_bind_index()
            legacy.inject_socket_bind_index()
            text = path.read_text()
            self.assertEqual(text.count('vpnhide_deny_bind_index(sk, index)'), 1)
            self.assertEqual(text.count('#include <linux/vpnhide.h>'), 1)
            self.assertLess(text.index('index = 1'), text.index('vpnhide_deny_bind_index'))
            self.assertLess(text.index('vpnhide_deny_bind_index'), text.index('lock_sock(sk)'))

    def test_route_injection_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/ipv4/route.c',
                'static int inet_rtm_getroute(void)\n{\n'
                '\terr = inet_rtm_valid_getroute_req(in_skb);\n'
                '\terr = rtnl_unicast(skb, net, 0);\n}\n')
            modern.inject_point_route()
            modern.inject_point_route()
            text = path.read_text()
            self.assertEqual(text.count('vpnhide_rewrite_getroute(in_skb, nlh)'), 1)
            self.assertEqual(text.count('vpnhide_hidden_route_reply(skb)'), 1)
            self.assertLess(text.index('vpnhide_rewrite_getroute(in_skb, nlh)'), text.index('err = inet_rtm_valid'))
            self.assertLess(text.index('vpnhide_hidden_route_reply(skb)'), text.index('err = rtnl_unicast'))

    def test_upgrade_existing_qdisc_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/sched/sch_api.c',
                'static int tc_fill_qdisc(void)\n{\n'
                '\tif (vpnhide_should_hide_dev(qdisc_dev(q)))\n'
                '\t\tgoto out_nlmsg_trim;\n}\n')
            old = 'if (vpnhide_should_hide_dev(qdisc_dev(q)))\n\t\tgoto out_nlmsg_trim;'
            new = 'if (vpnhide_should_hide_qdisc(qdisc_dev(q)))\n\t\treturn 0;'
            modern.migrate_hook('net/sched/sch_api.c', 'tc_fill_qdisc', old, new)
            modern.migrate_hook('net/sched/sch_api.c', 'tc_fill_qdisc', old, new)
            self.assertEqual(path.read_text().count(new), 1)

    def test_legacy_compat_getsockopt_before_final_put(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/compat.c',
                'COMPAT_SYSCALL_DEFINE5(getsockopt, int, fd)\n{\n'
                '\tif (sock) {\n\t\tif (err) {\n\t\t\tsockfd_put(sock);\n\t\t\treturn err;\n\t\t}\n'
                '\t\terr = sock_getsockopt();\n\t\tsockfd_put(sock);\n\t}\n}\n')
            legacy.inject_compat_getsockopt()
            legacy.inject_compat_getsockopt()
            text = path.read_text()
            hook = 'vpnhide_getsockopt_post(sock, level, optname, optval, optlen)'
            self.assertEqual(text.count(hook), 1)
            self.assertLess(text.index('err = sock_getsockopt();'), text.index(hook))
            self.assertLess(text.index(hook), text.rindex('sockfd_put(sock);'))

    def test_legacy_route_two_argument_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/ipv4/route.c',
                'static int inet_rtm_getroute(struct sk_buff *in_skb, struct nlmsghdr *nlh)\n{\n'
                '\terr = nlmsg_parse(nlh, 0);\n'
                '\terr = rtnl_unicast(skb, net, 0);\n}\n')
            modern.inject_point_route()
            text = path.read_text()
            self.assertIn('inet_rtm_getroute(_vh_copy, (struct nlmsghdr *)_vh_copy->data);', text)
            self.assertIn('vpnhide_hidden_route_reply(skb)', text)

    def test_legacy_compat_getsockopt_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/compat.c',
                'static int __compat_sys_getsockopt(int fd)\n{\n'
                '\tif (sock) {\n\t\terr = sock_getsockopt();\n\t\tsockfd_put(sock);\n\t}\n}\n'
                'COMPAT_SYSCALL_DEFINE5(getsockopt, int, fd)\n{\n'
                '\treturn __compat_sys_getsockopt(fd);\n}\n')
            legacy.inject_compat_getsockopt()
            legacy.inject_compat_getsockopt()
            self.assertEqual(path.read_text().count('vpnhide_getsockopt_post('), 1)

    def test_fib_filter_uses_own_mask_and_point_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.source(tmp, 'net/ipv4/fib_semantics.c',
                'int fib_dump_info(void)\n{\n\tnlh = nlmsg_put();\n}\n')
            old = ('#ifdef CONFIG_VPNHIDE\n\tif (dev && vpnhide_should_hide_dev(dev))\n'
                   '\t\treturn 0;\n#endif\n')
            block, marker = modern.adjust_filter('net/ipv4/fib_semantics.c',
                                                  'fib_dump_info', old,
                                                  'vpnhide_should_hide_dev(dev)')
            modern.insert_in_function('net/ipv4/fib_semantics.c', 'fib_dump_info',
                                      '\tnlh = nlmsg_put(', block, marker=marker)
            text = path.read_text()
            self.assertIn('VPNHIDE_HOOK_FIB_DUMP', text)
            self.assertIn('(flags & NLM_F_MULTI) ? 0 : -ENETUNREACH', text)

    def test_fib_rule_filter_uses_own_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.source(tmp, 'net/core/fib_rules.c', 'int fib_nl_fill_rule(void)\n{\n}\n')
            block, marker = modern.adjust_filter('net/core/fib_rules.c',
                                                  'fib_nl_fill_rule', 'old', 'old')
            self.assertIn('vpnhide_skip_fib_rule(skb, rule)', block)
            self.assertEqual(marker, 'vpnhide_skip_fib_rule(skb, rule)')

    def test_fib_filter_reads_nexthop_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.source(tmp, 'net/ipv4/fib_semantics.c', 'int fib_dump_info(void)\n{\n}\n')
            self.source(tmp, 'include/net/nexthop.h', 'fib_info_nhc(\n')
            old = ('if (fi && !fi->nh && fi->fib_nh[0].fib_nh_dev &&\n'
                   '    vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev))\n'
                   '\treturn 0;')
            block, _ = modern.adjust_filter('net/ipv4/fib_semantics.c', 'fib_dump_info',
                                             old, 'vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev)')
            self.assertIn('fib_info_nhc(fi, 0)->nhc_dev', block)
            self.assertNotIn('!fi->nh', block)
            legacy_block = old.replace('fi && !fi->nh &&', 'fi &&')
            block, _ = modern.adjust_filter('net/ipv4/fib_semantics.c', 'fib_dump_info',
                                             legacy_block, 'vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev)')
            self.assertIn('fib_info_num_path(fi)', block)
            self.assertIn('fib_info_nhc(fi, 0)->nhc_dev', block)


if __name__ == '__main__':
    unittest.main()
