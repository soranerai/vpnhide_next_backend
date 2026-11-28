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
