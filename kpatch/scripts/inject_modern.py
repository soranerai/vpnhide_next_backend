#!/usr/bin/env python3
"""Structure-aware VPNHide injector for Android common 5.10 and newer.

This intentionally edits only named functions and fails when an expected
anchor is absent or ambiguous.  Legacy 4.19/5.4 use the sibling
``inject_legacy.py`` profile-specific structural injector.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


ROOT: Path


class InjectError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise InjectError(message)


def read(relpath: str) -> str:
    path = ROOT / relpath
    if not path.is_file():
        fail(f"missing source file: {relpath}")
    return path.read_text()


def write(relpath: str, text: str) -> None:
    (ROOT / relpath).write_text(text)


def function_span(text: str, name: str) -> tuple[int, int]:
    """Return the byte span of a C function identified by its name."""
    needle = f"{name}("
    starts = []
    offset = 0
    while True:
        index = text.find(needle, offset)
        if index < 0:
            break
        if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
            offset = index + len(needle)
            continue
        line_start = text.rfind("\n", 0, index) + 1
        prefix = text[line_start:index].strip()
        # Every target currently has its return type on the same, unindented
        # line.  This excludes calls in `if (...) {`, which otherwise also
        # have an opening brace before their next semicolon.
        if not (prefix.startswith("static ") or prefix in ("int", "__be32")):
            offset = index + len(needle)
            continue
        # Function calls are normally indented; declarations start at column 0
        # or after `static`/a return type.  Find an opening brace before the
        # next semicolon and reject call sites/prototypes.
        brace = text.find("{", index)
        semi = text.find(";", index)
        if brace >= 0 and (semi < 0 or brace < semi):
            starts.append((index, brace))
        offset = index + len(needle)
    if len(starts) != 1:
        # Older kernels implement socket entrypoints directly through the
        # SYSCALL_DEFINE<n>() macro instead of __sys_* helpers.
        macro_indices = []
        for argc in range(7):
            macro = f"SYSCALL_DEFINE{argc}({name},"
            index = text.find(macro)
            if index >= 0 and text.find(macro, index + 1) < 0:
                macro_indices.append(index)
        if len(macro_indices) == 1:
            macro_index = macro_indices[0]
            brace = text.find("{", macro_index)
            semi = text.find(";", macro_index)
            if brace >= 0 and (semi < 0 or brace < semi):
                starts.append((macro_index, brace))
        if len(starts) != 1:
            fail(f"{name}: expected one function definition, found {len(starts)}")
    start, brace = starts[0]
    depth = 0
    for end in range(brace, len(text)):
        if text[end] == "{":
            depth += 1
        elif text[end] == "}":
            depth -= 1
            if depth == 0:
                return start, end + 1
    fail(f"{name}: unmatched opening brace")


def ensure_include(relpath: str) -> None:
    text = read(relpath)
    include = "#include <linux/vpnhide.h>\n"
    if include in text:
        return
    first_include = text.find("#include ")
    if first_include < 0:
        fail(f"{relpath}: no include insertion point")
    write(relpath, text[:first_include] + include + text[first_include:])


def insert_in_function(relpath: str, function: str, anchor: str, block: str,
                       *, before: bool = True, marker: str | None = None) -> None:
    text = read(relpath)
    start, end = function_span(text, function)
    body = text[start:end]
    marker = marker or block.strip()
    if marker in body:
        return
    count = body.count(anchor)
    if count != 1:
        fail(f"{relpath}:{function}: expected one anchor {anchor!r}, found {count}")
    index = start + body.index(anchor)
    if not before:
        index += len(anchor)
    write(relpath, text[:index] + block + text[index:])


def insert_at_compatible_anchor(relpath: str, function: str,
                                anchors: tuple[str, ...], block: str,
                                marker: str) -> None:
    """Insert before exactly one of several known API-era anchors."""
    text = read(relpath)
    start, end = function_span(text, function)
    body = text[start:end]
    if marker in body:
        return
    matches = [(anchor, body.count(anchor)) for anchor in anchors]
    usable = [anchor for anchor, count in matches if count == 1]
    if len(usable) != 1:
        detail = ", ".join(f"{anchor!r}={count}" for anchor, count in matches)
        fail(f"{relpath}:{function}: expected one compatible anchor ({detail})")
    index = start + body.index(usable[0])
    write(relpath, text[:index] + block + text[index:])


def replace_in_function(relpath: str, function: str, old: str, new: str,
                        marker: str) -> None:
    text = read(relpath)
    start, end = function_span(text, function)
    body = text[start:end]
    if marker in body:
        return
    count = body.count(old)
    if count != 1:
        fail(f"{relpath}:{function}: expected one replacement anchor, found {count}")
    write(relpath, text[:start] + body.replace(old, new, 1) + text[end:])


def inject_build_files() -> None:
    kconfig = read("security/Kconfig")
    source = 'source "security/vpnhide/Kconfig"\n'
    if source not in kconfig:
        count = kconfig.count("endmenu")
        if count != 1:
            fail(f"security/Kconfig: expected one endmenu, found {count}")
        kconfig = kconfig.replace("endmenu", "\n" + source + "endmenu", 1)
        write("security/Kconfig", kconfig)

    makefile = read("security/Makefile")
    line = "obj-$(CONFIG_VPNHIDE)\t\t\t+= vpnhide/\n"
    if "CONFIG_VPNHIDE" not in makefile:
        write("security/Makefile", makefile.rstrip() + "\n" + line)


def inject_bpf() -> None:
    rel = "kernel/bpf/syscall.c"
    ensure_include(rel)
    insert_in_function(
        rel, "map_lookup_elem", "\tif (copy_to_user(uvalue, value, value_size) != 0)",
        "#ifdef CONFIG_VPNHIDE\n\tvpnhide_bpf_lookup_elem(map, key, value);\n#endif\n\n",
        marker="vpnhide_bpf_lookup_elem",
    )
    insert_in_function(
        rel, "bpf_map_do_batch", "err_put:",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (!err && (cmd == BPF_MAP_LOOKUP_BATCH ||\n"
        "\t             cmd == BPF_MAP_LOOKUP_AND_DELETE_BATCH))\n"
        "\t\tvpnhide_bpf_lookup_batch(map, attr, uattr);\n"
        "#endif\n\n",
        marker="vpnhide_bpf_lookup_batch",
    )


def migrate_hook(relpath: str, function: str, old: str, new: str) -> None:
    text = read(relpath)
    start, end = function_span(text, function)
    body = text[start:end]
    if old not in body:
        return
    if body.count(old) != 1:
        fail(f"{relpath}:{function}: ambiguous previous hook")
    write(relpath, text[:start] + body.replace(old, new, 1) + text[end:])


def adjust_filter(rel: str, func: str, block: str, marker: str) -> tuple[str, str]:
    """Keep each injected filter tied to the corresponding kmod hook."""
    old = block
    intermediate = None
    if func == "fib_nl_fill_rule":
        block = ("#ifdef CONFIG_VPNHIDE\n"
                 "\tif (vpnhide_skip_fib_rule(skb, rule))\n\t\treturn 0;\n"
                 "#endif\n\n")
        marker = "vpnhide_skip_fib_rule(skb, rule)"
    else:
        hooks = {"dev_seq_show": "DEV_SEQ", "fib_dump_info": "FIB_DUMP",
                 "fib_route_seq_show": "FIB_ROUTE", "ipv6_route_seq_show": "IPV6_ROUTE",
                 "ipv6_route_native_seq_show": "IPV6_ROUTE", "rt6_fill_node": "RT6_FILL"}
        hook = hooks.get(func)
        if hook:
            import re
            def replace(match):
                return f"vpnhide_should_hide_dev_hook({match.group(1)}, VPNHIDE_HOOK_{hook})"
            pattern = r"vpnhide_should_hide_dev\((\(struct net_device \*\)v|[^()]*)\)"
            block = re.sub(pattern, replace, block)
            marker = re.sub(pattern, replace, marker)
        if func in ("fib_dump_info", "fib_route_seq_show") and "fi->fib_nh[0].fib_nh_dev" in block:
            nh_header = ROOT / "include/net/nexthop.h"
            if nh_header.exists() and "fib_info_nhc(" in nh_header.read_text():
                intermediate = block
                source = read(rel)
                if "#include <net/nexthop.h>" not in source:
                    source = source.replace("#include <linux/vpnhide.h>",
                                            "#include <linux/vpnhide.h>\n#include <net/nexthop.h>", 1)
                    write(rel, source)
                block = block.replace("fi && !fi->nh && fi->fib_nh[0].fib_nh_dev &&",
                                      "fi && fib_info_num_path(fi) && fib_info_nhc(fi, 0) &&")
                block = block.replace("fi && fi->fib_nh[0].fib_nh_dev &&",
                                      "fi && fib_info_num_path(fi) && fib_info_nhc(fi, 0) &&")
                block = block.replace("fi->fib_nh[0].fib_nh_dev", "fib_info_nhc(fi, 0)->nhc_dev")
                marker = marker.replace("fi->fib_nh[0].fib_nh_dev", "fib_info_nhc(fi, 0)->nhc_dev")
        if func == "fib_dump_info":
            block = block.replace("return 0;", "return (flags & NLM_F_MULTI) ? 0 : -ENETUNREACH;")
            if intermediate is not None:
                intermediate = intermediate.replace("return 0;", "return (flags & NLM_F_MULTI) ? 0 : -ENETUNREACH;")
    if old != block:
        migrate_hook(rel, func, old, block)
    if intermediate is not None and intermediate != block:
        migrate_hook(rel, func, intermediate, block)
    return block, marker


def inject_dev_ioctl() -> None:
    rel = "net/core/dev_ioctl.c"
    ensure_include(rel)
    for function, old, new in (
        ("dev_ifname", "vpnhide_should_hide_ifname(", "vpnhide_should_hide_ioctl_name("),
        ("dev_ifconf", "vpnhide_should_hide_dev(dev)", "vpnhide_should_hide_ifconf(dev)"),
        ("dev_ifsioc_locked", "vpnhide_should_hide_dev(dev)", "vpnhide_should_hide_ioctl(dev)"),
    ):
        migrate_hook(rel, function, old, new)
    text = read(rel)
    start, end = function_span(text, "dev_ifname")
    body = text[start:end]
    if "vpnhide_should_hide_ioctl_name" not in body:
        old = "\treturn netdev_get_name(net, ifr->ifr_name, ifr->ifr_ifindex);"
        if old in body:
            declaration_at = text.find("{\n", start, end)
            if declaration_at < 0:
                fail(f"{rel}:dev_ifname: no opening brace")
            text = text[:declaration_at + 2] + "\tint _ret;\n" + text[declaration_at + 2:]
            start, end = function_span(text, "dev_ifname")
            body = text[start:end]
            new = "\t_ret = netdev_get_name(net, ifr->ifr_name, ifr->ifr_ifindex);\n"
            new += "#ifdef CONFIG_VPNHIDE\n"
            new += "\tif (_ret == 0 && vpnhide_should_hide_ioctl_name(ifr->ifr_name))\n"
            new += "\t\treturn -ENODEV;\n"
            new += "#endif\n"
            new += "\treturn _ret;"
            text = text[:start] + body.replace(old, new, 1) + text[end:]
        else:
            # Linux 4.14 stores the result in `error` and checks it on the
            # following line before copying the ifreq back to userspace.
            old = "\terror = netdev_get_name(net, ifr.ifr_name, ifr.ifr_ifindex);"
            new = old + "\n#ifdef CONFIG_VPNHIDE\n"
            new += "\tif (!error && vpnhide_should_hide_ioctl_name(ifr.ifr_name))\n"
            new += "\t\treturn -ENODEV;\n"
            new += "#endif"
            if body.count(old) != 1:
                fail(f"{rel}:dev_ifname: expected one netdev_get_name result")
            text = text[:start] + body.replace(old, new, 1) + text[end:]
        write(rel, text)
    # Old 5.10 sublevels declare `int done;` as the first item inside the
    # loop.  Keep the hook after that declaration to satisfy C90; newer trees
    # can receive it directly after the loop opener.
    text = read(rel)
    start, end = function_span(text, "dev_ifconf")
    body = text[start:end]
    marker = "vpnhide_should_hide_ifconf(dev)"
    if marker not in body:
        anchor = "for_each_netdev(net, dev) {"
        if body.count(anchor) != 1:
            fail(f"{rel}:dev_ifconf: expected one netdev loop")
        insert_at = start + body.index(anchor) + len(anchor)
        tail = text[insert_at:end]
        leading = 0
        while leading < len(tail) and tail[leading] in " \t\n":
            leading += 1
        first_line_end = tail.find("\n", leading)
        first_line = tail[leading:first_line_end] if first_line_end >= 0 else tail[leading:]
        if "int done;" in first_line:
            insert_at += first_line_end + 1
        hook = "\n#ifdef CONFIG_VPNHIDE\n\t\tif (vpnhide_should_hide_ifconf(dev))\n\t\t\tcontinue;\n#endif\n"
        write(rel, text[:insert_at] + hook + text[insert_at:])
    insert_in_function(
        rel, "dev_ifsioc_locked", "\tswitch (cmd) {",
        "#ifdef CONFIG_VPNHIDE\n\tif (vpnhide_should_hide_ioctl(dev))\n\t\treturn -ENODEV;\n#endif\n\n",
        marker="vpnhide_should_hide_ioctl(dev)",
    )


def inject_filters() -> None:
    migrate_hook("net/sched/sch_api.c", "tc_fill_qdisc",
                 "if (vpnhide_should_hide_dev(qdisc_dev(q)))\n\t\tgoto out_nlmsg_trim;",
                 "if (vpnhide_should_hide_qdisc(qdisc_dev(q)))\n\t\treturn 0;")
    specs = [
        ("net/core/fib_rules.c", "fib_nl_fill_rule", "\tnlh = nlmsg_put(",
         "#ifdef CONFIG_VPNHIDE\n"
         "\tif (is_target_uid()) {\n"
         "\t\tif ((rule->iifname[0] && vpnhide_should_hide_ifname(rule->iifname)) ||\n"
         "\t\t    (rule->oifname[0] && vpnhide_should_hide_ifname(rule->oifname)))\n"
         "\t\t\treturn 0;\n"
         "\t\t{\n"
         "\t\t\tuid_t _s = from_kuid(&init_user_ns, rule->uid_range.start);\n"
         "\t\t\tuid_t _e = from_kuid(&init_user_ns, rule->uid_range.end);\n"
         "\t\t\tif (_e != (uid_t)~0 &&\n"
         "\t\t\t    (_s >= 10000 || _e >= 10000 ||\n"
         "\t\t\t     is_target_uid_val(_s) || is_target_uid_val(_e)) &&\n"
         "\t\t\t    rule->table != 253 && rule->table != 254 &&\n"
         "\t\t\t    rule->table != 255 && rule->table > 100)\n"
         "\t\t\t\treturn 0;\n"
         "\t\t}\n"
         "\t}\n"
         "#endif\n\n", "vpnhide_should_hide_ifname(rule->iifname)"),
        ("net/core/net-procfs.c", "dev_seq_show", "\tif (v == SEQ_START_TOKEN)",
         "#ifdef CONFIG_VPNHIDE\n"
         "\tif (v != SEQ_START_TOKEN && vpnhide_should_hide_dev((struct net_device *)v))\n"
         "\t\treturn 0;\n"
         "#endif\n", "vpnhide_should_hide_dev((struct net_device *)v)"),
        ("net/core/rtnetlink.c", "rtnl_fill_ifinfo", "\tASSERT_RTNL();",
         "#ifdef CONFIG_VPNHIDE\n\tif (dev && vpnhide_should_hide_dev(dev))\n\t\treturn 0;\n#endif\n\n",
         "vpnhide_should_hide_dev(dev)"),
        ("net/ipv4/fib_semantics.c", "fib_dump_info", "\tnlh = nlmsg_put(",
         "#ifdef CONFIG_VPNHIDE\n"
         "\tif (fi && !fi->nh && fi->fib_nh[0].fib_nh_dev &&\n"
         "\t    vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev))\n"
         "\t\treturn 0;\n"
         "#endif\n", "vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev)"),
        ("net/ipv4/fib_trie.c", "fib_route_seq_show", "\t\tif ((fa->fa_type",
         "#ifdef CONFIG_VPNHIDE\n"
         "\t\tif (fi && !fi->nh && fi->fib_nh[0].fib_nh_dev &&\n"
         "\t\t    vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev))\n"
         "\t\t\tcontinue;\n"
         "#endif\n\n", "vpnhide_should_hide_dev(fi->fib_nh[0].fib_nh_dev)"),
        ("net/ipv6/ip6_fib.c", "ipv6_route_native_seq_show", "\tdev = fib6_nh->fib_nh_dev;",
         "\n#ifdef CONFIG_VPNHIDE\n\tif (dev && vpnhide_should_hide_dev(dev))\n\t\treturn 0;\n#endif\n\n",
         "vpnhide_should_hide_dev(dev)", True),
        ("net/ipv6/route.c", "rt6_fill_node", "\tnlh = nlmsg_put(",
         "#ifdef CONFIG_VPNHIDE\n"
         "\t{\n"
         "\t\tstruct net_device *_dev = dst ? dst->dev : rt->fib6_nh->fib_nh_dev;\n"
         "\t\tif (_dev && vpnhide_should_hide_dev(_dev))\n"
         "\t\t\treturn 0;\n"
         "\t}\n"
         "#endif\n", "vpnhide_should_hide_dev(_dev)"),
        ("net/sched/sch_api.c", "tc_fill_qdisc", "\tnlh = nlmsg_put(",
         "#ifdef CONFIG_VPNHIDE\n\tif (vpnhide_should_hide_qdisc(qdisc_dev(q)))\n\t\treturn 0;\n#endif\n",
         "vpnhide_should_hide_qdisc(qdisc_dev(q))"),
    ]
    for spec in specs:
        rel, func, anchor, block, marker, *after = spec
        ensure_include(rel)
        block, marker = adjust_filter(rel, func, block, marker)
        insert_in_function(rel, func, anchor, block, marker=marker,
                           before=not bool(after and after[0]))


def inject_address_paths() -> None:
    rel = "net/ipv4/devinet.c"
    ensure_include(rel)
    migrate_hook(rel, "inet_fill_ifaddr", "vpnhide_should_hide_dev(ifa->ifa_dev->dev)",
                 "vpnhide_should_hide_dev_hook(ifa->ifa_dev->dev, VPNHIDE_HOOK_INET_FILL)")
    migrate_hook(rel, "devinet_ioctl", "vpnhide_should_hide_dev(dev)",
                 "vpnhide_should_hide_ioctl(dev)")
    insert_in_function(
        rel, "devinet_ioctl", "\tif (!dev)\n\t\tgoto done;",
        "\n#ifdef CONFIG_VPNHIDE\n"
        "\tif (vpnhide_should_hide_ioctl(dev)) {\n"
        "\t\tret = -ENODEV;\n"
        "\t\tgoto done;\n"
        "\t}\n"
        "#endif\n\n", before=False, marker="vpnhide_should_hide_ioctl(dev)",
    )
    insert_in_function(
        rel, "inet_select_addr", "\t\tif (l3mdev_master_ifindex_rcu(dev)",
        "#ifdef CONFIG_VPNHIDE\n\t\tif (vpnhide_should_hide_dev(dev))\n\t\t\tcontinue;\n#endif\n\n",
        marker="vpnhide_should_hide_dev(dev)",
    )
    insert_in_function(
        rel, "inet_fill_ifaddr", "\tnlh = nlmsg_put(",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (ifa->ifa_dev && ifa->ifa_dev->dev &&\n"
        "\t    vpnhide_should_hide_dev_hook(ifa->ifa_dev->dev, VPNHIDE_HOOK_INET_FILL))\n"
        "\t\treturn 0;\n"
        "#endif\n", marker="vpnhide_should_hide_dev_hook(ifa->ifa_dev->dev, VPNHIDE_HOOK_INET_FILL)",
    )

    rel = "net/ipv6/addrconf.c"
    ensure_include(rel)
    migrate_hook(rel, "if6_seq_show", "vpnhide_should_hide_dev(ifp->idev->dev)",
                 "vpnhide_should_hide_dev_hook(ifp->idev->dev, VPNHIDE_HOOK_IF6_SEQ)")
    migrate_hook(rel, "inet6_fill_ifaddr", "vpnhide_should_hide_dev(ifa->idev->dev)",
                 "vpnhide_should_hide_dev_hook(ifa->idev->dev, VPNHIDE_HOOK_INET6_FILL)")
    insert_in_function(
        rel, "ipv6_dev_get_saddr", "\t\t/* only consider addresses on devices",
        "#ifdef CONFIG_VPNHIDE\n\t\tif (vpnhide_should_hide_dev(dev))\n\t\t\tcontinue;\n#endif\n\n",
        marker="vpnhide_should_hide_dev(dev)",
    )
    insert_in_function(
        rel, "if6_seq_show", "\tseq_printf(",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (ifp->idev && ifp->idev->dev &&\n"
        "\t    vpnhide_should_hide_dev_hook(ifp->idev->dev, VPNHIDE_HOOK_IF6_SEQ))\n"
        "\t\treturn 0;\n"
        "#endif\n", marker="vpnhide_should_hide_dev_hook(ifp->idev->dev, VPNHIDE_HOOK_IF6_SEQ)",
    )
    insert_in_function(
        rel, "inet6_fill_ifaddr", "\tnlh = nlmsg_put(",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (ifa->idev && ifa->idev->dev &&\n"
        "\t    unlikely(vpnhide_should_hide_dev_hook(ifa->idev->dev, VPNHIDE_HOOK_INET6_FILL)))\n"
        "\t\treturn 0;\n"
        "#endif\n", marker="vpnhide_should_hide_dev_hook(ifa->idev->dev, VPNHIDE_HOOK_INET6_FILL)",
    )


def inject_socket_adjacent() -> None:
    rel = "net/ipv4/udp.c"
    ensure_include(rel)
    insert_in_function(
        rel, "udp_sendmsg", "\tif (len > 0xFFFF)",
        "#ifdef CONFIG_VPNHIDE\n\t{\n\t\tint _err = 0;\n"
        "\t\tif (vpnhide_udp_sendmsg_pre(sk, msg, len, &_err))\n"
        "\t\t\treturn _err;\n\t}\n#endif\n",
        marker="vpnhide_udp_sendmsg_pre",
    )
    rel = "net/ipv6/udp.c"
    ensure_include(rel)
    insert_at_compatible_anchor(
        rel, "udpv6_sendmsg", ("\tipcm6_init_sk(", "\tipcm6_init(&ipc6);"),
        "#ifdef CONFIG_VPNHIDE\n\t{\n\t\tint _err = 0;\n"
        "\t\tif (vpnhide_udp_sendmsg_pre(sk, msg, len, &_err))\n"
        "\t\t\treturn _err;\n\t}\n#endif\n",
        marker="vpnhide_udp_sendmsg_pre",
    )
    rel = "net/ipv6/af_inet6.c"
    ensure_include(rel)
    insert_in_function(
        rel, "__inet6_bind", "\taddr_type = ipv6_addr_type(",
        "#ifdef CONFIG_VPNHIDE\n\t{\n"
        "\t\tint _r = vpnhide_inet6_bind_ll(sk, uaddr, addr_len);\n"
        "\t\tif (_r)\n\t\t\treturn _r;\n"
        "\t}\n#endif\n\n", marker="vpnhide_inet6_bind_ll",
    )


def inject_point_route() -> None:
    rel = "net/ipv4/route.c"
    ensure_include(rel)
    text = read(rel)
    start, end = function_span(text, "inet_rtm_getroute")
    body = text[start:end]
    header = body[:body.index("{")]
    extra = ", extack" if "extack" in header else ""
    insert_at_compatible_anchor(
        rel, "inet_rtm_getroute",
        ("\terr = inet_rtm_valid_getroute_req(", "\terr = nlmsg_parse("),
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (vpnhide_point_route_hidden(nlh, false))\n\t\treturn -ENODEV;\n"
        "\t{\n\t\tstruct sk_buff *_vh_copy = vpnhide_rewrite_getroute(in_skb, nlh);\n"
        "\t\tif (_vh_copy) {\n"
        f"\t\t\tint _vh_ret = inet_rtm_getroute(_vh_copy, (struct nlmsghdr *)_vh_copy->data{extra});\n"
        "\t\t\t_vh_copy->sk = NULL;\n\t\t\tkfree_skb(_vh_copy);\n\t\t\treturn _vh_ret;\n"
        "\t\t}\n\t}\n#endif\n",
        marker="vpnhide_rewrite_getroute(in_skb, nlh)",
    )
    text = read(rel)
    start, end = function_span(text, "inet_rtm_getroute")
    body = text[start:end]
    if "vpnhide_point_route_hidden(nlh, false)" not in body:
        anchor = "\t{\n\t\tstruct sk_buff *_vh_copy = vpnhide_rewrite_getroute(in_skb, nlh);"
        if body.count(anchor) != 1:
            fail(f"{rel}:inet_rtm_getroute: missing route rewrite anchor")
        body = body.replace(anchor, "\tif (vpnhide_point_route_hidden(nlh, false))\n\t\treturn -ENODEV;\n" + anchor, 1)
        write(rel, text[:start] + body + text[end:])
    insert_in_function(
        rel, "inet_rtm_getroute", "\terr = rtnl_unicast(skb, net,",
        "#ifdef CONFIG_VPNHIDE\n\tif (vpnhide_hidden_route_reply(skb)) {\n"
        "\t\tkfree_skb(skb);\n\t\treturn -ENETUNREACH;\n\t}\n#endif\n",
        marker="vpnhide_hidden_route_reply(skb)",
    )


def inject_point_route6() -> None:
    rel = "net/ipv6/route.c"
    ensure_include(rel)
    insert_at_compatible_anchor(rel, "inet6_rtm_getroute",
        ("\terr = inet6_rtm_valid_getroute_req(", "\terr = nlmsg_parse("),
        "#ifdef CONFIG_VPNHIDE\n\tif (vpnhide_point_route_hidden(nlh, true))\n"
        "\t\treturn -ENODEV;\n#endif\n", "vpnhide_point_route_hidden(nlh, true)")


def inject_socket_bind_index() -> None:
    rel = "net/core/sock.c"
    ensure_include(rel)
    insert_at_compatible_anchor(
        rel, "sock_bindtoindex_locked",
        ("\tWRITE_ONCE(sk->sk_bound_dev_if, ifindex);", "\tsk->sk_bound_dev_if = ifindex;"),
        "#ifdef CONFIG_VPNHIDE\n\tif (vpnhide_deny_bind_index(sk, ifindex))\n\t\treturn -ENODEV;\n#endif\n",
        "vpnhide_deny_bind_index(sk, ifindex)",
    )


def inject_ipv6_point_addr() -> None:
    rel = "net/ipv6/addrconf.c"
    ensure_include(rel)
    text = read(rel)
    start, end = function_span(text, "inet6_rtm_getaddr")
    body = text[start:end]
    marker = "vpnhide_should_hide_ifindex(ifm->ifa_index)"
    if marker in body:
        return
    candidates = ("dev_get_by_index(", "__dev_get_by_index(")
    names = [name for name in candidates
             if body.count("\tif (ifm->ifa_index)\n\t\tdev = " + name) == 1]
    if len(names) != 1:
        fail(f"{rel}:inet6_rtm_getaddr: missing or ambiguous index lookup")
    old = "\tif (ifm->ifa_index)\n\t\tdev = " + names[0]
    new = ("#ifdef CONFIG_VPNHIDE\n"
           "\tif (ifm->ifa_index && !vpnhide_should_hide_ifindex(ifm->ifa_index))\n"
           "#else\n\tif (ifm->ifa_index)\n#endif\n"
           "\t\tdev = " + names[0])
    write(rel, text[:start] + body.replace(old, new, 1) + text[end:])


def inject_ipv6_group_dumps() -> None:
    rel = "net/ipv6/addrconf.c"
    ensure_include(rel)
    text = read(rel)
    start, end = function_span(text, "in6_dump_addrs")
    body = text[start:end]
    anchor = "\n\tread_lock_bh(&idev->lock);" if body.count("\n\tread_lock_bh(&idev->lock);") == 1 else "\tswitch (fillargs->type) {"
    insert_in_function(rel, "in6_dump_addrs", anchor,
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (idev && idev->dev && vpnhide_should_hide_dev_hook(idev->dev, VPNHIDE_HOOK_INET6_FILL))\n"
        "\t\treturn 0;\n"
        "#endif\n", marker="vpnhide_should_hide_dev_hook(idev->dev, VPNHIDE_HOOK_INET6_FILL)")


def inject_ethtool_dump() -> None:
    rel = "net/ethtool/netlink.c"
    ensure_include(rel)
    text = read(rel)
    start, end = function_span(text, "ethnl_default_dumpit")
    body = text[start:end]
    marker = "vpnhide_should_hide_dev_hook(dev, VPNHIDE_HOOK_RTNL_FILL)"
    if marker in body:
        return
    modern = "\tfor_each_netdev_dump(net, dev, ctx->pos_ifindex) {"
    old = "\t\thlist_for_each_entry(dev, head, index_hlist) {"
    if body.count(modern) == 1:
        anchor = modern
        block = ("\n#ifdef CONFIG_VPNHIDE\n"
                 "\t\tif (vpnhide_should_hide_dev_hook(dev, VPNHIDE_HOOK_RTNL_FILL))\n"
                 "\t\t\tcontinue;\n#endif\n")
    elif body.count(old) == 1:
        anchor = old
        block = ("\n#ifdef CONFIG_VPNHIDE\n"
                 "\t\t\tif (vpnhide_should_hide_dev_hook(dev, VPNHIDE_HOOK_RTNL_FILL))\n"
                 "\t\t\t\tgoto cont;\n#endif\n")
    else:
        fail(f"{rel}:ethnl_default_dumpit: missing device iteration anchor")
    insert_in_function(rel, "ethnl_default_dumpit", anchor, block,
                       before=False, marker=marker)


def inject_fdb_dump() -> None:
    rel = "net/core/rtnetlink.c"
    ensure_include(rel)
    insert_in_function(rel, "rtnl_fdb_dump", "\tif (br_idx) {",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (cb->strict_check && vpnhide_should_hide_ifindex(br_idx))\n"
        "\t\treturn -ENODEV;\n#endif\n",
        marker="vpnhide_should_hide_ifindex(br_idx)")


def inject_point_index_queries() -> None:
    import re
    targets = (("net/core/rtnetlink.c", "rtnl_stats_get"),
               ("net/core/rtnetlink.c", "rtnl_mdb_get"),
               ("net/core/rtnetlink.c", "rtnl_fdb_get"),
               ("net/core/neighbour.c", "neigh_get"),
               ("net/ipv6/addrlabel.c", "ip6addrlbl_get"))
    for rel, function in targets:
        text = read(rel)
        # Some kernels do not implement a given optional API.
        if function in ("rtnl_mdb_get", "rtnl_fdb_get", "neigh_get") and function + "(" not in text:
            continue
        start, end = function_span(text, function)
        ensure_include(rel)
        text = read(rel)
        start, end = function_span(text, function)
        body = text[start:end]
        if "vpnhide_point_query_error(nlh)" in body:
            continue
        match = re.search(r"(?m)^\terr = ", body)
        if function == "rtnl_stats_get":
            early = re.search(r"(?m)^\tif \(nlmsg_len\(nlh\)", body)
            if early and (not match or early.start() < match.start()):
                match = early
        if not match:
            # Newer kernels reject an address-less neighbour query before
            # resolving its interface and have no corresponding err path.
            if function == "neigh_get":
                continue
            fail(f"{rel}:{function}: missing request validation anchor")
        block = ("#ifdef CONFIG_VPNHIDE\n"
                 "\t{\n\t\tint _vh_err = vpnhide_point_query_error(nlh);\n"
                 "\t\tif (_vh_err)\n\t\t\treturn _vh_err;\n\t}\n#endif\n")
        pos = start + match.start()
        write(rel, text[:pos] + block + text[pos:])


def inject_tc_point_queries() -> None:
    rel = "net/sched/sch_api.c"
    ensure_include(rel)
    for function, msg_type in (("tc_get_qdisc", "RTM_GETQDISC"),
                               ("tc_ctl_tclass", "RTM_GETTCLASS")):
        insert_in_function(rel, function, "\tdev = __dev_get_by_index(net, tcm->tcm_ifindex);",
            "#ifdef CONFIG_VPNHIDE\n"
            f"\tif (n->nlmsg_type == {msg_type} && vpnhide_should_hide_ifindex(tcm->tcm_ifindex))\n"
            "\t\treturn -ENODEV;\n#endif\n",
            marker="vpnhide_should_hide_ifindex(tcm->tcm_ifindex)")
    rel = "net/sched/cls_api.c"
    ensure_include(rel)
    text = read(rel)
    function = "tc_get_tfilter" if "tc_get_tfilter(" in text else "tc_ctl_tfilter"
    insert_in_function(rel, function, "\tt = nlmsg_data(n);",
        "\n#ifdef CONFIG_VPNHIDE\n"
        "\tif (n->nlmsg_type == RTM_GETTFILTER && vpnhide_should_hide_ifindex(t->tcm_ifindex))\n"
        "\t\treturn -ENODEV;\n#endif\n", before=False,
        marker="vpnhide_should_hide_ifindex(t->tcm_ifindex)")


def inject_stats_netconf() -> None:
    rel = "net/core/rtnetlink.c"
    ensure_include(rel)
    insert_in_function(rel, "rtnl_fill_statsinfo", "\tnlh = nlmsg_put(",
        "#ifdef CONFIG_VPNHIDE\n"
        "\tif (dev && vpnhide_should_hide_ifindex(dev->ifindex))\n"
        "\t\treturn (flags & NLM_F_MULTI) ? 0 : -ENODEV;\n"
        "#endif\n", marker="vpnhide_should_hide_ifindex(dev->ifindex)")
    for rel, function, ipv6 in (("net/ipv4/devinet.c", "inet_netconf_fill_devconf", "false"),
                                 ("net/ipv6/addrconf.c", "inet6_netconf_fill_devconf", "true")):
        ensure_include(rel)
        insert_in_function(rel, function, "\tnlh = nlmsg_put(",
            "#ifdef CONFIG_VPNHIDE\n"
            "\tif (ifindex > 0 && vpnhide_should_hide_ifindex(ifindex))\n"
            f"\t\treturn (flags & NLM_F_MULTI) ? 0 : vpnhide_netconf_missing_error({ipv6});\n"
            "#endif\n", marker="vpnhide_should_hide_ifindex(ifindex)")


def inject_strict_address_dumps(*, optional: bool = False) -> None:
    # The per-device dump callback runs after the request was validated but
    # before the index is resolved; preserving native parsing is important.
    for rel, function in (("net/ipv4/devinet.c", "inet_dump_ifaddr"),
                          ("net/ipv6/addrconf.c", "inet6_dump_addr")):
        ensure_include(rel)
        if function == "inet_dump_ifaddr":
            text = read(rel)
            start, end = function_span(text, function)
            if "\t\tif (fillargs.ifindex) {" not in text[start:end]:
                if "inet_dump_addr(" in text:
                    function = "inet_dump_addr"
                elif optional:
                    continue
                else:
                    fail(f"{rel}:{function}: missing strict dump support")
        import re
        text = read(rel)
        start, end = function_span(text, function)
        body = text[start:end]
        anchor = "\t\tif (fillargs.ifindex) {"
        if "vpnhide_should_hide_ifindex(fillargs.ifindex)" in body:
            continue
        if body.count(anchor) != 1:
            if optional and anchor not in body:
                continue
            fail(f"{rel}:{function}: missing strict ifindex anchor")
        checks = re.findall(r"if \(err < 0\)\s*goto (done|put_tgt_net);", body[:body.index(anchor)])
        if not checks:
            fail(f"{rel}:{function}: missing validated error exit")
        exit_label = checks[-1]
        insert_in_function(
            rel, function, anchor,
            "#ifdef CONFIG_VPNHIDE\n"
            "\t\tif (vpnhide_should_hide_ifindex(fillargs.ifindex)) {\n"
            f"\t\t\terr = -ENODEV;\n\t\t\tgoto {exit_label};\n\t\t}}\n"
            "#endif\n", marker="vpnhide_should_hide_ifindex(fillargs.ifindex)",
        )


def inject_ip_interface_options() -> None:
    rel = "net/ipv4/ip_sockglue.c"
    ensure_include(rel)
    insert_in_function(rel, "do_ip_setsockopt",
        "\t\tifindex = (__force int)ntohl((__force __be32)val);",
        "\n#ifdef CONFIG_VPNHIDE\n"
        "\t\tif (vpnhide_should_hide_sock_ifindex(ifindex)) {\n"
        "\t\t\terr = -EADDRNOTAVAIL;\n\t\t\tbreak;\n\t\t}\n#endif\n",
        before=False, marker="vpnhide_should_hide_sock_ifindex(ifindex)")
    insert_in_function(rel, "do_ip_setsockopt", "\t\tif (!mreq.imr_ifindex) {",
        "#ifdef CONFIG_VPNHIDE\n"
        "\t\tif (vpnhide_should_hide_sock_ifindex(mreq.imr_ifindex)) {\n"
        "\t\t\terr = -EADDRNOTAVAIL;\n\t\t\tbreak;\n\t\t}\n#endif\n",
        marker="vpnhide_should_hide_sock_ifindex(mreq.imr_ifindex)")
    rel = "net/ipv6/ipv6_sockglue.c"
    ensure_include(rel)
    insert_in_function(rel, "do_ipv6_setsockopt",
        "\t\tretv = ip6_datagram_send_ctl(",
        "#ifdef CONFIG_VPNHIDE\n"
        "\t\tif (vpnhide_pktoptions_hidden(opt + 1, optlen)) {\n"
        "\t\t\tretv = -ENODEV;\n\t\t\tgoto done;\n\t\t}\n#endif\n",
        marker="vpnhide_pktoptions_hidden(opt + 1, optlen)")
    text = read(rel)
    start, end = function_span(text, "do_ipv6_setsockopt")
    body = text[start:end]
    case = body.find("\tcase IPV6_UNICAST_IF:")
    if case < 0:
        fail(f"{rel}:do_ipv6_setsockopt: missing IPV6_UNICAST_IF")
    locked = "lock_sock(sk);" in body[:case]
    deny_unicast = "retv = -EADDRNOTAVAIL; break;" if locked else "return -EADDRNOTAVAIL;"
    deny_multicast = "retv = -ENODEV; break;" if locked else "return -ENODEV;"
    insert_in_function(rel, "do_ipv6_setsockopt",
        "\t\tifindex = (__force int)ntohl((__force __be32)val);",
        "\n#ifdef CONFIG_VPNHIDE\n"
        f"\t\tif (vpnhide_should_hide_sock_ifindex(ifindex)) {{ {deny_unicast} }}\n"
        "#endif\n", before=False, marker="vpnhide_should_hide_sock_ifindex(ifindex)")
    text = read(rel)
    start, end = function_span(text, "do_ipv6_setsockopt")
    body = text[start:end]
    marker = "vpnhide_should_hide_sock_ifindex(val)"
    if marker not in body:
        cstart = body.find("\tcase IPV6_MULTICAST_IF:")
        cend = body.find("\n\tcase ", cstart + 1)
        if cstart < 0 or cend < 0:
            fail(f"{rel}:do_ipv6_setsockopt: cannot locate multicast option")
        casebody = body[cstart:cend]
        anchor = "\t\tif (val) {"
        if casebody.count(anchor) != 1:
            fail(f"{rel}:do_ipv6_setsockopt: missing multicast check anchor")
        block = ("#ifdef CONFIG_VPNHIDE\n"
                 f"\t\tif (vpnhide_should_hide_sock_ifindex(val)) {{ {deny_multicast} }}\n"
                 "#endif\n")
        casebody = casebody.replace(anchor, block + anchor, 1)
        write(rel, text[:start] + body[:cstart] + casebody + body[cend:] + text[end:])


def inject_socket() -> None:
    rel = "net/socket.c"
    ensure_include(rel)
    script = Path(__file__).with_name("fix_socket_hooks.py")
    subprocess.run([sys.executable, str(script), str(ROOT / rel),
                    "--setsockopt", "--connect", "--bind-getname"], check=True)
    text = read(rel)
    required = (
        "vpnhide_getsockopt", "vpnhide_setsockopt", "vpnhide_connect(",
        "vpnhide_listen_post", "vpnhide_bind_pre", "vpnhide_bind_post",
        "vpnhide_getname(sock, (struct sockaddr *)&address, 0,",
        "vpnhide_getname(sock, (struct sockaddr *)&address, 1,",
    )
    missing = [marker for marker in required if marker not in text]
    if missing:
        fail(f"net/socket.c: socket injector missed {', '.join(missing)}")


def inject_cmsg() -> None:
    script = Path(__file__).with_name("fix_cmsg_hooks.py")
    subprocess.run([sys.executable, str(script), str(ROOT)], check=True)
    required = {
        "net/ipv4/ip_sockglue.c": "vpnhide_pktinfo4_post",
        "net/ipv6/datagram.c": "vpnhide_pktinfo6_post",
    }
    for relpath, marker in required.items():
        if marker not in read(relpath):
            fail(f"{relpath}: ancillary-data injector missed {marker}")


def main() -> int:
    global ROOT
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <kernel-common-dir>", file=sys.stderr)
        return 2
    ROOT = Path(sys.argv[1]).resolve()
    if not ROOT.is_dir():
        print(f"kernel directory not found: {ROOT}", file=sys.stderr)
        return 2
    try:
        inject_build_files()
        inject_bpf()
        inject_dev_ioctl()
        inject_filters()
        inject_address_paths()
        inject_socket_adjacent()
        inject_point_route()
        inject_point_route6()
        inject_point_index_queries()
        inject_fdb_dump()
        inject_ethtool_dump()
        inject_tc_point_queries()
        inject_stats_netconf()
        inject_strict_address_dumps()
        inject_ipv6_group_dumps()
        inject_ipv6_point_addr()
        inject_socket_bind_index()
        inject_ip_interface_options()
        inject_socket()
        inject_cmsg()
    except InjectError as exc:
        print(f"inject_modern.py: ERROR: {exc}", file=sys.stderr)
        return 1
    print("inject_modern.py: VPNHide hooks injected successfully")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
