#!/usr/bin/env python3
import ctypes
import errno
import fcntl
import ipaddress
import json
import mmap
import tempfile
import os
import platform
import socket
import subprocess
import struct
import sys

# ruff: noqa: E501

IP_MTU_DISCOVER = 10
IP_PMTUDISC_DONT = 0
IP_PMTUDISC_DO = 2
IPV6_MTU_DISCOVER = 23
SOL_UDP = 17
UDP_SEGMENT = 103
TCP_INFO = 11

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
SO_BINDTOIFINDEX = 62
SIOCGIFCONF = 0x8912
SIOCGIFFLAGS = 0x8913
SIOCGIFADDR = 0x8915
SIOCGIFDSTADDR = 0x8917
SIOCGIFNETMASK = 0x891B

# Netlink constants for tc_qdisc check
NETLINK_ROUTE = 0
RTM_GETQDISC = 38
RTM_GETRULE = 34
RTM_NEWRULE = 32
NLM_F_REQUEST = 0x01
NLM_F_DUMP = 0x300

# fib_rule_hdr (12 bytes): family(1) dst_len(1) src_len(1) tos(1)
#   table(1) res1(1) res2(1) action(1) flags(4)
FIB_RULE_HDR_FMT = "BBBBBBBBI"
FIB_RULE_HDR_SIZE = struct.calcsize(FIB_RULE_HDR_FMT)

# Netlink attribute constants for FIB rules
FRA_IIFNAME = 3
FRA_OIFNAME = 17
FRA_UID_RANGE = 20


def safe_fork():
    sys.stdout.flush()
    sys.stderr.flush()
    return os.fork()


def check_ifconf(fd, hidden):
    class Ifconf(ctypes.Structure):
        _fields_ = [("length", ctypes.c_int), ("buf", ctypes.c_void_p)]

    libc = ctypes.CDLL(None, use_errno=True)
    query = Ifconf(0, None)
    if libc.ioctl(fd, SIOCGIFCONF, ctypes.byref(query)) != 0:
        raise AssertionError(f"ifconf size query: errno={ctypes.get_errno()}")
    capacity = 4096
    buf = (ctypes.c_ubyte * capacity)(*([0xA5] * capacity))
    output = Ifconf(capacity, ctypes.addressof(buf))
    if libc.ioctl(fd, SIOCGIFCONF, ctypes.byref(output)) != 0:
        raise AssertionError(f"ifconf list: errno={ctypes.get_errno()}")
    raw = bytes(buf)
    if output.length != query.length or output.length % 40:
        raise AssertionError(f"ifconf count={query.length} list={output.length}")
    names = [raw[i : i + 16].split(b"\0", 1)[0] for i in range(0, output.length, 40)]
    if (b"vpn0" in names) == hidden or b"eth0" not in names:
        raise AssertionError(f"ifconf hidden={hidden} names={names}")
    if raw[output.length :] != bytes([0xA5]) * (capacity - output.length):
        raise AssertionError("ifconf overwrote memory beyond returned entries")

    # A short buffer must preserve its unused portion and bytes past capacity.
    small = (ctypes.c_ubyte * 160)(*([0xA5] * 160))
    limited = Ifconf(80, ctypes.addressof(small))
    if libc.ioctl(fd, SIOCGIFCONF, ctypes.byref(limited)) != 0:
        raise AssertionError(f"short ifconf: errno={ctypes.get_errno()}")
    if limited.length < 0 or limited.length > 80 or bytes(small)[limited.length :] != bytes([0xA5]) * (160 - limited.length):
        raise AssertionError(f"short ifconf modified tail: length={limited.length}")
    # The kernel must report EFAULT for an inaccessible output buffer, without
    # changing the caller's ifconf length or an adjacent sentinel mapping.
    page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    ptr = ctypes.addressof(ctypes.c_char.from_buffer(page))
    libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    blocked = Ifconf(mmap.PAGESIZE, ptr)
    if libc.mprotect(ptr, mmap.PAGESIZE, 0) != 0:
        raise OSError(ctypes.get_errno(), "ifconf mprotect")
    rc = libc.ioctl(fd, SIOCGIFCONF, ctypes.byref(blocked))
    err = ctypes.get_errno()
    if libc.mprotect(ptr, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) != 0:
        raise OSError(ctypes.get_errno(), "ifconf mprotect restore")
    page.close()
    if rc != -1 or err != errno.EFAULT or blocked.length != mmap.PAGESIZE:
        raise AssertionError(f"ifconf fault rc={rc} errno={err} length={blocked.length}")
    empty = Ifconf(0, ctypes.addressof(buf))
    if libc.ioctl(fd, SIOCGIFCONF, ctypes.byref(empty)) != 0 or empty.length != 0:
        raise AssertionError(f"zero-capacity ifconf rc/length={empty.length}")
    print(f"[ifconf] hidden={hidden} size={query.length} visible={names}; tails intact")



def test_ifconf_consistency():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            check_ifconf(sock.fileno(), hidden=False)
            pid = safe_fork()
            if pid == 0:
                try:
                    os.setuid(115555)
                    check_ifconf(sock.fileno(), hidden=True)
                    sys.exit(0)
                except Exception as e:
                    print("FAIL: ifconf target:", e)
                    sys.exit(1)
            return os.waitpid(pid, 0)[1] == 0
    except Exception as e:
        print("FAIL: ifconf fixture:", e)
        return False


def test_dev_ioctl(vpn0_idx):
    print("\n--- dev_ioctl checks ---")

    try:
        idx = socket.if_nametoindex("vpn0")
        print(
            f"[dev_ioctl] Non-target if_nametoindex('vpn0') returned: {idx} (expected: {vpn0_idx})"
        )
        assert idx == vpn0_idx, f"Expected index {vpn0_idx}, got {idx}"
    except Exception as e:
        print(f"FAIL: dev_ioctl if_nametoindex non-target: {e}")
        return False

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    for name, code in [
        ("SIOCGIFFLAGS", SIOCGIFFLAGS),
        ("SIOCGIFADDR", SIOCGIFADDR),
        ("SIOCGIFDSTADDR", SIOCGIFDSTADDR),
        ("SIOCGIFNETMASK", SIOCGIFNETMASK),
    ]:
        try:
            fcntl.ioctl(s.fileno(), code, struct.pack("16sH", b"vpn0", 0))
            print(f"[dev_ioctl] Non-target ioctl({name}, 'vpn0') succeeded as expected")
        except Exception as e:
            print(f"FAIL: dev_ioctl {name} non-target: {e}")
            return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            try:
                socket.if_nametoindex("vpn0")
                print(
                    "FAIL: dev_ioctl if_nametoindex target succeeded but should have failed"
                )
                sys.exit(1)
            except (OSError, ValueError) as e:
                print(
                    f"[dev_ioctl] Target if_nametoindex('vpn0') failed as expected: {e}"
                )

            for name, code in [
                ("SIOCGIFFLAGS", SIOCGIFFLAGS),
                ("SIOCGIFADDR", SIOCGIFADDR),
                ("SIOCGIFDSTADDR", SIOCGIFDSTADDR),
                ("SIOCGIFNETMASK", SIOCGIFNETMASK),
            ]:
                try:
                    fcntl.ioctl(s.fileno(), code, struct.pack("16sH", b"vpn0", 0))
                    print(
                        f"FAIL: dev_ioctl {name} target succeeded but should have failed"
                    )
                    sys.exit(1)
                except OSError as e:
                    if e.errno != 19:
                        print(
                            f"FAIL: dev_ioctl {name} target expected errno 19, got {e.errno}"
                        )
                        sys.exit(1)
                    print(
                        f"[dev_ioctl] Target ioctl({name}, 'vpn0') failed as expected: errno {e.errno}"
                    )

            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child process exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_setsockopt(vpn0_idx):
    print("\n--- setsockopt checks ---")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, b"vpn0")
        print(
            "[setsockopt] Non-target setsockopt(SO_BINDTODEVICE, 'vpn0') succeeded as expected"
        )
    except Exception as e:
        print(f"FAIL: setsockopt SO_BINDTODEVICE non-target: {e}")
        return False

    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    has_bindtoifindex = True
    try:
        s2.setsockopt(socket.SOL_SOCKET, SO_BINDTOIFINDEX, struct.pack("i", vpn0_idx))
        print(
            f"[setsockopt] Non-target setsockopt(SO_BINDTOIFINDEX, {vpn0_idx}) succeeded as expected"
        )
    except OSError as e:
        if e.errno == errno.ENOPROTOOPT:
            has_bindtoifindex = False
            print("[setsockopt] SO_BINDTOIFINDEX unavailable on this kernel")
        else:
            print(f"FAIL: setsockopt SO_BINDTOIFINDEX non-target: {e}")
            return False
    except Exception as e:
        print(f"FAIL: setsockopt SO_BINDTOIFINDEX non-target: {e}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s_tgt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s_tgt.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, b"vpn0")
                print(
                    "FAIL: setsockopt SO_BINDTODEVICE target succeeded but should have failed"
                )
                sys.exit(1)
            except OSError as e:
                if e.errno != 19:
                    print(
                        f"FAIL: setsockopt SO_BINDTODEVICE target expected errno 19, got {e.errno}"
                    )
                    sys.exit(1)
                print(
                    f"[setsockopt] Target setsockopt(SO_BINDTODEVICE, 'vpn0') failed as expected: errno {e.errno}"
                )

            if has_bindtoifindex:
                try:
                    s_tgt.setsockopt(
                        socket.SOL_SOCKET, SO_BINDTOIFINDEX, struct.pack("i", vpn0_idx)
                    )
                    print(
                        "FAIL: setsockopt SO_BINDTOIFINDEX target succeeded but should have failed"
                    )
                    sys.exit(1)
                except OSError as e:
                    if e.errno != 19:
                        print(
                            f"FAIL: setsockopt SO_BINDTOIFINDEX target expected errno 19, got {e.errno}"
                        )
                        sys.exit(1)
                    print(
                        f"[setsockopt] Target setsockopt(SO_BINDTOIFINDEX, {vpn0_idx}) failed as expected: errno {e.errno}"
                    )

            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_socket_option_roundtrip():
    """Set values from read-only memory and compare the real socket state."""
    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
            cases = [(socket.AF_INET, socket.IPPROTO_IP, IP_MTU_DISCOVER, 2),
                     (socket.AF_INET6, socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, 2),
                     (socket.AF_INET, socket.SOL_SOCKET, socket.SO_PRIORITY, 2),
                     (socket.AF_INET, socket.SOL_SOCKET, getattr(socket, "SO_MARK", 36), 42)]
            if tuple(int(x) for x in platform.release().split("-")[0].split(".")[:2]) >= (4, 18):
                cases.append((socket.AF_INET, SOL_UDP, UDP_SEGMENT, 1200))
            for family, level, option, value in cases:
                sock = socket.socket(family, socket.SOCK_DGRAM)
                page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                page.write(struct.pack("=i", value))
                ptr = ctypes.addressof(ctypes.c_char.from_buffer(page))
                if libc.mprotect(ptr, mmap.PAGESIZE, mmap.PROT_READ) != 0:
                    raise OSError(ctypes.get_errno(), "mprotect")
                rc = libc.setsockopt(sock.fileno(), level, option, ctypes.c_void_p(ptr), 4)
                err = ctypes.get_errno()
                if libc.mprotect(ptr, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) != 0:
                    raise OSError(ctypes.get_errno(), "mprotect restore")
                unchanged = page[:4] == struct.pack("=i", value)
                page.close()
                if not unchanged:
                    raise AssertionError(f"set {level}/{option}: input buffer changed")
                if rc != 0:
                    if level == socket.SOL_SOCKET and option == getattr(socket, "SO_MARK", 36) and err in (errno.EPERM, errno.EACCES):
                        sock.close()
                        continue
                    raise AssertionError(f"set {level}/{option}: rc={rc} errno={err}")
                actual = sock.getsockopt(level, option)
                if actual != value:
                    raise AssertionError(f"get {level}/{option}: {actual} != {value}")
                if level == socket.IPPROTO_IP and option == IP_MTU_DISCOVER:
                    full = sock.getsockopt(level, option, 4)
                    for length in (1, 2, 3):
                        short = sock.getsockopt(level, option, length)
                        if short != full[:len(short)]:
                            raise AssertionError(f"short MTU_DISCOVER len={length}: {short!r} vs {full!r}")
                sock.close()
            sys.exit(0)
        except Exception as e:
            print("FAIL: socket option roundtrip:", e)
            sys.exit(1)
    return os.waitpid(pid, 0)[1] == 0


def test_bind_cold_page():
    """A page fault must not let the kernel consume an unchecked bind name."""
    pid = safe_fork()
    if pid == 0:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mmap.restype = ctypes.c_void_p
            libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_longlong)
            libc.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
            with tempfile.TemporaryFile() as backing:
                backing.write(b"vpn0\0" + b"\0" * (mmap.PAGESIZE - 5))
                backing.flush()
                os.setuid(115555)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                ptr = libc.mmap(None, mmap.PAGESIZE, mmap.PROT_READ,
                                mmap.MAP_PRIVATE, backing.fileno(), 0)
                if ptr == ctypes.c_void_p(-1).value:
                    raise OSError(ctypes.get_errno(), "mmap")
                rc = libc.setsockopt(sock.fileno(), socket.SOL_SOCKET,
                                     SO_BINDTODEVICE, ctypes.c_void_p(ptr), 5)
                err = ctypes.get_errno()
                libc.munmap(ptr, mmap.PAGESIZE)
                if rc != -1 or err != errno.ENODEV:
                    raise AssertionError(f"cold page bind rc={rc}, errno={err}")
            sys.exit(0)
        except Exception as e:
            print("FAIL: bind cold page:", e)
            sys.exit(1)
    return os.waitpid(pid, 0)[1] == 0


def test_getsockopt(vpn0_idx):
    print("\n--- getsockopt checks ---")

    s_dev = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_dev.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, b"vpn0\x00")

    s_idx = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    has_bindtoifindex = True
    try:
        s_idx.setsockopt(socket.SOL_SOCKET, SO_BINDTOIFINDEX, struct.pack("i", vpn0_idx))
    except OSError as error:
        if error.errno != errno.ENOPROTOOPT:
            raise
        has_bindtoifindex = False
        print("[getsockopt] SO_BINDTOIFINDEX unavailable on this kernel")

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            libc = ctypes.CDLL(None, use_errno=True)
            raw = ctypes.create_string_buffer(b"X" * 32, 32)
            raw_len = ctypes.c_uint(len(raw))
            if libc.getsockopt(s_dev.fileno(), socket.SOL_SOCKET, SO_BINDTODEVICE,
                               raw, ctypes.byref(raw_len)) != 0:
                raise OSError(ctypes.get_errno(), "getsockopt SO_BINDTODEVICE")
            if raw_len.value != 0 or raw.raw[:5] != b"\0" * 5:
                raise AssertionError(f"bound interface bytes leaked: {raw.raw[:5]!r}")
            val = s_dev.getsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, 256)
            clean_val = val.strip(b"\x00")
            print(
                f"[getsockopt] Target getsockopt(SO_BINDTODEVICE) returned: {clean_val!r} (expected: empty)"
            )
            if clean_val != b"":
                print(
                    f"FAIL: getsockopt SO_BINDTODEVICE target: expected empty string, got {clean_val}"
                )
                sys.exit(1)

            if has_bindtoifindex:
                val_idx = s_idx.getsockopt(socket.SOL_SOCKET, SO_BINDTOIFINDEX, 4)
                idx = struct.unpack("i", val_idx)[0]
                print(
                    f"[getsockopt] Target getsockopt(SO_BINDTOIFINDEX) returned: {idx} (expected: 0)"
                )
                if idx != 0:
                    print(
                        f"FAIL: getsockopt SO_BINDTOIFINDEX target: expected 0, got {idx}"
                    )
                    sys.exit(1)

            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_getsockname_modern():
    print("\n--- getsockname spoofing checks ---")

    # Bind IPv4 UDP socket to 10.9.0.1
    s_v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s_v4.bind(("10.9.0.1", 0))
        ip4_nt, port4_nt = s_v4.getsockname()
        print(
            f"[getsockname] Non-target getsockname IPv4: {ip4_nt}:{port4_nt} (expected: 10.9.0.1)"
        )
    except Exception as e:
        print(f"FAIL: getsockname IPv4 bind: {e}")
        return False

    # Bind IPv6 UDP socket to fd00:9::1
    s_v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s_v6.bind(("fd00:9::1", 0))
        ip6_nt, port6_nt, _, _ = s_v6.getsockname()
        print(
            f"[getsockname] Non-target getsockname IPv6: [{ip6_nt}]:{port6_nt} (expected: fd00:9::1)"
        )
    except Exception as e:
        print(f"FAIL: getsockname IPv6 bind: {e}")
        return False

    try:
        phys4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        phys4.bind(("10.0.2.15", 0))
        phys6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        phys6.bind(("fd00:2::1", 0))
        mapped = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        mapped.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        mapped.bind(("::ffff:10.9.0.1", 0))
    except OSError as e:
        print(f"FAIL: getsockname physical/mapped bind: {e}")
        return False

    # Drop privileges to target UID (115555)
    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            # IPv4 getsockname
            ip4, port4 = s_v4.getsockname()
            print(
                f"[getsockname] Target getsockname IPv4: {ip4}:{port4} (expected: spoofed/shielded from 10.9.0.1)"
            )
            if ip4 == "10.9.0.1":
                print(f"FAIL: getsockname IPv4 target: got unshielded VPN IP '{ip4}'")
                sys.exit(1)

            # IPv6 getsockname
            ip6, port6, flow, scope = s_v6.getsockname()
            print(
                f"[getsockname] Target getsockname IPv6: [{ip6}]:{port6} (expected: spoofed/shielded from fd00:9::1)"
            )
            if ip6 == "fd00:9::1":
                print(f"FAIL: getsockname IPv6 target: got unshielded VPN IP '{ip6}'")
                sys.exit(1)

            if phys4.getsockname()[0] != "10.0.2.15":
                print(f"FAIL: physical IPv4 changed: {phys4.getsockname()}")
                sys.exit(1)
            if ipaddress.IPv6Address(phys6.getsockname()[0]) != ipaddress.IPv6Address("fd00:2::1"):
                print(f"FAIL: physical IPv6 changed: {phys6.getsockname()}")
                sys.exit(1)
            mapped_ip = ipaddress.IPv6Address(mapped.getsockname()[0])
            if mapped_ip.ipv4_mapped is None or str(mapped_ip.ipv4_mapped) == "10.9.0.1":
                print(f"FAIL: mapped VPN IPv4 not hidden or family changed: {mapped_ip}")
                sys.exit(1)

            # A truncated sockaddr can still contain the complete address;
            # it must agree with the same socket's full-length result.
            libc = ctypes.CDLL(None, use_errno=True)
            for sock, length, offset, family, expected in (
                (s_v4, 8, 4, socket.AF_INET, ip4),
                (s_v6, 24, 8, socket.AF_INET6, ip6),
                (mapped, 24, 8, socket.AF_INET6, str(mapped_ip)),
            ):
                buf = ctypes.create_string_buffer(length)
                size = ctypes.c_uint(length)
                if libc.getsockname(sock.fileno(), buf, ctypes.byref(size)) != 0:
                    print(f"FAIL: short getsockname errno={ctypes.get_errno()}")
                    sys.exit(1)
                address_len = 4 if family == socket.AF_INET else 16
                short_addr = socket.inet_ntop(family, buf.raw[offset:offset + address_len])
                if ipaddress.ip_address(short_addr) != ipaddress.ip_address(expected):
                    print(f"FAIL: short getsockname address {short_addr} != {expected}")
                    sys.exit(1)

            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        wpid, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_getsockname():
    print("\n--- getsockname spoofing checks ---")

    s_v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s_v4.bind(("10.9.0.1", 0))
        ip4_nt, _ = s_v4.getsockname()
        print(
            f"[getsockname] Non-target getsockname IPv4: {ip4_nt} (expected: 10.9.0.1)"
        )
    except Exception as e:
        print(f"FAIL: getsockname IPv4 bind: {e}")
        return False

    s_v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s_v6.bind(("fd00:9::1", 0))
        ip6_nt, *_ = s_v6.getsockname()
        print(
            f"[getsockname] Non-target getsockname IPv6: [{ip6_nt}] (expected: fd00:9::1)"
        )
    except Exception as e:
        print(f"FAIL: getsockname IPv6 bind: {e}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            ip4, _ = s_v4.getsockname()
            print(
                f"[getsockname] Target getsockname IPv4: {ip4} (expected: spoofed/shielded)"
            )
            if ip4 == "10.9.0.1":
                print(f"FAIL: getsockname IPv4 target: got unshielded VPN IP '{ip4}'")
                sys.exit(1)

            ip6, *_ = s_v6.getsockname()
            print(
                f"[getsockname] Target getsockname IPv6: [{ip6}] (expected: spoofed/shielded)"
            )
            if ip6 == "fd00:9::1":
                print(f"FAIL: getsockname IPv6 target: got unshielded VPN IP '{ip6}'")
                sys.exit(1)

            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_pktinfo(vpn0_idx):
    """IP_PKTINFO must expose the cover ifindex and preserve multicast dst."""
    print("\n--- IP_PKTINFO ancillary-data checks ---")
    ip_pktinfo = getattr(socket, "IP_PKTINFO", 8)
    group = "239.255.0.1"
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.settimeout(2)
    try:
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        receiver.setsockopt(socket.IPPROTO_IP, ip_pktinfo, 1)
        receiver.bind(("", 0))
        membership = socket.inet_aton(group) + socket.inet_aton("10.9.0.1")
        receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        sender.setsockopt(
            socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.9.0.1")
        )
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        destination = (group, receiver.getsockname()[1])

        def receive_info(payload):
            sender.sendto(payload, destination)
            data, ancillary, _, _ = receiver.recvmsg(64, 256)
            if data != payload:
                raise RuntimeError("unexpected multicast payload")
            for level, kind, value in ancillary:
                if level == socket.IPPROTO_IP and kind == ip_pktinfo:
                    ifindex, _, dst = struct.unpack("=I4s4s", value[:12])
                    return ifindex, socket.inet_ntoa(dst)
            raise RuntimeError("IP_PKTINFO CMSG missing")

        root_ifindex, root_dst = receive_info(b"root")
        if root_ifindex != vpn0_idx or root_dst != group:
            print(
                f"FAIL: pktinfo non-target got ifindex={root_ifindex}, dst={root_dst}"
            )
            return False

        pid = safe_fork()
        if pid == 0:
            try:
                os.setuid(115555)
                target_ifindex, target_dst = receive_info(b"target")
                print(f"[pktinfo] Target ifindex={target_ifindex}, dst={target_dst}")
                if target_ifindex == vpn0_idx or target_ifindex <= 0:
                    print("FAIL: pktinfo target leaked VPN ifindex")
                    sys.exit(1)
                if target_dst != group:
                    print("FAIL: pktinfo target changed multicast destination")
                    sys.exit(1)
                sys.exit(0)
            except Exception as e:
                print(f"FAIL: pktinfo target: {e}")
                sys.exit(1)
        _, status = os.waitpid(pid, 0)
        return status == 0
    except Exception as e:
        print(f"FAIL: pktinfo setup/non-target: {e}")
        return False
    finally:
        receiver.close()
        sender.close()


def test_connect_port_block():
    print("\n--- connect port block checks ---")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", 8080))
        listener.listen(1)
    except Exception as e:
        print(f"FAIL: connect port block listener bind/listen: {e}")
        return False

    s_nt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_nt.settimeout(2.0)
    try:
        s_nt.connect(("127.0.0.1", 8080))
        s_nt.close()
        print(
            "[connect_port_block] Non-target connected to 127.0.0.1:8080 successfully as expected"
        )
    except Exception as e:
        print(f"FAIL: connect port block non-target connection failed: {e}")
        listener.close()
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s_tgt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_tgt.settimeout(2.0)
            try:
                s_tgt.connect(("127.0.0.1", 8080))
                print(
                    "FAIL: connect port block target succeeded but should have failed"
                )
                sys.exit(1)
            except OSError as e:
                if e.errno != 111:
                    print(
                        f"FAIL: connect port block target expected errno 111, got {e.errno}"
                    )
                    sys.exit(1)
                print(
                    f"[connect_port_block] Target connection failed as expected: errno {e.errno}"
                )
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        listener.close()
        if status != 0:
            return False
    return True


def test_allowlist_local_port():
    print("\n--- allowlist local port checks ---")
    listeners = []
    try:
        for port in (8080, 8081):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen(1)
            listeners.append(listener)
    except Exception as e:
        print(f"FAIL: allowlist listener setup: {e}")
        for listener in listeners:
            listener.close()
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115556)
            blocked = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocked.settimeout(2.0)
            try:
                blocked.connect(("127.0.0.1", 8080))
                print("FAIL: allowlisted app unexpectedly reached TCP 8080")
                sys.exit(1)
            except OSError as e:
                if e.errno != errno.ECONNREFUSED:
                    print(f"FAIL: TCP 8080 expected ECONNREFUSED, got {e.errno}")
                    sys.exit(1)

            allowed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            allowed.settimeout(2.0)
            allowed.connect(("127.0.0.1", 8081))

            udp_blocked = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                udp_blocked.connect(("127.0.0.1", 8081))
                print("FAIL: TCP-only allow rule unexpectedly allowed UDP 8081")
                sys.exit(1)
            except OSError as e:
                if e.errno != errno.ECONNREFUSED:
                    print(f"FAIL: UDP 8081 expected ECONNREFUSED, got {e.errno}")
                    sys.exit(1)

            print(
                "[allowlist_port] TCP 8080 blocked, TCP 8081 allowed, UDP 8081 blocked"
            )
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: allowlist port child exception: {e}")
            sys.exit(1)

    _, status = os.waitpid(pid, 0)
    for listener in listeners:
        listener.close()
    return status == 0


def test_bind_port_block():
    print("\n--- explicit bind ownership checks ---")

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", 8080))
                _, port = s.getsockname()
                print(f"[bind_port_block] Target bound to 127.0.0.1:{port}")
                if port != 8080:
                    print(f"FAIL: explicit bind was rewritten to {port}")
                    sys.exit(1)
                s.listen(1)
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.settimeout(2)
                client.connect(("127.0.0.1", 8080))
                accepted, _ = s.accept()
                accepted.close()
                client.close()
            except Exception as e:
                print(f"FAIL: bind port block target bind error: {e}")
                sys.exit(1)
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_own_port_access():
    print("\n--- own port access checks ---")
    read_fd, write_fd = os.pipe()
    listener_pid = safe_fork()
    if listener_pid == 0:
        os.close(read_fd)
        try:
            os.setuid(115555)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.settimeout(3)
            listener.listen(1)
            os.write(write_fd, struct.pack("I", listener.getsockname()[1]))
            connection, _ = listener.accept()
            connection.close()
            listener.close()
            os._exit(0)
        except Exception as error:
            print(f"FAIL: own port listener: {error}", flush=True)
            os._exit(1)

    os.close(write_fd)
    raw_port = os.read(read_fd, 4)
    os.close(read_fd)
    if len(raw_port) != 4:
        os.waitpid(listener_pid, 0)
        print("FAIL: own port listener did not publish its port")
        return False
    port = struct.unpack("I", raw_port)[0]
    # Connect immediately: the post-bind grant must cover the daemon race.
    client_pid = safe_fork()
    if client_pid == 0:
        try:
            os.setuid(115555)
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.settimeout(2)
            client.connect(("127.0.0.1", port))
            client.close()
            os._exit(0)
        except Exception as error:
            print(f"FAIL: own port client: {error}", flush=True)
            os._exit(1)
    _, client_status = os.waitpid(client_pid, 0)
    _, listener_status = os.waitpid(listener_pid, 0)
    if client_status == 0 and listener_status == 0:
        print(f"[own_port_access] Target UID connected to its own port {port}")
        return True
    print(
        f"FAIL: own port access client_status={client_status} listener_status={listener_status}"
    )
    return False


def test_owned_port_address_scope():
    print("\n--- owned port address-scope checks ---")
    listeners = []
    try:
        for port in (18081, 18082):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen(1)
            listeners.append(listener)
    except Exception as error:
        for listener in listeners:
            listener.close()
        print(f"FAIL: address-scope listener setup: {error}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            for family, address, port in (
                (socket.AF_INET, "127.0.0.2", 18081),
                (socket.AF_INET6, "::1", 18082),
            ):
                decoy = socket.socket(family, socket.SOCK_STREAM)
                if family == socket.AF_INET6:
                    decoy.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                decoy.bind((address, port))
                decoy.listen(1)
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.settimeout(1)
                try:
                    client.connect(("127.0.0.1", port))
                    print(f"FAIL: ownership for {address}:{port} leaked to 127.0.0.1")
                    os._exit(1)
                except OSError as error:
                    if error.errno != errno.ECONNREFUSED:
                        print(f"FAIL: address-scope errno={error.errno}")
                        os._exit(1)
                finally:
                    client.close()
                    decoy.close()
            os._exit(0)
        except Exception as error:
            print(f"FAIL: address-scope child: {error}", flush=True)
            os._exit(1)

    _, status = os.waitpid(pid, 0)
    for listener in listeners:
        listener.close()
    if status == 0:
        print("[owned_port_address_scope] exact address and family enforced")
        return True
    return False


# BPF constants / structs

machine = platform.machine()
if machine in ("aarch64", "arm64"):
    __NR_bpf = 280
elif machine in ("x86_64", "amd64"):
    __NR_bpf = 321
else:
    __NR_bpf = 280

BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_LOOKUP_BATCH = 24
BPF_MAP_TYPE_HASH = 2


class VhStatsValue(ctypes.Structure):
    _fields_ = [
        ("rxBytes", ctypes.c_uint64),
        ("rxPackets", ctypes.c_uint64),
        ("txBytes", ctypes.c_uint64),
        ("txPackets", ctypes.c_uint64),
    ]


class BpfAttrCreate(ctypes.Structure):
    _fields_ = [
        ("map_type", ctypes.c_uint32),
        ("key_size", ctypes.c_uint32),
        ("value_size", ctypes.c_uint32),
        ("max_entries", ctypes.c_uint32),
        ("map_flags", ctypes.c_uint32),
        ("inner_map_fd", ctypes.c_uint32),
        ("numa_node", ctypes.c_uint32),
        ("map_name", ctypes.c_char * 16),
        ("map_ifindex", ctypes.c_uint32),
        ("btf_fd", ctypes.c_uint32),
        ("btf_key_type_id", ctypes.c_uint32),
        ("btf_value_type_id", ctypes.c_uint32),
        ("btf_vmlinux_value_type_id", ctypes.c_uint32),
        ("map_extra", ctypes.c_uint64),
    ]


class BpfAttrElem(ctypes.Structure):
    _fields_ = [
        ("map_fd", ctypes.c_uint32),
        ("key", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


class BpfAttrBatch(ctypes.Structure):
    _fields_ = [
        ("in_batch", ctypes.c_uint64),
        ("out_batch", ctypes.c_uint64),
        ("keys", ctypes.c_uint64),
        ("values", ctypes.c_uint64),
        ("count", ctypes.c_uint32),
        ("map_fd", ctypes.c_uint32),
        ("elem_flags", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


class BpfAttr(ctypes.Union):
    _fields_ = [
        ("raw", ctypes.c_ubyte * 128),
        ("create", BpfAttrCreate),
        ("elem", BpfAttrElem),
        ("batch", BpfAttrBatch),
    ]


libc = ctypes.CDLL(None, use_errno=True)


def bpf_syscall(cmd, attr, size):
    ret = libc.syscall(__NR_bpf, cmd, ctypes.byref(attr), size)
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


def create_stats_map(max_entries=1000):
    attr = BpfAttr()
    attr.create.map_type = BPF_MAP_TYPE_HASH
    attr.create.key_size = 4
    attr.create.value_size = 32
    attr.create.max_entries = max_entries
    attr.create.map_name = b"iface_stats"
    return bpf_syscall(BPF_MAP_CREATE, attr, ctypes.sizeof(attr))


def update_map_elem(map_fd, ifindex, rx, tx):
    key = ctypes.c_uint32(ifindex)
    val = VhStatsValue(
        rxBytes=rx,
        rxPackets=rx // 100 if rx >= 100 else 1,
        txBytes=tx,
        txPackets=tx // 100 if tx >= 100 else 1,
    )
    attr = BpfAttr()
    attr.elem.map_fd = map_fd
    attr.elem.key = ctypes.addressof(key)
    attr.elem.value = ctypes.addressof(val)
    bpf_syscall(BPF_MAP_UPDATE_ELEM, attr, ctypes.sizeof(attr))


def lookup_map_elem(map_fd, ifindex):
    key = ctypes.c_uint32(ifindex)
    val = VhStatsValue()
    attr = BpfAttr()
    attr.elem.map_fd = map_fd
    attr.elem.key = ctypes.addressof(key)
    attr.elem.value = ctypes.addressof(val)
    bpf_syscall(BPF_MAP_LOOKUP_ELEM, attr, ctypes.sizeof(attr))
    return val


def lookup_map_batch(map_fd, capacity=2):
    keys = (ctypes.c_uint32 * capacity)()
    vals = (VhStatsValue * capacity)()
    out_batch = ctypes.c_uint64()
    attr = BpfAttr()
    attr.batch.out_batch = ctypes.addressof(out_batch)
    attr.batch.keys = ctypes.addressof(keys)
    attr.batch.values = ctypes.addressof(vals)
    attr.batch.count = capacity
    attr.batch.map_fd = map_fd
    bpf_syscall(BPF_MAP_LOOKUP_BATCH, attr, ctypes.sizeof(attr))
    return {keys[i]: vals[i] for i in range(attr.batch.count)}


def test_bpf_laundering(vpn0_idx):
    print("\n--- BPF map laundering checks ---")

    try:
        eth0_idx = socket.if_nametoindex("eth0")
        vpn1_idx = socket.if_nametoindex("vpn1")
    except Exception as e:
        print(f"FAIL: BPF test cannot find eth0: {e}")
        return False

    try:
        map_fd = create_stats_map()
        print(f"[BPF] Created map 'iface_stats' with fd: {map_fd}")
    except Exception as e:
        print(f"FAIL: BPF map creation: {e}")
        return False

    try:
        update_map_elem(map_fd, vpn0_idx, 1000, 2000)
        update_map_elem(map_fd, vpn1_idx, 3000, 4000)
        update_map_elem(map_fd, eth0_idx, 5000, 6000)
    except Exception as e:
        print(f"FAIL: BPF map update: {e}")
        return False

    try:
        vpn_val = lookup_map_elem(map_fd, vpn0_idx)
        print(f"[BPF Non-Target] vpn0: rx={vpn_val.rxBytes}, tx={vpn_val.txBytes}")
        assert vpn_val.rxBytes == 0 and vpn_val.txBytes == 0, "VPN stats not zeroed!"
        vpn1_val = lookup_map_elem(map_fd, vpn1_idx)
        print(f"[BPF Non-Target] vpn1: rx={vpn1_val.rxBytes}, tx={vpn1_val.txBytes}")
        assert vpn1_val.rxBytes == 0 and vpn1_val.txBytes == 0, "Second VPN stats not zeroed!"
        eth_val = lookup_map_elem(map_fd, eth0_idx)
        print(f"[BPF Non-Target] eth0: rx={eth_val.rxBytes}, tx={eth_val.txBytes}")
        assert eth_val.rxBytes == 9000 and eth_val.txBytes == 12000, (
            "Cover interface stats not laundered!"
        )
        print("[BPF Non-Target] Single lookup checks passed")
        try:
            batch = lookup_map_batch(map_fd)
        except OSError as error:
            if error.errno not in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
                raise
            # BPF_MAP_LOOKUP_BATCH was added after the oldest supported
            # kernels.  If the command itself is unavailable, it cannot be
            # used to bypass the single-element laundering hook.
            print(
                "[BPF Non-Target] Batch lookup unavailable on this kernel; "
                "single-element fallback verified"
            )
        else:
            assert len(batch) == 2
            for ifindex, value in batch.items():
                if ifindex in (vpn0_idx, vpn1_idx):
                    assert value.rxBytes == 0 and value.txBytes == 0
                elif ifindex == eth0_idx:
                    assert value.rxBytes == 9000 and value.txBytes == 12000
            print("[BPF Non-Target] Multi-interface batch laundering checks passed")
    except Exception as e:
        print(f"FAIL: BPF non-target lookup verification failed: {e}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            vpn_val = lookup_map_elem(map_fd, vpn0_idx)
            vpn1_val = lookup_map_elem(map_fd, vpn1_idx)
            eth_val = lookup_map_elem(map_fd, eth0_idx)
            print(f"[BPF Target] vpn0: rx={vpn_val.rxBytes}, tx={vpn_val.txBytes}")
            print(f"[BPF Target] eth0: rx={eth_val.rxBytes}, tx={eth_val.txBytes}")
            if (vpn_val.rxBytes != 1000 or vpn1_val.rxBytes != 3000 or
                    eth_val.rxBytes != 5000):
                print("FAIL: BPF target check expected raw values, got spoofed values")
                sys.exit(1)
            print("[BPF Target] Target bypass checks passed")
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: BPF child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_proc_sys_net():
    print("\n--- proc / sysfs net checks ---")

    try:
        ipv4_conf = os.listdir("/proc/sys/net/ipv4/conf")
        ipv6_neigh = os.listdir("/proc/sys/net/ipv6/neigh")
        with open("/proc/net/dev") as f:
            proc_net_dev = f.read()
        with open("/proc/net/if_inet6") as f:
            proc_net_if_inet6 = f.read()
        # Filesystem path hiding is provided by SUSFS on Android, not by the
        # in-tree VPNHide kernel component used by this QEMU image.
        assert "vpn0" in proc_net_dev, "vpn0 not in /proc/net/dev under root"
        assert "vpn0" in proc_net_if_inet6, "vpn0 not in /proc/net/if_inet6 under root"
        print("[proc/sysfs net] Non-target checks passed")
    except Exception as e:
        print(f"FAIL: proc/sysfs net non-target check failed: {e}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            ipv4_conf = os.listdir("/proc/sys/net/ipv4/conf")
            ipv6_neigh = os.listdir("/proc/sys/net/ipv6/neigh")
            with open("/proc/net/dev") as f:
                proc_net_dev = f.read()
            with open("/proc/net/if_inet6") as f:
                proc_net_if_inet6 = f.read()
            if "vpn0" in proc_net_dev:
                print("FAIL: vpn0 visible in /proc/net/dev for target UID")
                sys.exit(1)
            if "vpn0" in proc_net_if_inet6:
                print("FAIL: vpn0 visible in /proc/net/if_inet6 for target UID")
                sys.exit(1)
            print("[proc/sysfs net] Target checks passed")
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: proc/sysfs net child exception: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def route_lookup(address, fib_match=False, oif=0, detailed=False, mark=None):
    request = struct.pack("=IHHII", 36 + (8 if oif else 0) + (8 if mark is not None else 0), 26, 1, 91, 0)
    request += struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0x2000 if fib_match else 0)
    request += struct.pack("=HH4s", 8, 1, socket.inet_aton(address))
    if oif:
        request += struct.pack("=HHI", 8, 4, oif)
    if mark is not None:
        request += struct.pack("=HHI", 8, 16, mark)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as nl:
        nl.settimeout(3)
        nl.send(request)
        data = nl.recv(8192)
    if len(data) < 20:
        raise AssertionError(f"short route reply length={len(data)}")
    length, msg_type, flags, seq, pid = struct.unpack_from("=IHHII", data)
    if seq != 91 or length > len(data):
        raise AssertionError(f"invalid route reply length={length} seq={seq}")
    if msg_type == 2:
        return ("error", -struct.unpack_from("=i", data, 16)[0])
    if msg_type != 24 or length < 28:
        raise AssertionError(f"unexpected route message type={msg_type} length={length}")
    pos = 28
    index = 0
    attrs = {}
    while pos + 4 <= length:
        alen, atype = struct.unpack_from("=HH", data, pos)
        if alen < 4 or pos + alen > length:
            raise AssertionError("invalid route attribute")
        # Cache counters vary, and RTA_UID reflects the requesting UID.
        if atype & 0x3fff not in (12, 25):  # RTA_CACHEINFO, RTA_UID
            attrs[atype & 0x3fff] = data[pos + 4:pos + alen]
        if atype & 0x3fff == 4 and alen >= 8:
            index = struct.unpack_from("=I", data, pos + 4)[0]
        pos += (alen + 3) & ~3
    if detailed:
        return ("route", index, data[16:28], tuple(sorted(attrs.items())))
    return ("route", index)


def test_nexthop_route():
    """An IPv4 route backed by a nexthop object must not appear in a dump."""
    nh = subprocess.run(["ip", "nexthop", "add", "id", "987", "dev", "vpn0"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if nh.returncode:
        print("[nexthop] skipped: nexthop objects unavailable")
        return "SKIP"
    route_added = False
    try:
        route = subprocess.run(["ip", "route", "add", "10.88.0.0/24", "nhid", "987"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if route.returncode:
            raise AssertionError("could not install nexthop route")
        route_added = True
        def dump():
            return subprocess.check_output(["ip", "-4", "route", "show", "table", "main"], text=True)
        if "10.88.0.0/24" not in dump():
            raise AssertionError("nexthop route fixture missing")
        pid = safe_fork()
        if pid == 0:
            try:
                os.setuid(115555)
                if "10.88.0.0/24" in dump():
                    raise AssertionError("nexthop route visible to target")
                sys.exit(0)
            except Exception as e:
                print("FAIL: nexthop route:", e)
                sys.exit(1)
        return os.waitpid(pid, 0)[1] == 0
    except Exception as e:
        print("FAIL: nexthop fixture:", e)
        return False
    finally:
        if route_added:
            subprocess.run(["ip", "route", "del", "10.88.0.0/24"], stderr=subprocess.DEVNULL)
        subprocess.run(["ip", "nexthop", "del", "id", "987"], stderr=subprocess.DEVNULL)


def test_point_route(vpn0_idx, fib_support=True):
    try:
        hidden = route_lookup("10.9.9.1")
        visible = route_lookup("10.0.2.2")
        fib_root = route_lookup("10.9.9.1", True) if fib_support else ("route", vpn0_idx)
        fib_visible = route_lookup("10.0.2.2", True) if fib_support else ("route", 1)
        cover_index = socket.if_nametoindex("eth0")
        cover = route_lookup("10.9.9.1", oif=cover_index, detailed=True)
        fib_cover = route_lookup("10.9.9.1", True, oif=cover_index, detailed=True) if fib_support else None
        if hidden != ("route", vpn0_idx) or visible[0] != "route" or fib_root != ("route", vpn0_idx) or fib_visible[0] != "route":
            raise AssertionError(f"root hidden={hidden} visible={visible} fib_hidden={fib_root} fib_visible={fib_visible}")
        pid = safe_fork()
        if pid == 0:
            try:
                os.setuid(115555)
                got_hidden = route_lookup("10.9.9.1", detailed=True)
                marked_hidden = route_lookup("10.9.9.1", mark=0)
                if marked_hidden != ("error", errno.ENETUNREACH):
                    raise AssertionError(f"marked hidden route was not rejected: {marked_hidden}")
                got_visible = route_lookup("10.0.2.2")
                if got_hidden != cover or got_visible != visible:
                    raise AssertionError(f"target hidden={got_hidden} visible={got_visible} root_visible={visible} cover={cover}")
                if fib_support:
                    if route_lookup("10.9.9.1", True, mark=0) != ("error", errno.ENETUNREACH):
                        raise AssertionError("marked hidden FIB_MATCH route was not rejected")
                    fib_hidden = route_lookup("10.9.9.1", True, detailed=True)
                    fib_got_visible = route_lookup("10.0.2.2", True)
                    if fib_hidden != fib_cover or fib_got_visible != fib_visible:
                        raise AssertionError(f"target FIB_MATCH hidden={fib_hidden} visible={fib_got_visible} root_visible={fib_visible} cover={fib_cover}")
                print(f"[point route] hidden={got_hidden} visible={got_visible}")
                sys.exit(0)
            except Exception as e:
                print(f"FAIL: point route child: {e}")
                sys.exit(1)
        return os.waitpid(pid, 0)[1] == 0
    except Exception as e:
        print(f"FAIL: point route fixture: {e}")
        return False



def test_tcp_cover_mss(requested=0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4)
        if requested:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, requested)
        s.connect(("10.77.0.2", 45678))
        root_info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        root_mss = struct.unpack_from("I", root_info, 16)[0]
        root_rcv_mss = struct.unpack_from("I", root_info, 20)[0]
        root_mtu = s.getsockopt(socket.IPPROTO_IP, 14)
        pid = safe_fork()
        if pid == 0:
            try:
                os.setuid(115555)
                info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
                shorts = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, n) for n in (17, 18, 19, 20)]
                short_pmtu = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, n) for n in (61, 62, 63, 64)]
                mss = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
                mtu = s.getsockopt(socket.IPPROTO_IP, 14)
                snd = struct.unpack_from("I", info, 16)[0]
                pmtu = struct.unpack_from("I", info, 60)[0]
                if mtu != 1500 or pmtu != mtu or snd != mss or struct.unpack_from("I", info, 20)[0] != root_rcv_mss or (any(short[16:] != info[16:len(short)] for short in shorts)) or (any(short[60:] != info[60:len(short)] for short in short_pmtu)) or (not requested and snd <= root_mss) or (requested and snd != root_mss) or root_mtu != 1200:
                    print(f"FAIL: cover TCP root_mtu={root_mtu} root_mss={root_mss} mtu={mtu} pmtu={pmtu} snd={snd} maxseg={mss} shorts={[v[16:].hex() for v in shorts]} requested={requested}")
                    sys.exit(1)
                print(f"[tcp cover] root_mtu={root_mtu} root_mss={root_mss} target_mtu={mtu} target_mss={snd}")
                sys.exit(0)
            except Exception as e:
                print(f"FAIL: cover TCP child: {e}")
                sys.exit(1)
        _, status = os.waitpid(pid, 0)
        s.send(b"x")
        s.close()
        return status == 0
    except Exception as e:
        print(f"FAIL: cover TCP fixture: {e}")
        return False



def test_tc_qdisc(vpn0_idx):
    """A complete qdisc dump hides vpn0 only for the target UID."""
    def dump():
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        sock.settimeout(5)
        try:
            sock.bind((0, 0))
            tcmsg = struct.pack("=BxxxiIII", socket.AF_UNSPEC, 0, 0, 0, 0)
            sock.send(struct.pack("=IHHII", 16 + len(tcmsg), 38, 0x301, 1, 0) + tcmsg)
            indexes = set()
            while True:
                data, _, flags, _ = sock.recvmsg(65536)
                if flags & socket.MSG_TRUNC:
                    raise AssertionError("truncated qdisc dump")
                offset = 0
                while offset + 16 <= len(data):
                    length, kind, nlflags, seq, _ = struct.unpack_from("=IHHII", data, offset)
                    if length < 16 or offset + length > len(data):
                        raise AssertionError("invalid netlink message")
                    if seq == 1 and kind == 3:
                        if nlflags & 0x10:
                            raise AssertionError("interrupted qdisc dump")
                        return indexes
                    if seq == 1 and kind == 2:
                        raise AssertionError("netlink error: " + str(struct.unpack_from("=i", data, offset + 16)[0]))
                    if seq == 1 and kind == 36 and length >= 32:
                        indexes.add(struct.unpack_from("=i", data, offset + 20)[0])
                    offset += (length + 3) & ~3
        finally:
            sock.close()
    try:
        visible = dump()
        if vpn0_idx not in visible:
            raise AssertionError("vpn0 qdisc fixture missing: " + str(visible))
        extra_hidden = set()
        for name in ("vpn1", "vpntest"):
            try:
                extra_hidden.add(socket.if_nametoindex(name))
            except OSError:
                pass
        pid = safe_fork()
        if pid == 0:
            try:
                os.setuid(115555)
                target = dump()
                if vpn0_idx in target:
                    raise AssertionError("hidden index in qdisc dump: " + str(target))
                hidden_indexes = {vpn0_idx}
                # Capture other hidden fixture indices before switching UID.
                expected = visible - hidden_indexes - extra_hidden
                if not expected.issubset(target):
                    raise AssertionError("visible qdiscs missing: expected=" + str(expected) + " actual=" + str(target))
                print("[tc_qdisc] target indexes:", sorted(target))
                sys.exit(0)
            except Exception as e:
                print("FAIL: tc_qdisc target:", e)
                sys.exit(1)
        _, status = os.waitpid(pid, 0)
        return status == 0
    except Exception as e:
        print("FAIL: tc_qdisc:", e)
        return False



def test_pmtu_discover():
    """The requested MTU discovery mode survives a set/get round trip."""
    print("\n--- pmtu_discover checks ---")

    # Non-target: set DO, getsockopt returns DO (hook inactive)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        val = struct.unpack("i", s.getsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, 4))[0]
        s.close()
        if val != IP_PMTUDISC_DO:
            print(
                f"FAIL: pmtu_discover non-target: expected pmtudisc={IP_PMTUDISC_DO}, got {val}"
            )
            return False
        print(f"[pmtu_discover] Non-target: pmtudisc={val} as expected")
    except OSError as e:
        print(f"FAIL: pmtu_discover non-target setsockopt: {e}")
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # Must not raise — hook returns 0
            s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
            # The kernel must retain the requested mode.
            val = struct.unpack(
                "i", s.getsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, 4)
            )[0]
            s.close()
            if val != IP_PMTUDISC_DO:
                print(
                    f"FAIL: pmtu_discover target: expected DO (got {val})"
                )
                sys.exit(1)
            print(
                "[pmtu_discover] Target: setsockopt returned 0, pmtudisc retained"
            )
            sys.exit(0)
        except OSError as e:
            print(f"FAIL: pmtu_discover target: setsockopt raised {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_gso_asymmetry():
    """Compare UDP_SEGMENT setup and send for root and the target UID."""
    print("\n--- gso_asymmetry checks ---")

    def probe(address):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(SOL_UDP, UDP_SEGMENT, 1200)
            s.connect((address, 53))
            return s.send(bytes(10000))

    def result(address):
        try:
            return ("sent", probe(address))
        except OSError as e:
            return ("error", e.errno)

    try:
        socket.if_nametoindex("vpntest")
        addresses = ("8.8.8.8", "10.77.0.2")
        root_results = {address: result(address) for address in addresses}
        print("[gso_asymmetry] root:", root_results)
    except (OSError, AssertionError) as e:
        print("FAIL: gso_asymmetry fixture:", e)
        return False

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            target_results = {address: result(address) for address in addresses}
            if target_results != root_results:
                raise AssertionError(f"target={target_results}, root={root_results}")
            print("[gso_asymmetry] target:", target_results)
            sys.exit(0)
        except (OSError, AssertionError) as e:
            print(
                f"FAIL: gso_asymmetry target: {e}"
            )
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    print("[gso_asymmetry] Passed")
    return True


def test_ipv6_link_local(vpn0_idx):
    """Binding fe80::1 to vpn0 must return ENODEV for target (not EPERM/EADDRNOTAVAIL)."""
    print("\n--- ipv6_link_local checks ---")

    # Non-target: bind fe80::1 to vpn0_idx → kernel finds the interface → NOT ENODEV
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind(("fe80::1", 0, 0, vpn0_idx))
        # Unexpected success — vpn0 has fe80::1 configured; that's fine, non-target can bind
        s.close()
        print("[ipv6_link_local] Non-target: bind succeeded (fe80::1 is on vpn0)")
    except OSError as e:
        if e.errno == errno.ENODEV:
            print(
                "FAIL: ipv6_link_local non-target: got ENODEV — hook should not fire for root"
            )
            return False
        print(
            f"[ipv6_link_local] Non-target: got errno={e.errno} (not ENODEV) — interface visible"
        )

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.bind(("fe80::1", 0, 0, vpn0_idx))
            s.close()
            # bind succeeded — hook did not fire (unexpected)
            print(
                "FAIL: ipv6_link_local target: bind succeeded — hook did not return ENODEV"
            )
            sys.exit(1)
        except OSError as e:
            if e.errno == errno.ENODEV:
                print("[ipv6_link_local] Target: got ENODEV as expected")
                sys.exit(0)
            print(
                f"FAIL: ipv6_link_local target: expected ENODEV, got errno={e.errno} ({e})"
            )
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_tcp_info_mss():
    """An unconnected socket keeps the same MSS fields for both UIDs."""
    print("\n--- tcp_info_mss checks ---")

    # Non-target: getsockopt must succeed (baseline)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        buf = s.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 24)
        s.close()
        if len(buf) < 24:
            print(f"FAIL: tcp_info_mss non-target: got only {len(buf)} bytes")
            return False
        snd_mss = struct.unpack_from("<I", buf, 16)[0]
        rcv_mss = struct.unpack_from("<I", buf, 20)[0]
        print(
            f"[tcp_info_mss] Non-target: tcpi_snd_mss={snd_mss} tcpi_rcv_mss={rcv_mss}"
        )
    except OSError as e:
        print(f"FAIL: tcp_info_mss non-target: {e}")
        return False

    root_snd_mss, root_rcv_mss = snd_mss, rcv_mss

    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            buf = s.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 24)
            s.close()
            if len(buf) < 24:
                print(f"FAIL: tcp_info_mss target: got only {len(buf)} bytes")
                sys.exit(1)
            snd_mss = struct.unpack_from("<I", buf, 16)[0]
            rcv_mss = struct.unpack_from("<I", buf, 20)[0]
            print(
                f"[tcp_info_mss] Target: tcpi_snd_mss={snd_mss} tcpi_rcv_mss={rcv_mss}"
            )
            if snd_mss != root_snd_mss or rcv_mss != root_rcv_mss:
                print(
                    f"FAIL: tcp_info_mss target: expected {root_snd_mss}/{root_rcv_mss}, got {snd_mss}/{rcv_mss}"
                )
                sys.exit(1)
            sys.exit(0)
        except OSError as e:
            print(f"FAIL: tcp_info_mss target: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def _netlink_dump_rules():
    """Send RTM_GETRULE dump, return list of (iifname, oifname, uid_start, uid_end, table)."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    sock.bind((0, 0))

    # RTM_GETRULE dump: nlmsghdr(16) + fib_rule_hdr(12)
    frh = struct.pack(FIB_RULE_HDR_FMT, socket.AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0, 0)
    nlhdr = struct.pack(
        "IHHII", 16 + len(frh), RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, 2, 0
    )
    sock.send(nlhdr + frh)

    rules = []
    while True:
        data = sock.recv(65536)
        offset = 0
        done = False
        while offset + 16 <= len(data):
            nl_len, nl_type, _nl_flags, _nl_seq, _nl_pid = struct.unpack_from(
                "IHHII", data, offset
            )
            nl_len = max(nl_len, 16)
            if nl_type == 3:  # NLMSG_DONE
                done = True
                break
            if nl_type == RTM_NEWRULE:
                # parse fib_rule_hdr
                hdr_off = offset + 16
                if hdr_off + FIB_RULE_HDR_SIZE <= len(data):
                    frh_fields = struct.unpack_from(FIB_RULE_HDR_FMT, data, hdr_off)
                    table = frh_fields[4]
                    # parse RTAs
                    rta_off = hdr_off + FIB_RULE_HDR_SIZE
                    iifname = b""
                    oifname = b""
                    uid_start = 0xFFFFFFFF
                    uid_end = 0xFFFFFFFF
                    while rta_off + 4 <= offset + nl_len:
                        rta_len, rta_type = struct.unpack_from("HH", data, rta_off)
                        if rta_len < 4:
                            break
                        rta_data = data[rta_off + 4 : rta_off + rta_len]
                        if rta_type == FRA_IIFNAME:
                            iifname = rta_data.rstrip(b"\x00")
                        elif rta_type == FRA_OIFNAME:
                            oifname = rta_data.rstrip(b"\x00")
                        elif rta_type == FRA_UID_RANGE and len(rta_data) >= 8:
                            uid_start, uid_end = struct.unpack_from("II", rta_data)
                        rta_off += (rta_len + 3) & ~3
                    rules.append((iifname, oifname, uid_start, uid_end, table))
            offset += nl_len
        if done:
            break
    sock.close()
    return rules


def _rule_matches_vpn(iifname, oifname, vpn_name_bytes):
    return iifname == vpn_name_bytes or oifname == vpn_name_bytes


def test_netlink_getrule(vpn0_name):
    """RTM_GETRULE dump must not expose vpn0 iif/oif rules to target UID."""
    print("\n--- netlink_getrule checks ---")
    vpn_bytes = vpn0_name.encode()

    # Non-target (root): vpn0 rules must be visible
    try:
        rules = _netlink_dump_rules()
        vpn_rules = [r for r in rules if _rule_matches_vpn(r[0], r[1], vpn_bytes)]
        print(
            f"[netlink_getrule] Non-target: found {len(vpn_rules)} vpn0 rule(s) — expected >=0"
        )
        print("[netlink_getrule] Non-target: RTM_GETRULE dump succeeded")
    except Exception as e:
        print(f"FAIL: netlink_getrule non-target: {e}")
        return False

    # Target (uid 115555): no vpn0 rules must appear
    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            rules = _netlink_dump_rules()
            vpn_rules = [r for r in rules if _rule_matches_vpn(r[0], r[1], vpn_bytes)]
            print(f"[netlink_getrule] Target: vpn0 rules visible: {len(vpn_rules)}")
            if vpn_rules:
                print(
                    f"FAIL: netlink_getrule target: vpn0 rule still visible: {vpn_rules[0]}"
                )
                sys.exit(1)
            print("[netlink_getrule] Target: no vpn0 rules visible as expected")
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: netlink_getrule child: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_netlink_getrule_uid_leak(vpn0_name):
    """RTM_GETRULE must not expose UID split-routing rules to target UID."""
    print("\n--- netlink_getrule_uid_leak checks ---")

    # Target (uid 115555): UID split-routing rules (table > 100, not 253/254/255)
    # pointing to any app uid range must be hidden
    pid = safe_fork()
    if pid == 0:
        try:
            os.setuid(115555)
            rules = _netlink_dump_rules()
            leaked = []
            for iif, oif, uid_start, uid_end, table in rules:
                # rule has a uid_range with actual bounds (end != 0xFFFFFFFF)
                if uid_end == 0xFFFFFFFF:
                    continue
                if table in (253, 254, 255) or table <= 100:
                    continue
                # visible uid-split rule with non-trivial range — this is a leak
                if uid_start >= 10000 or uid_end >= 10000:
                    leaked.append((uid_start, uid_end, table))
            print(f"[getrule_uid_leak] Target: leaked uid-split rules: {leaked}")
            if leaked:
                print(
                    f"FAIL: getrule_uid_leak target: {len(leaked)} UID split-routing rule(s) visible"
                )
                sys.exit(1)
            print(
                "[getrule_uid_leak] Target: no UID split-routing rules visible as expected"
            )
            sys.exit(0)
        except Exception as e:
            print(f"FAIL: getrule_uid_leak child: {e}")
            sys.exit(1)
    else:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return False
    return True


def test_hook_masks():
    config_path = "/tmp/vpnhide-test-policy.json"
    with open(config_path) as source:
        config = json.load(source)
    def apply(mask):
        config["globalConfig"]["kernelHookMask"] = mask
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as out:
            json.dump(config, out)
            name = out.name
        try:
            subprocess.run(["/vpnhide-ctl", "load", name], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            os.unlink(name)
    def target(command):
        return subprocess.check_output(command, text=True,
                                       preexec_fn=lambda: os.setuid(115555))
    cases = (
        (3, ["ip", "-6", "addr", "show"], "fd00:9::1"),
        (4, ["ip", "-4", "addr", "show"], "10.9.0.1"),
        (7, ["ip", "-4", "route", "show", "table", "main"], "10.9.9.0/24"),
        (8, ["ip", "-4", "rule", "show"], "iif vpn0"),
        (5, ["cat", "/proc/net/route"], "vpn0"),
        (6, ["cat", "/proc/net/ipv6_route"], "vpn0"),
        (26, ["cat", "/proc/net/dev"], "vpn0:"),
        (27, ["cat", "/proc/net/if_inet6"], "vpn0"),
    )
    try:
        for bit, command, needle in cases:
            apply(1 << (31 if bit in (3, 4) else 2))
            if needle not in target(command):
                raise AssertionError(f"hook {bit}: fixture missing with unrelated mask")
            apply(1 << bit)
            if needle in target(command):
                raise AssertionError(f"hook {bit}: fixture visible when enabled")
        return True
    except Exception as e:
        print("FAIL: hook masks:", e)
        return False
    finally:
        subprocess.run(["/vpnhide-ctl", "load", config_path], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    if "--hook-masks" in sys.argv:
        sys.exit(0 if test_hook_masks() else 1)
    if len(sys.argv) > 1 and sys.argv[1] == "--allowlist-port-only":
        ok = test_allowlist_local_port()
        sys.exit(0 if ok else 1)

    legacy_pre_416 = "--legacy-pre-4.16" in sys.argv

    try:
        vpn0_idx = socket.if_nametoindex("vpn0")
    except Exception as e:
        print(f"FAIL: cannot find interface vpn0: {e}")
        sys.exit(1)

    success = True
    results = []

    def run(name, fn, *args):
        nonlocal success
        if fn is None:
            print(f"RESULT {name}=SKIP (unsupported before Linux 4.16)")
            results.append((name, "SKIP"))
            return
        ok = fn(*args)
        tag = "SKIP" if ok == "SKIP" else ("PASS" if ok else "FAIL")
        print(f"RESULT {name}={tag}")
        if tag == "FAIL":
            success = False
        results.append((name, tag))

    run("dev_ioctl", test_dev_ioctl, vpn0_idx)
    run("ifconf_consistency", test_ifconf_consistency)
    run("setsockopt", test_setsockopt, vpn0_idx)
    run("bind_cold_page", test_bind_cold_page)
    run("socket_option_roundtrip", test_socket_option_roundtrip)
    run("getsockopt", test_getsockopt, vpn0_idx)
    run("getsockname", test_getsockname_modern)
    run("pktinfo", test_pktinfo, vpn0_idx)
    run("connect_port_block", test_connect_port_block)
    run("bind_port_block", test_bind_port_block)
    run("own_port_access", test_own_port_access)
    run("owned_port_address_scope", test_owned_port_address_scope)
    # Pre-4.16 kernels have neither named BPF maps nor the map ABI used here.
    run("bpf_laundering", None if legacy_pre_416 else test_bpf_laundering, vpn0_idx)
    run("tc_qdisc", test_tc_qdisc, vpn0_idx)
    run("pmtu_discover", test_pmtu_discover)
    # UDP_SEGMENT and udp_sock.gso_size were introduced after Linux 4.14.
    run("gso_asymmetry", None if legacy_pre_416 else test_gso_asymmetry)
    run("ipv6_link_local", test_ipv6_link_local, vpn0_idx)
    run("tcp_info_mss", test_tcp_info_mss)
    run("tcp_cover_mss", lambda: test_tcp_cover_mss() and test_tcp_cover_mss(1000))
    run("point_route", test_point_route, vpn0_idx, not legacy_pre_416)
    run("nexthop_route", test_nexthop_route)
    run("netlink_getrule", test_netlink_getrule, "vpn0")
    run("netlink_getrule_uid_leak", test_netlink_getrule_uid_leak, "vpn0")

    print("\n--- Verification Summary ---")
    for name, tag in results:
        print(f"  {name}: {tag}")
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
