#!/usr/bin/env python3
"""Regression vectors for vpn-table-probe/SESSION_FINDINGS.md.

Run as root in the QEMU fixture. Each operation is repeated in a fresh child
with the target UID, with visible and nonexistent controls. No packets sent.
"""
import errno
import fcntl
import json
import os
import socket
import struct
import sys

UID = 115555
ABSENT = 2147483647
VPN = socket.if_nametoindex('vpn0')
LO = socket.if_nametoindex('lo')
U32 = lambda n: struct.pack('=I', n)
def align(n): return (n + 3) & ~3
def attr(t, data):
    n = 4 + len(data)
    return struct.pack('=HH', n, t) + data + bytes(align(n)-n)
def attrs(data):
    while len(data) >= 4:
        n, t = struct.unpack_from('=HH', data)
        if n < 4 or n > len(data): raise ValueError('invalid netlink attribute')
        yield t & 0x3fff, data[4:n]
        data = data[align(n):]

def request(typ, payload, dump=False, batch=False):
    def msg(seq): return struct.pack('=IHHII', 16+len(payload), typ, 0x301 if dump else 1, seq, 0)+payload
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as s:
        s.settimeout(2)
        s.bind((0, 0))
        s.send(msg(101) + (msg(102) if batch else b''))
        out = {101: [], 102: []} if batch else {101: []}
        done = set()
        while len(done) < len(out):
            data, _, flags, _ = s.recvmsg(65536)
            if flags & socket.MSG_TRUNC: raise ValueError('truncated netlink reply')
            while len(data) >= 16:
                n, t, f, seq, _ = struct.unpack_from('=IHHII', data)
                if n < 16 or n > len(data): raise ValueError('invalid netlink reply')
                body = data[16:n]
                if seq in out:
                    if t == 2:
                        if len(body) < 4: raise ValueError('short netlink error')
                        out[seq].append(('error', -struct.unpack_from('=i', body)[0])); done.add(seq)
                    elif t == 3:
                        if f & 16: raise ValueError('interrupted netlink dump')
                        if len(body) >= 4 and struct.unpack_from('=i', body)[0] < 0: raise ValueError('failed dump')
                        done.add(seq)
                    else:
                        out[seq].append((t, body.hex()))
                        if not dump: done.add(seq)
                data = data[align(n):]
        return [out[k] for k in sorted(out)] if batch else out[101]

def code(result):
    if len(result) != 1: raise ValueError('unexpected point reply %r' % result)
    return result[0][1] if result[0][0] == 'error' else 0

def point(kind, i):
    if kind == 'stats': return code(request(94, struct.pack('=B3xII', 0, i, 1)))
    if kind.startswith('netconf'):
        fam = socket.AF_INET6 if kind.endswith('6') else socket.AF_INET
        return code(request(82, struct.pack('=B3x', fam)+attr(1,U32(i))))
    if kind == 'addrlabel': return code(request(74, struct.pack('=BBBBII', socket.AF_INET6,0,128,0,i,0)+attr(1,socket.inet_pton(socket.AF_INET6,'::1'))))
    if kind == 'addr6': return code(request(22, struct.pack('=BBBBI',socket.AF_INET6,0,0,0,i)+attr(1,socket.inet_pton(socket.AF_INET6,'::1'))))
    if kind.startswith('route'):
        fam = socket.AF_INET6 if '6' in kind else socket.AF_INET
        dst = socket.inet_pton(fam, '::1' if fam == socket.AF_INET6 else '127.0.0.1')
        return code(request(26,struct.pack('=BBBBBBBBI',fam,len(dst)*8,0,0,0,0,0,0,0)+attr(1,dst)+attr(3 if 'iif' in kind else 4,U32(i))))
    typ = {'qdisc':38, 'class':42, 'filter':46}[kind]
    return code(request(typ,struct.pack('=B3xiIII',0,i,0xdead0000 if kind == 'qdisc' else 0xdead0001,0 if kind == 'qdisc' else 0xdead0000,0 if kind == 'qdisc' else 0x12340000)))

def sockopt(kind, i):
    try:
        fam = socket.AF_INET if kind.startswith('ip4') else socket.AF_INET6
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            if kind == 'ip4_multicast': s.setsockopt(socket.IPPROTO_IP,32,struct.pack('=4s4si',bytes(4),bytes(4),i))
            elif kind == 'ip6_multicast': s.setsockopt(socket.IPPROTO_IPV6,17,i)
            elif kind == 'ip4_unicast': s.setsockopt(socket.IPPROTO_IP,50,struct.pack('!I',i))
            elif kind == 'ip6_unicast': s.setsockopt(socket.IPPROTO_IPV6,76,struct.pack('!I',i))
            elif kind == 'ip6_pktoptions':
                pkt = struct.pack('=16sI',bytes(16),i)
                cmsg = struct.pack('=Qii',16+len(pkt),socket.IPPROTO_IPV6,50)+pkt+bytes(4)
                s.setsockopt(socket.IPPROTO_IPV6,6,cmsg)
            elif kind == 'bind_multicast': s.bind(('ff02::1',0,0,i))
            elif kind == 'bind_linklocal': s.bind(('fe80::1234',0,0,i))
            elif kind == 'bindtoifindex': s.setsockopt(socket.SOL_SOCKET,62,i)
        return 0
    except OSError as e: return e.errno

def ioctl(name, command):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try: return [0, fcntl.ioctl(s,command,struct.pack('=16s24x',name.encode())).hex()]
        except OSError as e: return [e.errno, '']

def dump(kind):
    if kind == 'stats': typ,payload,offset = 94,struct.pack('=B3xII',0,0,1),4
    elif kind.startswith('netconf'):
        fam = socket.AF_INET6 if kind.endswith('6') else socket.AF_INET
        typ,payload,offset = 82,struct.pack('=B3x',fam),None
    else: typ,payload,offset = (58 if kind == 'multicast' else 62),struct.pack('=BBBBI',socket.AF_INET6,0,0,0,0),4
    result = request(typ,payload,True)
    indices=[]
    for t, encoded in result:
        if t == 'error': raise ValueError('dump errno=%s' % encoded)
        body=bytes.fromhex(encoded)
        if offset is None:
            for k,v in attrs(body[4:]):
                if k == 1 and len(v)>=4:
                    i=struct.unpack_from('=i',v)[0]
                    if i>0: indices.append(i)
        elif len(body)>=offset+4: indices.append(struct.unpack_from('=I',body,offset)[0])
    return indices

def run_child(fn):
    r,w=os.pipe(); sys.stdout.flush(); pid=os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.setgroups([]); os.setgid(UID); os.setuid(UID)
            result={'value':fn()}
        except Exception as e: result={'error':repr(e)}
        os.write(w,json.dumps(result).encode()); os.close(w); os._exit(0)
    os.close(w); data=b''
    while True:
        part=os.read(r,65536)
        if not part: break
        data+=part
    os.close(r); os.waitpid(pid,0)
    result=json.loads(data)
    if 'error' in result: raise RuntimeError(result['error'])
    return result['value']

def report(name, fn):
    try:
        ok, detail=fn()
        print('RESULT session_%s=%s (%s)' % (name,'SKIP' if ok is None else 'PASS' if ok else 'FAIL',detail),flush=True)
    except Exception as e: print('RESULT session_%s=FAIL (test error: %s)' % (name,e),flush=True)

def point_test(kind):
    visible=point(kind,VPN)
    lo, absent, hidden, hidden2=run_child(lambda:[point(kind,LO),point(kind,ABSENT),point(kind,VPN),point(kind,VPN)])
    detail = 'root=%s lo=%s absent=%s hidden=%s,%s' % (visible,lo,absent,hidden,hidden2)
    if visible == lo == absent == hidden == hidden2:
        return None, 'controls indistinguishable: ' + detail
    control = (lo == 0 and visible != absent) if kind == 'addr6' else (absent not in (0,errno.EPERM,errno.EACCES) and lo != absent and (kind == 'route6_oif' or visible != absent))
    return control and hidden == hidden2 == absent, detail

def socket_test(kind):
    root=sockopt(kind,VPN)
    lo,absent,hidden,hidden2=run_child(lambda:[sockopt(kind,LO),sockopt(kind,ABSENT),sockopt(kind,VPN),sockopt(kind,VPN)])
    detail = 'root=%s lo=%s absent=%s hidden=%s,%s' % (root,lo,absent,hidden,hidden2)
    if root == lo == absent == hidden == hidden2:
        return None, 'controls indistinguishable: ' + detail
    return absent not in (0,errno.EPERM,errno.EACCES) and lo != absent and root != absent and hidden == hidden2 == absent, detail

def dump_test(kind):
    root=dump(kind); target=run_child(lambda:dump(kind))
    control = socket.if_nametoindex('eth0') if kind == 'anycast' else LO
    return (VPN in root and control in root and control in target and VPN not in target, 'root=%s target=%s' % (root,target))

def ioctl_test(cmd):
    root=ioctl('vpn0:0',cmd); lo,absent,plain,alias=run_child(lambda:[ioctl('lo:0',cmd),ioctl('vhnoif:0',cmd),ioctl('vpn0',cmd),ioctl('vpn0:0',cmd)])
    # Address alias can return EADDRNOTAVAIL even for a visible interface.
    return (root[0] != absent[0] and lo[0] != absent[0] and plain[0] == alias[0] == absent[0], 'root=%s lo=%s absent=%s direct=%s alias=%s' % (root[0],lo[0],absent[0],plain[0],alias[0]))

for kind in ('stats','netconf4','netconf6','addrlabel','addr6','route4_iif','route6_iif','route4_oif','route6_oif','qdisc','class','filter'):
    report('point_'+kind,lambda kind=kind:point_test(kind))
for kind in ('stats','netconf4','netconf6','multicast','anycast'):
    report('dump_'+kind,lambda kind=kind:dump_test(kind))
for kind in ('ip4_multicast','ip6_multicast','ip4_unicast','ip6_unicast','ip6_pktoptions','bind_multicast','bind_linklocal','bindtoifindex'):
    report('socket_'+kind,lambda kind=kind:socket_test(kind))
for name,cmd in (('index',0x8933),('mtu',0x8921),('flags',0x8913),('txqlen',0x8942),('addr',0x8915)):
    report('ioctl_alias_'+name,lambda cmd=cmd:ioctl_test(cmd))

def route_variant(variant, batch=False):
    dst=socket.inet_pton(socket.AF_INET,'10.9.9.1')
    payload=struct.pack('=BBBBBBBBI',socket.AF_INET,32,0,0,0,0,0,0,0)+attr(1,dst)
    if variant == 'mark': payload+=attr(16,U32(0))
    if variant == 'duplicate': payload+=attr(1,dst)
    result=request(26,payload,batch=batch)
    def decode(messages):
        c=code(messages)
        if c: return [c,0,0]
        body=bytes.fromhex(messages[0][1]); oif=0
        for k,v in attrs(body[12:]):
            if k == 4 and len(v)>=4: oif=struct.unpack_from('=I',v)[0]
        return [0,oif,body[7]]
    return [decode(x) for x in result] if batch else decode(result)

def route_test(variant):
    baseline, candidate=run_child(lambda:[route_variant('plain'),route_variant(variant,variant=='batch')])
    root=route_variant('plain')
    if variant == 'batch': ok=all(x == baseline for x in candidate)
    else: ok=candidate == baseline
    return root[0] == 0 and root[1] == VPN and baseline[0] == 0 and ok, 'root=%s plain=%s %s=%s' % (root,baseline,variant,candidate)

def rule_tables():
    tables=[]
    for t,encoded in request(34,struct.pack('=BBBBBBBBI',socket.AF_INET,0,0,0,0,0,0,0,0),True):
        if t == 'error': raise ValueError('rule dump errno=%s' % encoded)
        body=bytes.fromhex(encoded)
        if len(body)<12: raise ValueError('short rule')
        table=body[4]; mark=False
        for k,v in attrs(body[12:]):
            if k == 15 and len(v)>=4: table=struct.unpack_from('=I',v)[0]
            if k == 10: mark=True
        if mark: tables.append(table)
    return tables

def rule_test():
    root=rule_tables(); target=run_child(rule_tables); table=1000+VPN
    return table in root and table not in target and 1000+LO in root and 1000+LO in target, 'table=%s root=%s target=%s' % (table,root,target)

report('fwmark_rule_table',rule_test)
for variant in ('mark','duplicate','batch'):
    report('route_'+variant,lambda variant=variant:route_test(variant))

# Session 2: check the terminal status, including NLMSG_DONE payload errors.
def session2_query(kind, index):
    strict = kind.startswith('strict_') or kind == 'fdb_dump'
    dump_request = strict
    if kind.startswith('strict_'):
        typ, family = {'strict_addr4': (22, socket.AF_INET),
                       'strict_addr6': (22, socket.AF_INET6),
                       'strict_multicast6': (58, socket.AF_INET6),
                       'strict_anycast6': (62, socket.AF_INET6)}[kind]
        payload = struct.pack('=BBBBI', family, 0, 0, 0, index)
    elif kind == 'mdb':
        typ, payload = 86, struct.pack('=B3xI', socket.AF_BRIDGE, index)
    elif kind == 'stats_empty':
        typ, payload = 94, struct.pack('=B3xII', 0, index, 0)
    elif kind in ('fdb_point','fdb_dump'):
        typ = 30
        payload = struct.pack('=B3xiHBB', socket.AF_BRIDGE, index if kind == 'fdb_point' else 0, 0, 0, 0)
        payload += attr(2, bytes((2,0,0,0,0,1))) if kind == 'fdb_point' else attr(9, U32(index))
    elif kind == 'neigh':
        typ, payload = 30, struct.pack('=B3xiHBB', socket.AF_INET, index, 0, 0, 0)
    else:
        raise ValueError(kind)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as s:
            s.settimeout(2)
            if strict:
                s.setsockopt(270, 12, 1)  # SOL_NETLINK, NETLINK_GET_STRICT_CHK
            s.bind((0, 0))
            s.send(struct.pack('=IHHII', 16+len(payload), typ,
                               0x301 if dump_request else 1, 202, 0)+payload)
            for _ in range(64):
                data, _, flags, peer = s.recvmsg(65536)
                if not data or flags & socket.MSG_TRUNC or peer[0]:
                    raise ValueError('invalid netlink datagram')
                while len(data) >= 16:
                    n, t, f, seq, _ = struct.unpack_from('=IHHII', data)
                    if n < 16 or n > len(data): raise ValueError('invalid netlink message')
                    body = data[16:n]
                    if seq == 202:
                        if f & 16: return errno.EINTR
                        if t in (2, 3):
                            if len(body) < 4: raise ValueError('missing terminal status')
                            status = struct.unpack_from('=i', body)[0]
                            if status > 0: raise ValueError('invalid terminal status')
                            if t == 3 or status: return -status
                        elif not dump_request:
                            return 0
                    data = data[align(n):]
                if data: raise ValueError('unaligned netlink datagram')
            raise ValueError('no terminal reply')
    except OSError as e:
        return e.errno

def session2_test(kind):
    root = session2_query(kind, VPN)
    lo, absent, hidden1, hidden2 = run_child(lambda: [session2_query(kind, LO),
        session2_query(kind, ABSENT), session2_query(kind, VPN), session2_query(kind, VPN)])
    detail = 'root=%s lo=%s absent=%s hidden=%s,%s' % (root,lo,absent,hidden1,hidden2)
    if lo in (errno.EPERM, errno.EACCES, errno.EOPNOTSUPP, errno.EPROTONOSUPPORT) and lo == absent:
        print('RESULT session2_%s=SKIP (unavailable: %s)' % (kind, detail), flush=True)
        return
    if lo == absent == hidden1 == hidden2 == root:
        print('RESULT session2_%s=SKIP (controls indistinguishable: %s)' % (kind, detail), flush=True)
        return
    ok = absent == errno.ENODEV and lo != absent and root != absent and hidden1 == hidden2 == absent
    print('RESULT session2_%s=%s (%s)' % (kind,'PASS' if ok else 'FAIL',detail), flush=True)

for kind in ('strict_addr4','strict_addr6','strict_multicast6','strict_anycast6',
             'mdb','stats_empty','neigh','fdb_point','fdb_dump'):
    try: session2_test(kind)
    except Exception as e: print('RESULT session2_%s=FAIL (test error: %s)' % (kind,e),flush=True)

def generic_exchange(sock, typ, payload, dump):
    sock.send(struct.pack('=IHHII',16+len(payload),typ,0x301 if dump else 1,303,0)+payload)
    results=[]
    for _ in range(64):
        data, _, flags, peer = sock.recvmsg(65536)
        if not data or flags & socket.MSG_TRUNC or peer[0]: raise ValueError('invalid generic netlink datagram')
        while len(data) >= 16:
            length, kind, flags, seq, _ = struct.unpack_from('=IHHII',data)
            if length < 16 or length > len(data): raise ValueError('invalid generic netlink reply')
            body=data[16:length]
            if seq == 303:
                if flags & 16: raise OSError(errno.EINTR,'interrupted dump')
                if kind in (2,3):
                    if len(body)<4: raise ValueError('missing generic netlink status')
                    status=struct.unpack_from('=i',body)[0]
                    if status < 0: raise OSError(-status,'generic netlink')
                    if kind == 3: return results
                else:
                    results.append((kind,body))
                    if not dump: return results
            data=data[align(length):]
        if data: raise ValueError('unaligned generic netlink reply')
    raise ValueError('incomplete generic netlink dump')

def ethtool_dump():
    try:
        with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,16) as s:
            s.settimeout(2); s.bind((0,0))
            family_reply=generic_exchange(s,16,struct.pack('=BBH',3,1,0)+attr(2,b'ethtool\0'),False)
            ids=[struct.unpack_from('=H',v)[0] for _,body in family_reply for k,v in attrs(body[4:]) if k==1 and len(v)>=2]
            if len(ids)!=1: raise ValueError('ethtool family missing')
            observations=[]
            for kind,body in generic_exchange(s,ids[0],struct.pack('=BBH',11,1,0)+attr(0x8001,b''),True):
                if kind != ids[0] or len(body)<4 or body[0]!=11: continue
                for k,v in attrs(body[4:]):
                    if k != 1: continue
                    nested=dict(attrs(v))
                    if 1 not in nested or len(nested[1]) != 4 or 2 not in nested: raise ValueError('invalid ethtool device header')
                    observations.append([struct.unpack('=I',nested[1])[0], nested[2].split(b'\0',1)[0].decode()])
            return [0, observations]
    except OSError as e: return [e.errno, []]

def session2_ethtool_test():
    root=ethtool_dump(); target=run_child(ethtool_dump)
    if root[0] == target[0] and target[0] in (errno.EPERM,errno.EACCES,errno.EOPNOTSUPP,errno.ENOENT,errno.EPROTONOSUPPORT):
        print('RESULT session2_ethtool=SKIP (root=%s target=%s)' % (root[0],target[0]),flush=True); return
    rid=[x[0] for x in root[1]]; tid=[x[0] for x in target[1]]
    ok=root[0]==target[0]==0 and VPN in rid and LO in rid and LO in tid and VPN not in tid
    print('RESULT session2_ethtool=%s (root=%s target=%s)' % ('PASS' if ok else 'FAIL',root,target),flush=True)
try: session2_ethtool_test()
except Exception as e: print('RESULT session2_ethtool=FAIL (test error: %s)' % e,flush=True)
