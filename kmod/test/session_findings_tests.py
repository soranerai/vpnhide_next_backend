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
        print('RESULT session_%s=%s (%s)' % (name,'PASS' if ok else 'FAIL',detail),flush=True)
    except Exception as e: print('RESULT session_%s=FAIL (test error: %s)' % (name,e),flush=True)

def point_test(kind):
    visible=point(kind,VPN)
    lo, absent, hidden, hidden2=run_child(lambda:[point(kind,LO),point(kind,ABSENT),point(kind,VPN),point(kind,VPN)])
    control = (lo == 0 and visible != absent) if kind == 'addr6' else (absent not in (0,errno.EPERM,errno.EACCES) and lo != absent and (kind == 'route6_oif' or visible != absent))
    return (control and hidden == hidden2 == absent, 'root=%s lo=%s absent=%s hidden=%s,%s' % (visible,lo,absent,hidden,hidden2))

def socket_test(kind):
    root=sockopt(kind,VPN)
    lo,absent,hidden,hidden2=run_child(lambda:[sockopt(kind,LO),sockopt(kind,ABSENT),sockopt(kind,VPN),sockopt(kind,VPN)])
    return (absent not in (0,errno.EPERM,errno.EACCES) and lo != absent and root != absent and hidden == hidden2 == absent, 'root=%s lo=%s absent=%s hidden=%s,%s' % (root,lo,absent,hidden,hidden2))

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
