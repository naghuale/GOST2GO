"""One unique supplemental resolver, only during a live GitHub TUN test."""
import ctypes as C, select
import os, re, socket, struct, subprocess, sys
from pathlib import Path

class Zone:
    def __init__(self):
        self.zone='g2g-'+os.urandom(8).hex()+'.test'
        self.seen=set()
        self.answers={1:'192.0.2.77',28:'2001:db8:1::77'}

    def reply(self,data):
        if len(data)<17 or data[4:6]!=b'\0\1': return
        pos=12
        labels=[]
        while pos<len(data) and 0<data[pos]<=63:
            end=pos+1+data[pos]
            labels.append(data[pos+1:end].lower())
            pos=end
        if pos+5>len(data) or data[pos]!=0: return
        name=b'.'.join(labels)
        if not name.endswith(b'.'+self.zone.encode()): return
        kind,cls=struct.unpack('!HH',data[pos+1:pos+5])
        if kind not in self.answers or cls!=1: return
        self.seen.add((name,kind))
        raw=socket.inet_pton(socket.AF_INET if kind==1 else socket.AF_INET6,self.answers[kind])
        return (data[:2]+bytes.fromhex('81800001000100000000')+data[12:pos+5]+
                struct.pack('!HHHIH',0xc00c,kind,1,0,len(raw))+raw)

    def verify(self,addr,wait):
        assert addr=='192.0.2.42' and sys.platform=='darwin'
        folder=Path('/etc/resolver')
        created=not folder.exists()
        folder.mkdir(exist_ok=True)
        path=folder/self.zone
        def state():
            text=subprocess.check_output(['/usr/sbin/scutil','--dns'],text=True,timeout=4)
            return any(self.zone in section and addr in section for section in re.split(r'resolver #',text))
        with path.open('x') as out:
            out.write('nameserver '+addr+'\ntimeout 2\n')
        try:
            wait(state)
            for k,ip in self.answers.items():
                host='q'+str(k)+'.'+self.zone
                code='import socket,sys; print(socket.getaddrinfo(sys.argv[1],0,int(sys.argv[2]),socket.SOCK_STREAM)[0][4][0])'
                family=socket.AF_INET if k==1 else socket.AF_INET6
                value=subprocess.check_output(['/usr/bin/python3','-I','-c',code,host+'.',str(int(family))],
                                              timeout=12,text=True).strip()
                if k==28 and value=='::ffff:'+self.answers[1]:
                    assert (host.encode(),1) in self.seen
                    print('INFO getaddrinfo returned mapped A for AF_INET6')
                else:
                    assert value==ip and (host.encode(),k) in self.seen
                    print('PASS macOS getaddrinfo',k,ip)
            explicit='explicit.'+self.zone
            assert aaaa(explicit+'.')==self.answers[28]
            assert (explicit.encode(),28) in self.seen
            print('PASS macOS DNSServiceQueryRecord AAAA')
        finally:
            path.unlink()
            if created: folder.rmdir()
            wait(lambda:not state())
            print('PASS supplemental DNS removed')


def aaaa(host):
    # Explicit record query through mDNSResponder even on IPv4-only hosts.
    lib=C.CDLL('/usr/lib/libdns_sd.dylib')
    ref=C.c_void_p()
    result=[]
    callback=C.CFUNCTYPE(None,C.c_void_p,C.c_uint32,C.c_uint32,C.c_int32,C.c_char_p,
                         C.c_uint16,C.c_uint16,C.c_uint16,C.c_void_p,C.c_uint32,C.c_void_p)
    @callback
    def answer(_,flags,index,error,name,kind,cls,size,data,ttl,context):
        if not error and kind==28 and cls==1 and size==16 and data:
            result.append(socket.inet_ntop(socket.AF_INET6,C.string_at(data,16)))
    assert lib.DNSServiceQueryRecord(C.byref(ref),0,0,host.encode(),28,1,answer,None)==0
    try:
        fd=lib.DNSServiceRefSockFD(ref)
        assert fd>=0 and select.select([fd],[],[],8)[0]
        assert lib.DNSServiceProcessResult(ref)==0 and result
        return result[0]
    finally:
        lib.DNSServiceRefDeallocate(ref)
