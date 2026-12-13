"""One unique supplemental resolver, only during a live GitHub TUN test."""
import ctypes as C, select, threading, time
import os, re, socket, struct, subprocess, sys
from pathlib import Path

class Zone:
    def __init__(self):
        self.parent='g2g-'+os.urandom(8).hex()+'.test'
        self.zone='primary.'+self.parent
        self.drop=False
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

    def verify(self,addr,wait,failover=False):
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
            assert record(explicit+'.',28)==self.answers[28]
            assert (explicit.encode(),28) in self.seen
            print('PASS macOS DNSServiceQueryRecord AAAA')
            if failover:
                self.outage(folder,wait)
        finally:
            path.unlink()
            if created: folder.rmdir()
            wait(lambda:not state())
            print('PASS supplemental DNS removed')


    def outage(self,folder,wait):
        # A separate, more general resolver is a canary, never an upstream.
        parent=folder/self.parent
        trap=Zone()
        trap.zone=self.parent
        stop=threading.Event()
        errors=[]
        def registered():
            text=subprocess.check_output(['/usr/sbin/scutil','--dns'],text=True,timeout=4)
            return any(line.split(':',1)[-1].strip()==self.parent for line in text.splitlines())
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1',0))
            sock.settimeout(.2)
            def serve():
                while not stop.is_set():
                    try:
                        data,peer=sock.recvfrom(4096)
                    except socket.timeout: continue
                    try:
                        reply=trap.reply(data)
                        if reply: sock.sendto(reply,peer)
                    except Exception as exc:
                        errors.append(type(exc).__name__)
                        return
            t=threading.Thread(target=serve,daemon=True)
            t.start()
            with parent.open('x') as out:
                out.write('nameserver 127.0.0.1\nport %d\ntimeout 2\n'%sock.getsockname()[1])
            try:
                wait(registered)
                for stage in ('before','outage','after'):
                    self.drop=stage=='outage'
                    for k,ip in self.answers.items():
                        host=stage+str(k)+'.'+(self.zone if self.drop else self.parent)
                        result=record(host+'.',k)
                        key=(host.encode(),k)
                        if self.drop:
                            assert key in self.seen and not result and key not in trap.seen,(stage,k,result)
                        else:
                            assert result==ip and key in trap.seen,(stage,k)
                        print('DNS canary',stage,k,'ok')
                self.drop=False
                for k,ip in self.answers.items():
                    host='restored'+str(k)+'.'+self.zone
                    assert record(host+'.',k)==ip and (host.encode(),k) in self.seen
                time.sleep(2)
                assert not any(n.endswith(b'.'+self.zone.encode()) for n,_ in trap.seen)
                assert not errors and t.is_alive()
                print('PASS system DNS silent primary A AAAA, no parent fallback, restored')
            finally:
                self.drop=False
                parent.unlink()
                stop.set()
                t.join(2)
                wait(lambda:not registered())
                print('PASS parent resolver removed')


def record(host,qtype):
    # Explicit record query through mDNSResponder even on IPv4-only hosts.
    lib=C.CDLL(None)
    ref=C.c_void_p()
    result=[]
    callback=C.CFUNCTYPE(None,C.c_void_p,C.c_uint32,C.c_uint32,C.c_int32,C.c_char_p,
                         C.c_uint16,C.c_uint16,C.c_uint16,C.c_void_p,C.c_uint32,C.c_void_p)
    @callback
    def answer(_,flags,index,error,name,kind,cls,size,data,ttl,context):
        if not error and kind==qtype and cls==1 and size==(16 if kind==28 else 4) and data:
            result.append(socket.inet_ntop(socket.AF_INET6 if kind==28 else socket.AF_INET,C.string_at(data,size)))
    assert lib.DNSServiceQueryRecord(C.byref(ref),0,0,host.encode(),qtype,1,answer,None)==0
    try:
        fd=lib.DNSServiceRefSockFD(ref)
        assert fd>=0
        if not select.select([fd],[],[],8)[0]: return None
        assert lib.DNSServiceProcessResult(ref)==0
        return result[0] if result else None
    finally:
        lib.DNSServiceRefDeallocate(ref)
