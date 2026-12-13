"""One unique supplemental resolver, only during a live GitHub TUN test."""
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
                print("resolver observation",k,value,"seen",[(h.split(b".")[0],t) for h,t in self.seen])
                assert value==ip and (host.encode(),k) in self.seen
                print('PASS macOS getaddrinfo',k,ip)
        finally:
            path.unlink()
            if created: folder.rmdir()
            wait(lambda:not state())
            print('PASS supplemental DNS removed')
