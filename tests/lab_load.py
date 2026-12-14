"""One loopback responder per SOCKS server. Validate the path by echoing a nonce."""
import collections, os, socket, socketserver, threading, time
from pathlib import Path

targets=('192.0.2.42','2001:db8:1::42')
size=16384

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            with self.request.makefile('rb') as stream:
                data=stream.read(size)
                if len(data)==size:
                    self.request.sendall(self.server.tag+data)
        except OSError:
            pass

class Load:
    def __init__(self):
        self.received={}
        self.sent={}
        self.udp=collections.Counter()
        self.auxiliary=[]
        self.slow=b'A'
        self.dns=collections.Counter()
        self.automatic_dns=collections.Counter()
        self.stun=collections.Counter()
        self.uploads=collections.Counter()
        self.count=collections.Counter()
        self.stopped=threading.Event()
        self.servers=[]
        self.ports=[]
        self.threads=[]
        self.lock=threading.Lock()
        self.last={}
        self.gaps=collections.Counter()

    def rules(self,port):
        server=socketserver.ThreadingTCPServer(('127.0.0.1',0),Echo)
        server.tag=b'AB'[len(self.servers):len(self.servers)+1]
        self.servers.append(server)
        self.ports.append(str(port))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        match=dict(ip_cidr=[targets[0]+'/32',targets[1]+'/128'],port=443)
        extra=[]
        if hasattr(self,'tls'):
            from smart_load import attach
            extra=attach(self,server.tag,match['ip_cidr'])
        return extra+[dict(**match,action='route',outbound='echo',
                     override_address='127.0.0.1',override_port=server.server_address[1])]

    def worker(self,ip):
        while not self.stopped.wait(.15):
            data=os.urandom(size)
            try:
                with socket.create_connection((ip,443),timeout=2) as s, s.makefile('rb') as stream:
                    s.sendall(data)
                    reply=stream.read(size+1)
                if not reply: raise EOFError()
                key=reply[:1] if reply[1:]==data and reply[:1] in (b'A',b'B') else b'corrupt'
            except (OSError,EOFError) as err:
                if self.auxiliary: print('TCP miss',ip,type(err).__name__,round(time.monotonic()-self.start_time,3))
                key=b'failed'
            with self.lock:
                self.count[key,ip]+=1
                if key in (b'A',b'B'):
                    now=time.monotonic()
                    self.gaps[ip]=max(self.gaps[ip],now-self.last.get(ip,now))
                    self.last[ip]=now

    def publish_ports(self):
        path=Path.home()/'ports'
        path.with_suffix('.tmp').write_text(','.join(self.ports))
        path.with_suffix('.tmp').replace(path)
        for _ in range(50):
            if (Path.home()/'pair-marker').exists(): break
            time.sleep(.1)
        assert (Path.home()/'pair-marker').exists()

    def start(self):
        self.publish_ports()
        if self.auxiliary:
            from smart_load import datagrams
            self.start_time=time.monotonic()
            for ip in targets:
                for mode in range(3):
                    t=threading.Thread(target=datagrams,args=(self,ip,mode),daemon=True)
                    self.threads.append(t)
                    t.start()
        for ip in targets*2:
            t=threading.Thread(target=self.worker,args=(ip,),daemon=True)
            self.threads.append(t)
            t.start()

    def phase(self,tag):
        with self.lock:
            before=self.count.copy()
            prior=self.dns.copy()
        time.sleep(7)
        with self.lock:
            delta=self.count-before
            dns_delta=self.dns-prior
        if self.auxiliary:
            print('DNS',tag,dict(dns_delta))
            assert all(dns_delta[tag,ip]>=5 for ip in targets)
            assert all(key in (tag,b'failed') for key,ip in dns_delta)
        print('LOAD',tag,dict(delta))
        assert all(delta[tag,ip]>=10 for ip in targets)
        assert not any(k not in (tag,b'failed') for k,ip in delta)

    def close(self):
        self.stopped.set()
        for t in self.threads: t.join(5)
        for server in self.servers+self.auxiliary:
            server.shutdown()
            server.server_close()
        if self.auxiliary:
            from smart_load import report
            report(self)
            print('UDP totals',dict(self.udp))
            print('DNS automatic control',dict(self.automatic_dns))
            assert all(self.automatic_dns[tag,ip]>0 for tag in (b'A',b'B') for ip in targets)
            assert not any(key==b'corrupt' for key,ip in self.automatic_dns)
            print('DNS totals',dict(self.dns),'STUN',dict(self.stun),'uploads',dict(self.uploads))
            assert not any(key==b'corrupt' for key,ip in self.dns)
            assert all(self.uploads[tag]==8 and self.stun[tag]>=80 for tag in (b'A',b'B'))
        print('LOAD totals',dict(self.count),'longest interval between replies',dict(self.gaps))
        if self.auxiliary:
            assert all(all(tag in (b'A',b'B') for tag,ip in counter)
                       for counter in (self.automatic_dns,self.dns,self.udp)), 'Smart datagram loss'
            assert all(tag in (b'A',b'B') for tag,ip in self.count), 'Smart TCP loss'
        assert not any(t.is_alive() for t in self.threads)
        assert not any(k==b'corrupt' for k,ip in self.count)
