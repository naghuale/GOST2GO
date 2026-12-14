"""Private, tagged responders for the integrated Watch.app test."""
import http.server, os, socket, socketserver, threading
import time

class Speed(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass

    def do_GET(self):
        assert self.path=='/__down?bytes=4194304'
        slow=self.server.load.slow==self.server.tag
        print('SMART download',self.server.tag,'delayed',slow)
        if slow: time.sleep(3)
        self.send_response(200)
        self.send_header('Content-Length','4194304')
        self.end_headers()
        self.wfile.write(bytes(4194304))

    def do_POST(self):
        assert self.path=='/__up' and int(self.headers['Content-Length'])==1048576
        assert len(self.rfile.read(1048576))==1048576
        self.server.load.uploads[self.server.tag]+=1
        self.send_response(200)
        self.end_headers()

class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        if data[4:8]==bytes.fromhex('2112a442') and len(data)==20:
            self.server.load.stun[self.server.tag]+=1
            # Drop every fourth quality probe on the impaired path only.
            if self.server.tag==self.server.load.slow and self.server.load.stun[self.server.tag]%4==0:
                return
            reply=bytes([1,1])+data[2:]
        elif data.startswith(b'G2UDP202'):
            reply=data[:10]+self.server.tag+data[11:]
        elif data[12:22]==b'\x04leak\x04test':
            family=data[-4:-2]
            address=bytes([192,0,2,self.server.tag[0]]) if family==b'\0\1' else bytes.fromhex('20010db8')+bytes(11)+self.server.tag
            reply=data[:2]+bytes.fromhex('81800001000100000000')+data[12:]+bytes.fromhex('c00c')+family+bytes.fromhex('00010000000000')+bytes([len(address)])+address
        else: return
        if len(data)!=20:
            ident=int.from_bytes(data[8:10] if data.startswith(b'G2UDP202') else data[:2],'big')
            with self.server.load.lock:
                self.server.load.received.setdefault(ident,[]).append(self.server.tag)
        sock.sendto(reply,self.client_address)

def attach(load,tag,match):
    web=http.server.ThreadingHTTPServer(('127.0.0.1',0),Speed)
    web.socket=load.tls.wrap_socket(web.socket,server_side=True)
    udp=socketserver.UDPServer(('127.0.0.1',0),Datagram)
    for service in (web,udp):
        service.tag=tag
        service.load=load
        load.auxiliary.append(service)
        threading.Thread(target=service.serve_forever,daemon=True).start()
    def rule(ips,port,service):
        return dict(ip_cidr=ips,port=port,action='route',outbound='echo',
                    override_address='127.0.0.1',override_port=service.server_address[1])
    quic=[dict(ip_cidr=[cidr],port=8443,network='udp',action='route',outbound='echo',
               override_address='127.0.0.1',override_port=29441+2*i+int(tag==b'B'))
          for i,cidr in enumerate(match)]
    return quic+[dict(rule(match,443,udp),network='udp'),rule(['127.0.0.1/32'],24444,web),rule(['127.0.0.1/32'],3478,udp),rule(match,53,udp)]

def datagrams(load,ip,mode):
    v6=':' in ip
    family=socket.AF_INET6 if v6 else socket.AF_INET
    base=(mode*2+int(v6)+1)*6000
    count=0
    while not load.stopped.wait(.25):
        count+=1
        assert count<6000
        ident=base+count
        token=ident.to_bytes(2,'big')
        if mode==2:
            q=b'G2UDP202'+token+b'-'+os.urandom(117)
        else:
            q=token+bytes.fromhex('01000001000000000000')+b'\x04leak\x04test\x03g2g\0\0'+bytes([28 if v6 else 1])+b'\0\1'
        when=time.monotonic()
        port=None
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            try:
                if mode==1:
                    sock.bind(('::' if v6 else '0.0.0.0',(31000 if v6 else 26000)+count))
                sock.settimeout(1)
                sock.connect((ip,443 if mode==2 else 53))
                port=sock.getsockname()[1]
                sock.send(q)
                reply=sock.recv(512)
                if mode==2:
                    key=reply[10:11] if reply[:10]==q[:10] and reply[11:]==q[11:] else b'corrupt'
                else:
                    key=reply[-1:] if reply[:2]==token and reply[12:len(q)]==q[12:] else b'corrupt'
                if key not in (b'A',b'B'): key=b'corrupt'
            except OSError:
                print('Datagram timeout or socket error',ident,round(time.monotonic()-when,3),flush=True)
                key=b'failed'
        with load.lock:
            (load.automatic_dns,load.dns,load.udp)[mode][key,ip]+=1
            load.sent[ident]=(mode,ip,key,when,port)


def report(load):
    import collections
    stats=collections.Counter()
    last={}
    for ident,(mode,ip,key,when,port) in sorted(load.sent.items(),key=lambda item:item[1][3]):
        prev=last.get((ip,mode==2,port))
        last[ip,mode==2,port]=when
        seen=load.received.get(ident,[])
        status='ok' if seen==[key] else ('no-server' if not seen else 'no-client') if key==b'failed' else 'invalid'
        stats[mode,status]+=1
        if status!='ok':
            print('LOSS',ident,mode,ip,seen[:3],status,round(when-load.start_time,3),'port reuse interval',round(when-prev,3) if prev else None)
    print('DATAGRAM results',dict(stats))
    assert all(stats[m,'invalid']==0 for m in range(3))
    assert all(load.udp[tag,ip]>0 for tag in (b'A',b'B') for ip in ('192.0.2.42','2001:db8:1::42'))
