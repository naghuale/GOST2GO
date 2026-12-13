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
            reply=bytes([1,1])+data[2:]
        elif data[12:22]==b'\x04leak\x04test':
            family=data[-4:-2]
            address=bytes([192,0,2,self.server.tag[0]]) if family==b'\0\1' else bytes.fromhex('20010db8')+bytes(11)+self.server.tag
            reply=data[:2]+bytes.fromhex('81800001000100000000')+data[12:]+bytes.fromhex('c00c')+family+bytes.fromhex('00010000000000')+bytes([len(address)])+address
        else: return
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
    return [rule(['127.0.0.1/32'],24444,web),rule(['127.0.0.1/32'],3478,udp),rule(match,53,udp)]

def dns(load,ip,isolated):
    counter=load.dns if isolated else load.automatic_dns
    port=31000 if ':' in ip else 26000
    family=socket.AF_INET6 if ':' in ip else socket.AF_INET
    while not load.stopped.wait(.25):
        q=os.urandom(2)+bytes.fromhex('01000001000000000000')+b'\x04leak\x04test\0\0'+bytes([28 if ':' in ip else 1])+b'\0\1'
        port+=1
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            if isolated:
                sock.bind(('::' if ':' in ip else '0.0.0.0',port))
            try:
                sock.settimeout(1)
                sock.connect((ip,53))
                sock.send(q)
                reply=sock.recv(512)
                key=reply[-1:] if reply[:2]==q[:2] and reply[12:len(q)]==q[12:] and reply[-1:] in (b'A',b'B') else b'corrupt'
            except OSError:
                key=b'failed'
                print('DNS miss',ip,'isolated' if isolated else 'automatic',sock.getsockname()[1])
        with load.lock: counter[key,ip]+=1
