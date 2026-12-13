"""Loopback-only HTTPS via a disposable Xray and a single-target SOCKS relay."""
import json
from pathlib import Path
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import profile_probe as probe

HOST = '127.0.0.1'


class Download(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == '/upload'
        assert int(self.headers['Content-Length']) == probe.UPLOAD_SIZE
        assert len(self.rfile.read(probe.UPLOAD_SIZE)) == probe.UPLOAD_SIZE
        self.send_response(200)
        self.send_header('Content-Length','0')
        self.end_headers()

    def do_GET(self):
        size = probe.SIZE if self.path == '/full' else 128
        self.send_response(200)
        self.send_header('Content-Length', str(size))
        self.end_headers()
        self.wfile.write(bytes(size))


class Relay(socketserver.StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        def read(n):
            data = b''
            while len(data) < n:
                part = self.request.recv(n - len(data))
                if not part:
                    raise EOFError
                data += part
            return data
        self.request.settimeout(5)
        assert read(1) == b'\x05'
        assert 0 in read(read(1)[0])
        self.request.sendall(b'\x05\x00')
        header = read(4)
        if header == bytes([5,3,0,1]):
            read(6)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                udp.bind((HOST,0))
                self.request.sendall(bytes([5,0,0,1])+socket.inet_aton(HOST)+udp.getsockname()[1].to_bytes(2,'big'))
                while True:
                    ready = select.select([udp,self.request],[],[],4)[0]
                    if udp not in ready:
                        return
                    packet,peer = udp.recvfrom(1024)
                    assert packet[:10] == bytes([0,0,0,1])+socket.inet_aton(HOST)+(3478).to_bytes(2,'big')
                    assert len(packet) == 30 and packet[10:12] == bytes([0,1])
                    self.server.datagrams += 1
                    if self.server.datagrams not in (4,8):
                        udp.sendto(packet[:10]+bytes([1,1])+packet[12:],peer)
            return
        assert header == bytes([5,1,0,1])
        assert socket.inet_ntoa(read(4)) == HOST
        assert int.from_bytes(read(2),'big') == https.server_port
        with socket.create_connection(https.server_address, timeout=5) as remote:
            self.server.hits += 1
            self.request.sendall(b'\x05\x00\x00\x01' + bytes(6))
            while True:
                ready = select.select([self.request,remote],[],[],5)[0]
                if not ready:
                    return
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    (remote if src is self.request else self.request).sendall(data)


with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer((HOST,0),Download) as https, \
        socketserver.ThreadingTCPServer((HOST,0),Relay) as relay:
    pem = work + '/local.pem'
    key = work + '/key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
                    '-keyout',key,'-out',pem], check=True, stderr=subprocess.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem,key)
    https.socket = ctx.wrap_socket(https.socket,server_side=True)
    relay.hits = relay.datagrams = 0
    probe.UPLOAD_URL = f'https://{HOST}:{https.server_port}/upload'
    probe.link_quality.STUN = (HOST,3478)
    for server in (https,relay):
        threading.Thread(target=server.serve_forever,daemon=True).start()
    engine = probe.engine
    exe = engine.verified('xray',json.loads((engine.ROOT/'xray'/'state.json').read_text())['pin'])
    original = probe.child

    def with_ca(args, **opts):
        if args[0] == '/usr/bin/curl':
            assert args[-1].startswith(f'https://{HOST}:{https.server_port}/')
            args[-1:-1] = ['--cacert',pem]
        return original(args,**opts)

    probe.child = with_ca
    raw = json.dumps(dict(outbounds=[dict(protocol='socks',settings=dict(
        servers=[dict(address=HOST,port=relay.server_address[1])]))])).encode()
    for path in ('full','short','cancel'):
        probe.SPEED_URL = f'https://{HOST}:{https.server_port}/{path}'
        try:
            result = probe.measure(raw,exe,lambda:path == 'cancel',speed=True)
            assert result.get('upload',0) > 0, result
            assert relay.datagrams == 12 and result.get('udpReceived') == 10 and 'jitter' in result, (relay.datagrams,result)
            assert path == 'full' and result['mbps'] > 0 and result['ms'] >= 0
        except probe.Failure as exc:
            assert (path,str(exc)) in [('short','download'),('cancel','cancelled')], (path,str(exc))
    assert relay.hits == 3
    for server in (relay,https):
        server.shutdown()
    print('PASS Xray → local SOCKS → HTTPS, 4 MiB down, 1 MiB up, 10/12 STUN replies, jitter, short response, cancellation')
