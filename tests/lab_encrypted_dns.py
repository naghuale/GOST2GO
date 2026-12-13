"""Private certificate, two test IPs, no installation of system trust roots."""
import http.client
import os
import socket
import ssl
import subprocess
import tempfile


def contexts():
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with tempfile.TemporaryDirectory() as work:
        with open(os.path.join(work,'lab.cnf'),'w') as f:
            f.write('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                    '[dn]\nCN=resolver.test\n[ext]\nsubjectAltName=DNS:resolver.test\n'
                    'extendedKeyUsage=serverAuth\n')
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes',
                        '-days','1','-config','lab.cnf','-keyout','key','-out','cert'],
                       cwd=work,check=True,timeout=15,stderr=subprocess.DEVNULL)
        server.load_cert_chain(os.path.join(work,'cert'),os.path.join(work,'key'))
        client.load_verify_locations(os.path.join(work,'cert'))
    return server,client


def framed(packet):
    return len(packet).to_bytes(2,'big')+packet


def respond(sock,ctx,zone):
    with ctx.wrap_socket(sock,server_side=True) as tls, tls.makefile('rb') as stream:
        prefix=stream.read(2)
        if prefix==b'PO':
            assert stream.readline(256)==b'ST /dns-query HTTP/1.1\r\n'
            size=int(http.client.parse_headers(stream)['Content-Length'])
            assert 0<size<=512
            reply=zone.reply(stream.read(size))
            tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: '+
                        str(len(reply)).encode()+b'\r\nConnection: close\r\n\r\n'+reply)
        else:
            size=int.from_bytes(prefix,'big')
            assert 0<size<=512
            tls.sendall(framed(zone.reply(stream.read(size))))


def request(ip,port,ctx,zone):
    qtype=28 if ':' in ip else 1
    labels=('q'+os.urandom(5).hex()+'.'+zone.zone).split('.')
    query=os.urandom(2)+bytes.fromhex('01000001000000000000')
    query+=b''.join(bytes([len(part)])+part.encode() for part in labels)+bytes([0,0,qtype,0,1])
    with socket.create_connection((ip,port),timeout=1.5) as raw, ctx.wrap_socket(raw,server_hostname='resolver.test') as tls:
        if port==443:
            tls.sendall(b'POST /dns-query HTTP/1.1\r\nHost: resolver.test\r\nContent-Type: application/dns-message\r\nContent-Length: '+
                        str(len(query)).encode()+b'\r\n\r\n'+query)
            response=http.client.HTTPResponse(tls)
            response.begin()
            assert response.status==200 and response.getheader('Content-Type')=='application/dns-message'
            answer=response.read()
        else:
            tls.sendall(framed(query))
            with tls.makefile('rb') as stream:
                answer=stream.read(int.from_bytes(stream.read(2),'big'))
        address=socket.inet_pton(socket.AF_INET6 if qtype==28 else socket.AF_INET,zone.answers[qtype])
        assert answer[:2]==query[:2] and answer[12:len(query)]==query[12:] and answer.endswith(address)
