"""Disposable macOS only. PF protects exactly the two fixture IPs."""
import concurrent.futures, re
import asyncio, json, os, select, socket, socketserver, subprocess, sys, threading, time
from pathlib import Path
from unittest.mock import patch
src=Path(__file__).resolve().parents[1]/'Sources'
sys.path.insert(0,str(src))
import engine, tun

if sys.argv[1:]==['worker','--transparent']:
    import first_request
    # The disposable Xray uses a fixture config, not an installed profile.
    first_request.proxycheck.managed_pid=lambda *_: int(os.environ['LAB_XRAY'])
    asyncio.run(first_request.main(json.loads(os.environ['LAB_RESTART'])))
    sys.exit()

assert __debug__ and sys.platform=='darwin' and os.getuid()==0
base=Path(sys.argv[1])
assert str(base).endswith('/_temp/gost-lab') and sys.argv[2]=='naghuale/GOST2GO' and sys.argv[3].isdigit()
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import HandshakeCompleted
from aioquic.quic.packet import pull_quic_header
from aioquic.buffer import Buffer
ips=['192.0.2.42','2001:db8:1::42']
tun.BASE=base
tun.MARKER=base/'pending'
cores=base/'Library/Application Support/GOST2GO'
children=[]
path=engine.identity(os.getpid())
assert path.startswith('/')
seen=[]
forbidden=set()
def launch(args,**kw):
    p=subprocess.Popen(args,**kw)
    children.append(p)
    return p
def kill(p):
    if p.poll() is None: p.kill()
    p.wait(timeout=5)
def read(p):
    assert select.select([p.stdout],[],[],8)[0], 'controller event timeout'
    line=p.stdout.readline().strip()
    assert line, 'controller stopped'
    return line
def start(name,cfg):
    dest=base/(name+'.json')
    dest.write_text(json.dumps(cfg))
    p=launch([cores/name/('1.14.9' if name=='sing-box' else '26.11.9')/name,'run','-c',dest],cwd=base)
    time.sleep(.8)
    assert p.poll() is None
    return p
def wait(check):
    for _ in range(60):
        if check(): return
        time.sleep(.1)
    raise AssertionError('state timeout')
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data:=self.request.recv(4096):
            seen.append('tcp')
            self.request.sendall(data)
class UDP(socketserver.BaseRequestHandler):
    conns={}
    def handle(self):
        data,sock=self.request
        if data.startswith(b'datagram'):
            seen.append(data)
            sock.sendto(data,self.client_address)
            return
        seen.append('quic')
        if self.client_address not in self.conns:
            head=pull_quic_header(Buffer(data=data))
            self.conns[self.client_address]=QuicConnection(configuration=servercfg,original_destination_connection_id=head.destination_cid)
        q=self.conns[self.client_address]
        q.receive_datagram(data,self.client_address,time.monotonic())
        for data,addr in q.datagrams_to_send(time.monotonic()): sock.sendto(data,addr)
def datagram(ip,port,quic,allowed,probe=False):
    before=len(seen)
    ok=False
    marker=b'datagram:'+str(port).encode()+b':'+os.urandom(8)
    if not quic and not allowed: forbidden.add(marker)
    with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(1.5 if probe else (3 if allowed else .65))
        s.connect((ip,port))
        try:
            if not quic:
                s.send(marker)
                ok=s.recv(1024)==marker
            else:
                q=QuicConnection(configuration=clientcfg)
                q.connect(s.getpeername(),time.monotonic())
                for _ in range(10):
                    for data,_ in q.datagrams_to_send(time.monotonic()): s.send(data)
                    q.receive_datagram(s.recv(4096),s.getpeername(),time.monotonic())
                    while ev:=q.next_event():
                        if isinstance(ev,HandshakeCompleted): ok=True
                    if ok: break
        except (socket.timeout,ConnectionRefusedError,ConnectionResetError):
            pass
    delta=seen[before:]
    hits=delta.count('quic' if quic else marker)
    print(ip,port,'QUIC' if quic else 'UDP',ok,'matched',hits,'other QUIC',0 if quic else delta.count('quic'))
    assert not forbidden.intersection(seen), 'forbidden UDP payload reached receiver'
    if probe: return ok
    assert ok==allowed and (hits>0)==allowed
def tcp(ip,port):
    s=socket.create_connection((ip,port),timeout=7)
    s.sendall(b'ping')
    return s
def closed(s):
    try: return s.recv(16)==b''
    except (ConnectionResetError,BrokenPipeError): return True
def run(mode,x):
    cfg=tun.full_config('1.1.1.1')
    cfg['log']['level']='debug' if mode=='NO-QUIC' else 'warn'
    inbound=cfg['inbounds'][0]
    inbound['route_address']=[ips[0]+'/32',ips[1]+'/128']
    name=inbound['interface_name']
    ask=mode in ('manual','silent')
    if ask:
        log=base/(mode+'.events')
        log.write_text('')
        args=[str(base/'controller'),str(Path(__file__).resolve()),mode,str(os.getpid()),str(log)]
        control=launch(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
            env={**os.environ,'LAB_XRAY':str(x.pid),'LAB_RESTART':json.dumps(args+['--resume-ask'])})
        port,pin,worker=read(control).split()
        token=tun.application_rules(cfg,json.dumps({path:'ASK'}),'',True,port+':'+pin)
    else:
        tun.application_rules(cfg,json.dumps({path:mode}),'',True)
    scoped='block drop out quick on ! '+name+' proto { tcp udp } from any to { '+', '.join(ips)+' }\n'
    with patch.object(tun,'guard_rules',return_value=scoped): tun.arm_guard(name,'1.1.1.1','443')
    if ask:
        # No credential delivery until the full first second has been sampled.
        # PF already active, including the interval before host routes exist.
        tun.inspect_guard()
        started=time.monotonic()
        def probes(started,duration):
            offsets=[]
            while time.monotonic()-started<duration:
                offsets.append(time.monotonic()-started)
                for ip in ips:
                    af=socket.AF_INET6 if ':' in ip else socket.AF_INET
                    with socket.socket(af,socket.SOCK_DGRAM) as d, socket.socket(af) as t:
                        t.setblocking(False)
                        t.connect_ex((ip,9443))
                        try: d.sendto(b'datagram',(ip,8123))
                        except OSError: pass
                        q=QuicConnection(configuration=clientcfg)
                        q.connect((ip,443),time.monotonic())
                        for data,_ in q.datagrams_to_send(time.monotonic()):
                            try: d.sendto(data,(ip,443))
                            except OSError: pass
                time.sleep(.045)
            return offsets
        before=len(seen)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            sampling=pool.submit(probes,started,3.8)
            time.sleep(.12) # sample physical-route attempts under PF before TUN exists
            sb=start('sing-box',cfg)
            offsets=sampling.result()
        assert offsets[0]<.1 and offsets[-1]>=3 and len(offsets)>=20 and len(seen)==before
        tun.inspect_guard()
        anchor=json.loads((base/'guard.json').read_text())['anchor']
        stats=tun.pf('-a',anchor,'-vvsr')
        blocked=sum(map(int,re.findall(r'Packets:\s*(\d+)',stats)))
        print(mode,'PF blocked packets',blocked)
        assert blocked>0
        print(mode,'first second rounds',sum(t<1 for t in offsets),'startup samples',len(offsets),'first ms',round(offsets[0]*1000),'receiver delta',len(seen)-before)
    else:
        sb=start('sing-box',cfg)
    wait(lambda:all(tun.route_to(ip).get('interface')==name for ip in ips))
    if ask:
        time.sleep(.45) # Drain the final pre-authorization sniff window.
        assert len(seen)==before
        control.stdin.write(json.dumps(dict(paths=[path],token=token))+'\n')
        control.stdin.flush()
        assert read(control)=='armed'
        decision='automatic' if mode=='silent' else 'manual'
        for ip,num,is_quic,allow in [(ips[0],8124,False,False),(ips[1],8444,True,False),
                                     (ips[0],8123,False,True),(ips[1],443,True,True),(ips[0],8443,True,True)]:
            datagram(ip,num,is_quic,allow)
            event=read(control)
            print('ASK',event)
            assert event==('QUIC' if is_quic else 'UDP')+' '+(decision if allow else 'deny')
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            opening=pool.submit(tcp,ips[0],443)
            assert read(control)=='TCP '+decision
            active=opening.result()
            assert active.recv(4)==b'ping'
            before=len(seen)
            pending=pool.submit(tcp,ips[1],9443)
            assert read(control)=='TCP '+decision
            killed=time.monotonic()
            kill(control)
            gap=probes(killed,.48)
            assert gap and len(seen)==before and not log.read_text()
            print(mode,'outage probe rounds',len(gap),'receiver delta',len(seen)-before)
            try: assert closed(pending.result())
            except (ConnectionResetError,BrokenPipeError,ConnectionRefusedError): pass
            assert closed(active)
            active.close()
            assert len(seen)==before
            tun.inspect_guard()
            wait(lambda:'armed' in log.read_text())
            print(mode,'SIGKILL recovered ms',round((time.monotonic()-killed)*1000))
            with tcp(ips[0],443) as fresh: assert fresh.recv(4)==b'ping'
            datagram(ips[0],8123,False,True)
            datagram(ips[1],443,True,True)
            datagram(ips[0],8124,False,False)
            assert log.read_text().splitlines()==['armed','TCP '+decision,'UDP '+decision,'QUIC '+decision,'UDP deny']
        # Only the disposable worker, still holding its original pinned listener.
        assert 'firewall_tun.py worker' in subprocess.check_output(['/bin/ps','-p',worker,'-o','command='],text=True)
        os.kill(int(worker),15)
    else:
        if mode=='NO-QUIC':
            started=time.monotonic()
            for attempt in range(1,9):
                if attempt>1: time.sleep(.5)  # ICMP rejection may return immediately.
                if datagram(ips[0],8123,False,True,probe=True): break
            else: raise AssertionError('no UDP echo in NO-QUIC')
            print('NO-QUIC UDP missed',attempt-1,'echo ms',round((time.monotonic()-started)*1000))
        else:
            datagram(ips[0],8123,False,mode=='PROXY')
        datagram(ips[1],443,True,mode=='PROXY')
        if mode in ('NO-QUIC','PROXY'): datagram(ips[0],8443,True,mode=='PROXY')
    kill(sb)
    wait(lambda:routes()==original)
    tun.release_guard()
    print('PASS',mode)
def routes(): return [tun.route_to(ip) for ip in ips]
os.umask(0o077)
original=routes()
try:
    (base/'cert.cnf').write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
        '[dn]\nCN=fixture.test\n[ext]\nsubjectAltName=DNS:fixture.test\nextendedKeyUsage=serverAuth\n')
    subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config','cert.cnf',
                    '-keyout','key','-out','cert'],cwd=base,check=True,stderr=subprocess.DEVNULL)
    servercfg=QuicConfiguration(is_client=False,alpn_protocols=['fixture'])
    servercfg.load_cert_chain(str(base/'cert'),str(base/'key'))
    clientcfg=QuicConfiguration(is_client=True,alpn_protocols=['fixture'],server_name='fixture.test')
    clientcfg.load_verify_locations(str(base/'cert'))
    t=socketserver.ThreadingTCPServer(('127.0.0.1',0),TCP)
    u=socketserver.UDPServer(t.server_address,UDP)
    for service in (t,u):threading.Thread(target=service.serve_forever,daemon=True).start()
    x=start('xray',dict(log=dict(loglevel='warning'),inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',
        settings=dict(udp=True,ip='127.0.0.1'))],outbounds=[dict(protocol='freedom',sendThrough='127.0.0.1',
        settings=dict(redirect='127.0.0.1:'+str(t.server_address[1])))]))
    for mode in ('PROXY','manual','silent','TCP-ONLY','NO-QUIC'): run(mode,x)
finally:
    for child in reversed(children):kill(child)
    tun.release_guard()
    wait(lambda:routes()==original)
    assert not forbidden.intersection(seen)
    print('PASS cleanup, zero forbidden UDP payloads')
