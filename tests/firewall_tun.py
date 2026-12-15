"""Disposable macOS only. PF protects exactly the two fixture IPs."""
import concurrent.futures, re
import asyncio, json, os, select, socket, socketserver, subprocess, sys, threading, time
from pathlib import Path
from unittest.mock import patch
src=Path(__file__).resolve().parents[1]/'Sources'
sys.path.insert(0,str(src))
import engine, tun

if sys.argv[1:3]==['worker','--transparent']:
    import first_request
    # The disposable Xray uses a fixture config, not an installed profile.
    pid=int(os.environ['LAB_XRAY'])
    first_request.proxycheck.managed_pid=lambda *_: pid if (engine.identity(pid) or '').endswith('/xray') else None
    asyncio.run(first_request.main(json.loads(os.environ['LAB_RESTART'])))
    sys.exit()

assert __debug__ and sys.platform=='darwin' and os.getuid()==0
import resource
count=int(sys.argv[4])
fault=sys.argv[5] if len(sys.argv)>5 else None
assert fault in (None,"watcher","xray")
assert count in (216,500)
soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
if soft<4096: resource.setrlimit(resource.RLIMIT_NOFILE,(4096,hard))
base=Path(sys.argv[1])
assert str(base).endswith('/_temp/gost-lab') and sys.argv[2]=='naghuale/GOST2GO' and sys.argv[3].isdigit()
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import HandshakeCompleted,StreamDataReceived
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
origins={}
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
def echo_server():
    loop=asyncio.new_event_loop()
    async def echo(r,w):
        try:
            while data:=await r.read(4096):
                seen.append('tcp')
                w.write(data)
                await w.drain()
        finally: w.close()
    srv=loop.run_until_complete(asyncio.start_server(echo,'127.0.0.1',0,backlog=128))
    threading.Thread(target=loop.run_forever,daemon=True).start()
    return srv.sockets[0].getsockname()

class UDP(socketserver.BaseRequestHandler):
    conns={}
    def handle(self):
        data,sock=self.request
        if data.startswith(b'datagram'):
            if data.startswith(b'datagram:stream:'):
                origins[data]=self.client_address
            seen.append(data)
            sock.sendto(data,self.client_address)
            return
        seen.append('quic')
        if self.client_address not in self.conns:
            head=pull_quic_header(Buffer(data=data))
            self.conns[self.client_address]=QuicConnection(configuration=servercfg,original_destination_connection_id=head.destination_cid)
        q=self.conns[self.client_address]
        q.receive_datagram(data,self.client_address,time.monotonic())
        while event:=q.next_event():
            if isinstance(event,StreamDataReceived):
                q.send_stream_data(event.stream_id,event.data,end_stream=event.end_stream)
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
    if not probe: print(ip,port,'QUIC' if quic else 'UDP',ok,'matched',hits,'other QUIC',0 if quic else delta.count('quic'))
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
def soak(mode,log,watcher):
    def active():
        return [int(line.split()[1]) for line in log.read_text().splitlines() if line.startswith('handler ')]
    def verified(pid):
        args=subprocess.check_output(['/bin/ps','-p',str(pid),'-o','ppid=,command='],text=True).split()
        return args[0]==watcher and args[-3:]==['worker','--transparent','--handler']
    def open_flow(i):
        s=tcp(ips[i%2],443)
        assert s.recv(4)==b'ping'
        return s
    def udp(slot):
        prefix=b'datagram:stream:'+mode.encode()+bytes([slot])
        af=socket.AF_INET6 if slot%2 else socket.AF_INET
        with socket.socket(af,socket.SOCK_DGRAM) as sock:
            sock.connect((ips[slot%2],8123))
            sock.settimeout(3)
            seq=0
            peers=set()
            misses=0
            while time.monotonic()<end:
                data=prefix+seq.to_bytes(4,'big')
                seq+=1
                sock.send(data)
                try:
                    if sock.recv(256)!=data: misses+=1
                    else: peers.add(origins[data])
                except OSError: misses+=1
                time.sleep(.075)
            return seq,misses,len(peers)
    def tcp_rounds():
        rounds=0
        while time.monotonic()<end:
            payload=rounds.to_bytes(4,'big')
            for s in flows: s.sendall(payload)
            for s in flows:
                buf=b''
                while len(buf)<4:
                    part=s.recv(4-len(buf))
                    assert part,'TCP connection closed'
                    buf+=part
                assert buf==payload
            rounds+=1
            time.sleep(.25)
        return rounds
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        flows=list(pool.map(open_flow,range(count)))
        print(mode,'established TCP',len(flows))
        end=time.monotonic()+120
        tcp_test=pool.submit(tcp_rounds)
        streams=[pool.submit(udp,i) for i in range(4)]
        try:
            for offset in (25,70):
                time.sleep(max(0,end-120+offset-time.monotonic()))
                assert not tcp_test.done() and all(not job.done() for job in streams)
                pid=active()[-1]
                assert verified(pid)
                tun.inspect_guard()
                started=time.monotonic()
                os.kill(pid,9)
                fresh=pool.submit(datagram,ips[0],8123,False,True)
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as denied:
                    marker=b'datagram:outage:'+os.urandom(8)
                    forbidden.add(marker)
                    denied.sendto(marker,(ips[0],8124))
                with tcp(ips[0],443) as s: assert s.recv(4)==b'ping'
                elapsed=round((time.monotonic()-started)*1000)
                fresh.result()
                assert active()[-1]!=pid and verified(active()[-1])
                print(mode,'handler SIGKILL to TCP echo ms',elapsed)
                datagram(ips[0],8124,False,False)
                datagram(ips[1],443,True,True)
                tun.inspect_guard()
            rounds=tcp_test.result()
            results=[job.result() for job in streams]
            print(mode,'120s TCP',len(flows),'rounds',rounds,'UDP (sent,misses,peers)',results)
            assert rounds>=50 and all(n>=500 and lost==0 and peers==1 for n,lost,peers in results)
            assert log.read_text().splitlines().count('offline')==2
            assert log.read_text().splitlines().count('UDP deny')>=3
        finally:
            end=0
            for s in flows: s.close()

class Session:
    def __init__(self,ip,port):
        self.sock=socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM)
        self.sock.connect((ip,port))
        self.peer=self.sock.getpeername()
        self.q=QuicConnection(configuration=clientcfg)
        self.q.connect(self.peer,time.monotonic())
        self.handshakes=self.echoes=0
        self.longest=0

    def exchange(self,timeout):
        started=time.monotonic()
        marker=os.urandom(16)
        self.q.send_stream_data(0,marker)
        received=b''
        while time.monotonic()<started+timeout:
            for data,_ in self.q.datagrams_to_send(time.monotonic()):
                self.sock.send(data)
            due=min(self.q.get_timer() or started+timeout,started+timeout)
            self.sock.settimeout(max(.001,due-time.monotonic()))
            try:
                data=self.sock.recv(65535)
            except socket.timeout:
                timer=self.q.get_timer()
                if timer is not None and timer<=time.monotonic():
                    self.q.handle_timer(time.monotonic())
                continue
            self.q.receive_datagram(data,self.peer,time.monotonic())
            while event:=self.q.next_event():
                if isinstance(event,HandshakeCompleted): self.handshakes+=1
                if isinstance(event,StreamDataReceived):
                    assert event.stream_id==0
                    received+=event.data
            assert marker.startswith(received)
            if marker==received:
                assert self.handshakes==1
                self.echoes+=1
                self.longest=max(self.longest,time.monotonic()-started)
                return True
        return False

def measure(pids,samples):
    rows=subprocess.check_output(['/bin/ps','-axo','pid=,%cpu=,rss='],text=True,env={**os.environ,'LC_ALL':'C'})
    data={int(pid):(float(cpu),int(rss)/1024) for pid,cpu,rss in map(str.split,rows.splitlines())}
    current={name:data[pid] for name,pid in pids.items()}
    current['sum']=tuple(map(sum,zip(*current.values())))
    samples.append(current)

def check_tcp_after(flows):
    import selectors
    closed_count=0
    with selectors.DefaultSelector() as sel:
        for s in flows:
            s.setblocking(False)
            try: s.sendall(b'post')
            except (ConnectionResetError,BrokenPipeError,ConnectionAbortedError):
                closed_count+=1
                continue
            sel.register(s,selectors.EVENT_READ)
        deadline=time.monotonic()+3
        while sel.get_map() and time.monotonic()<deadline:
            for key,_ in sel.select(max(0,deadline-time.monotonic())):
                assert closed(key.fileobj),'unexpected TCP data after failure'
                sel.unregister(key.fileobj)
                closed_count+=1
    print('TCP closed',closed_count,'unanswered',len(flows)-closed_count)

def failure_soak(mode,log,worker,control,x,sb):
    def open_flow(i):
        s=tcp(ips[i%2],443)
        assert s.recv(4)==b'ping'
        return s
    def continuous(session):
        while time.monotonic()<end:
            assert session.exchange(4),'lost QUIC echo'
            time.sleep(.1)
    def pulses():
        rounds=0
        while time.monotonic()<end:
            payload=rounds.to_bytes(4,'big')
            for s in flows: s.sendall(payload)
            for s in flows: assert s.recv(4,socket.MSG_WAITALL)==payload
            rounds+=1
            time.sleep(.25)
        return rounds
    handler=int(next(line.split()[1] for line in log.read_text().splitlines() if line.startswith('handler ')))
    pids=dict(watcher=int(worker),handler=handler,controller=control.pid,xray=x.pid,tun=sb.pid)
    samples=[]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        flows=list(pool.map(open_flow,range(count)))
        print(mode,fault,'established TCP',len(flows))
        sessions=[Session(ips[0],8443),Session(ips[1],443)]
        try:
            for q in sessions: assert q.exchange(5)
            end=time.monotonic()+120
            jobs=[pool.submit(continuous,q) for q in sessions]
            tcp_job=pool.submit(pulses)
            while time.monotonic()<end:
                measure(pids,samples)
                time.sleep(min(2,max(0,end-time.monotonic())))
            rounds=tcp_job.result()
            for job in jobs: job.result()
            print(mode,fault,'120s TCP rounds',rounds,'samples',len(samples))
            assert rounds>=50 and len(samples)>=45
            for key in samples[0]:
                cpu,rss=zip(*(s[key] for s in samples))
                print('METRIC',mode,fault,key,'CPU avg/max RSS MiB avg/max',
                      *(round(v,2) for v in (sum(cpu)/len(cpu),max(cpu),sum(rss)/len(rss),max(rss))))
            for q in sessions:
                assert q.exchange(3) and q.echoes>=500
                print('QUIC session',mode,fault,q.peer[0],'handshakes',q.handshakes,'echoes',q.echoes,'max ms',round(1000*q.longest))
            decisions=log.read_text().splitlines()
            kind='manual' if mode=='manual' else 'automatic'
            assert decisions.count('TCP '+kind)==count and decisions.count('QUIC '+kind)==2
            tun.inspect_guard()
            if fault=='watcher':
                cmd=subprocess.check_output(['/bin/ps','-p',worker,'-o','command='],text=True)
                assert cmd.strip().endswith('firewall_tun.py worker --transparent')
                os.kill(int(worker),9)
                control.wait(timeout=5)
            else:
                kill(x)
            print(mode,fault,'SIGKILL')
            before=len(seen)
            check_tcp_after(flows)
            for q in sessions:
                try: assert not q.exchange(1)
                except (ConnectionRefusedError,ConnectionResetError,BrokenPipeError): pass
            for ip in ips:
                with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET) as s:
                    s.settimeout(1)
                    try:
                        s.connect((ip,443))
                        s.sendall(b'post')
                        assert closed(s)
                    except (socket.timeout,ConnectionRefusedError,ConnectionResetError,BrokenPipeError): pass
                datagram(ip,8123,False,False)
                datagram(ip,443,True,False)
            tun.inspect_guard()
            print(mode,fault,'post-crash receiver delta',len(seen)-before)
            assert len(seen)==before
        finally:
            end=0
            for s in flows: s.close()
            for q in sessions: q.sock.close()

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
            env={**os.environ,'LAB_SOAK':str(int(bool(fault))),'LAB_XRAY':str(x.pid),'LAB_RESTART':json.dumps(args+['--resume-ask'])})
        port,pin,worker=read(control).split()
        token=tun.application_rules(cfg,json.dumps({path:'ASK'}),'',True,port+':'+pin)
    else:
        tun.application_rules(cfg,json.dumps({path:mode}),'',True)
    ready=tun.ProcessReady(cfg)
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
    print(mode,'interface discovery ms after bootstrap check',ready.wait())
    wait(lambda:all(tun.route_to(ip).get('interface')==name for ip in ips))
    if ask:
        time.sleep(.45) # Drain the final pre-authorization sniff window.
        assert len(seen)==before
        control.stdin.write(json.dumps(dict(paths=[path],token=token))+'\n')
        control.stdin.flush()
        assert read(control)=='armed'
        if fault:
            wait(lambda:'handler ' in log.read_text())
            failure_soak(mode,log,worker,control,x,sb)
            if fault=='xray':
                # Controller reads stdin only during bootstrap. Stop its fixture child directly.
                cmd=subprocess.check_output(['/bin/ps','-p',worker,'-o','ppid=,command='],text=True)
                assert cmd.split()[0]==str(control.pid) and cmd.strip().endswith('firewall_tun.py worker --transparent')
                os.kill(int(worker),15)
                control.wait(timeout=5)
        else:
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
                assert log.read_text().splitlines()[1:]==['armed','TCP '+decision,'UDP '+decision,'QUIC '+decision,'UDP deny']
            soak(mode,log,worker)
            # Only the disposable worker, still holding its original pinned listener.
            assert 'firewall_tun.py worker' in subprocess.check_output(['/bin/ps','-p',worker,'-o','command='],text=True)
            os.kill(int(worker),15)
    else:
        datagram(ips[0],8123,False,mode in ('PROXY','NO-QUIC'))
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
    endpoint=echo_server()
    u=socketserver.UDPServer(endpoint,UDP)
    threading.Thread(target=u.serve_forever,daemon=True).start()
    config=dict(log=dict(loglevel='warning'),inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',
        settings=dict(udp=True,ip='127.0.0.1'))],outbounds=[dict(protocol='freedom',sendThrough='127.0.0.1',
        settings=dict(redirect='127.0.0.1:'+str(endpoint[1])))])
    x=start('xray',config)
    modes=('manual','silent') if fault else ('NO-QUIC','PROXY','TCP-ONLY','manual','silent')
    for mode in modes:
        if x.poll() is not None:
            assert fault=='xray'
            x=start('xray',config)
        run(mode,x)
finally:
    for child in reversed(children):kill(child)
    tun.release_guard()
    wait(lambda:routes()==original)
    assert not forbidden.intersection(seen)
    print('PASS cleanup, zero forbidden UDP payloads')
