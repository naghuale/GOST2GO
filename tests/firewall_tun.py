"""Disposable macOS only. PF protects exactly the two fixture IPs."""
import concurrent.futures, re, hashlib
import asyncio, json, os, select, socket, socketserver, subprocess, sys, threading, time
from pathlib import Path
from unittest.mock import patch
src=Path(__file__).resolve().parents[1]/'Sources'
sys.path.insert(0,str(src))
import engine, tun
import fcntl, plistlib, pwd
def setup_lab(root):
    import full_tun, proxycheck
    engine.ROOT=root/'Library/Application Support/GOST2GO'
    tun.MARKER=root/'pending'
    engine.domain='system'
    engine.label=lambda _: 'local.gost2go.firewall.'+os.environ['LAB_ID']
    # The fixture has two local redirects instead of public exit servers.
    def check_pair(previous):
        pair=json.loads((root/'pair.json').read_bytes())
        current=json.loads((engine.ROOT/'xray.json').read_bytes())
        old=json.loads(previous)
        assert current!=old and current in pair and old in pair
        assert json.loads((engine.ROOT/'session.json').read_bytes())==runtime(current)
        assert tun.MARKER.stat().st_uid==0
    def check_runtime(cfg):
        profile=json.loads((engine.ROOT/'xray.json').read_bytes())
        assert profile in json.loads((root/'pair.json').read_bytes())
        assert cfg==runtime(profile)
    full_tun.endpoint=check_runtime
    full_tun.verify_pair=check_pair
    proxycheck.managed_pid=lambda *_:lab_pid()

def runtime(profile):
    port=profile['outbounds'][0]['settings']['servers'][0]['port']
    cfg=dict(log=dict(loglevel='warning'),inbounds=profile['inbounds'],outbounds=[
        dict(protocol='freedom',sendThrough='127.0.0.1',settings=dict(redirect='127.0.0.1:'+str(port)))])

    if globals().get('fault') in ('doh','dot'):
        cfg['outbounds'].append(dict(protocol='freedom',tag='backup',sendThrough='127.0.0.1',
            settings=dict(redirect='127.0.0.1:'+str(endpoints[2][1]))))
        cfg['routing']=dict(rules=[dict(type='field',ip=['9.9.9.9/32'],outboundTag='backup')])
    return cfg

def job():
    return engine.domain+'/'+engine.label('xray')

def lab_pid():
    # Match the 2.5 fixture's per-flow executable check. Refresh from launchd on PID changes.
    previous=getattr(lab_pid,'cached',0)
    if previous and engine.identity(previous)==str(engine.ROOT/'xray/26.11.9/xray'):
        return previous
    info=engine.call('/bin/launchctl','print',job(),timeout=3)
    pid=int(re.search(r'(?m)^\s*pid = (\d+)\s*$',info).group(1))
    assert engine.identity(pid)==str(engine.ROOT/'xray/26.11.9/xray')
    lab_pid.cached=pid
    return pid

def unload():
    engine.call('/bin/launchctl','bootout',job())
    wait(lambda:subprocess.run(['/bin/launchctl','print',job()],capture_output=True).returncode!=0)

def boot():
    cfg=runtime(json.loads((cores/'xray.json').read_bytes()))
    engine.save(cores/'session.json',cfg)
    (cores/'session.json').chmod(0o644)
    engine.call('/bin/launchctl','bootstrap','system',cores/'xray.plist')
    engine.wait_ready('xray',exe,cfg)
    return lab_pid()

def smart():
    import profile_switch
    selected=subprocess.check_output([base/'smart'],text=True).strip()
    assert selected=='b.test'
    def probe(raw):
        port=profile_server(json.loads(raw))
        with socket.create_connection(('127.0.0.1',port),timeout=2) as s:
            s.sendall(b'test')
            assert s.recv(4)==b'test'
        return dict(ip='127.0.0.1',ms=1)
    def profile_server(profile):
        return profile['outbounds'][0]['settings']['servers'][0]['port']
    with (cores/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        profile_switch.switch(cores,selected,True,lambda raw:validate(raw),probe,
                              unload,boot)
    print('SMART selected',selected,'launchd PID',lab_pid())

def validate(raw):
    assert json.loads(raw)==profiles[1]
    engine.call(exe,'run','-test','-config',base/'candidate.json')

if sys.argv[1:3]==['worker','--transparent']:
    import first_request
    # The disposable Xray uses a fixture config, not an installed profile.
    if os.environ.get('LAB_SOAK')=='1':
        fixture=Path(os.environ['LAB_FIXTURE'])
        assert str(fixture).endswith('/_temp/gost-lab')
        setup_lab(fixture)
    pid=int(os.environ['LAB_XRAY'])
    if os.environ.get('LAB_SOAK')!='1': first_request.proxycheck.managed_pid=lambda *_: pid if (engine.identity(pid) or '').endswith('/xray') else None
    asyncio.run(first_request.main(json.loads(os.environ['LAB_RESTART'])))
    sys.exit()

assert __debug__ and sys.platform=='darwin' and os.getuid()==0
import resource
count=int(sys.argv[4])
fault=sys.argv[5] if len(sys.argv)>5 else None
quick=fault[6:] if fault in ('quick-manual','quick-silent') else None
if quick:
    assert os.uname().machine=='arm64'
    fault=None
assert fault in (None,"manual","silent","privacy","rtc","doh","dot")
if fault in ('privacy','rtc','doh','dot'):
    assert os.uname().machine=='arm64'
    sys.path.insert(0,str(src.parent/'tests'))
    import privacy_ice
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
guard_control=None

def stop_guard():
    global guard_control
    if not guard_control: return
    control,worker=guard_control
    if control.poll() is None:
        control.stdin.write('stop\n')
        control.stdin.flush()
        control.wait(timeout=10)
    wait(lambda:not engine.identity(int(worker)))
    guard_control=None
    print('STOP supervisor gone before launchd unload')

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
    p=launch([cores/name/('1.14.9' if name=='sing-box' else '26.11.9')/name,'run','-c',dest],cwd=base,
        env={**os.environ,**(tun.ask_environment(cfg) if name=='sing-box' and fault else {})})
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
                # Only denied probes begin with !. Keep the hour-long log bounded.
                if data.startswith(b'!'): seen.append(b'!deny')
                elif data==b'ping': seen.append('tcp')
                if data in (b'old!',b'new!'):
                    assert w.get_extra_info('sockname')[1]==endpoints[int(data==b'new!')][1]
                w.write(data)
                await w.drain()
        finally: w.close()
    srv=loop.run_until_complete(asyncio.start_server(echo,'127.0.0.1',0,backlog=128))
    threading.Thread(target=loop.run_forever,daemon=True).start()
    return srv.sockets[0].getsockname()

class UDP(socketserver.BaseRequestHandler):
    conns={}
    exit_ports={}
    mutex=threading.Lock()
    def handle(self):
        with self.mutex: self.dispatch()
    def dispatch(self):
        data,sock=self.request
        if fault in ('privacy','rtc'):
            reply=privacy_ice.response(data,endpoints.index(self.server.server_address))
            if reply: sock.sendto(reply,self.client_address)
            return
        if data.startswith(b'datagram'):
            if data.startswith(b'datagram:stream:'):
                origins[data]=self.client_address
            seen.append(data)
            sock.sendto(data,self.client_address)
            return
        head=pull_quic_header(Buffer(data=data),host_cid_length=8)
        seen.append(('quic',head.destination_cid))
        q=self.conns.get(head.destination_cid)
        if q is None:
            if len(data)<1200: return
            q=QuicConnection(configuration=servercfg,original_destination_connection_id=head.destination_cid)
            self.conns[head.destination_cid]=q
        q.receive_datagram(data,self.client_address,time.monotonic())
        while event:=q.next_event():
            if isinstance(event,StreamDataReceived):
                self.exit_ports[event.data]=sock.getsockname()[1]
                q.send_stream_data(event.stream_id,event.data,end_stream=event.end_stream)
        for data,addr in q.datagrams_to_send(time.monotonic()): sock.sendto(data,addr)
        for cid in q._host_cids: self.conns[cid.cid]=q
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
                marker=('quic',q.original_destination_connection_id)
                if not allowed: forbidden.add(marker)
                for _ in range(10):
                    for data,_ in q.datagrams_to_send(time.monotonic()): s.send(data)
                    q.receive_datagram(s.recv(4096),s.getpeername(),time.monotonic())
                    while ev:=q.next_event():
                        if isinstance(ev,HandshakeCompleted): ok=True
                    if ok: break
        except (socket.timeout,ConnectionRefusedError,ConnectionResetError):
            pass
    delta=seen[before:]
    hits=delta.count(marker)
    if not probe: print(ip,port,'QUIC' if quic else 'UDP',ok,'matched',hits,'background',len(delta)-hits)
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
        self.gaps=[]
        self.times=[]
        self.last_sent=self.last_echo=self.exit_port=0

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
                self.exit_port=UDP.exit_ports.pop(marker)
                self.last_sent=started
                now=time.monotonic()
                if self.last_echo: self.gaps.append(1000*(now-self.last_echo))
                self.last_echo=now
                self.echoes+=1
                self.times.append(1000*(time.monotonic()-started))
                return True
        return False

def process_sample(pids):
    rows=subprocess.check_output(['/bin/ps','-p',','.join(map(str,pids.values())),
        '-o','pid=,%cpu=,rss='],text=True,env={**os.environ,'LC_ALL':'C'},timeout=5)
    return {int(pid):(float(cpu),int(rss)/1024) for pid,cpu,rss in map(str.split,rows.splitlines())}

def measure(pids,samples,last,missing,phase):
    for attempt in range(3):
        for role in ('watcher','handler'):
            fresh=last(role)
            if fresh and fresh!=pids[role]:
                print('REPLACED',role,pids[role],fresh,flush=True)
                pids[role]=fresh
        try: data=process_sample(pids)
        except (OSError,subprocess.SubprocessError): data={}
        absent={role:pid for role,pid in pids.items() if pid not in data}
        if not absent: break
        if not attempt: print('RECHECK',phase,absent,flush=True)
        time.sleep(.05)
    if absent:
        missing.update(absent)
        print('MISSING',phase,absent,flush=True)
    # Keep partial samples, but never treat absent processes as zero CPU/RSS.
    current={name:data[pid] for name,pid in pids.items() if pid in data}
    if not absent: current['sum']=tuple(map(sum,zip(*current.values())))
    samples.append(current)
    print('RESOURCE',phase,json.dumps({k:[pids[k],cpu,round(rss,3)]
          for k,(cpu,rss) in current.items() if k!='sum'},separators=(',',':')),flush=True)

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
    assert closed_count==len(flows)

def recovery_soak(mode,log,worker,control,x,sb):
    def last(key):
        rows=[line for line in log.read_text().splitlines() if line.startswith(key+' ')]
        return int(rows[-1].split()[1]) if rows else 0
    def open_flow(i):
        s=tcp(ips[i%2],443)
        assert s.recv(4)==b'ping'
        return s
    def continuous(session):
        while time.monotonic()<end:
            assert session.exchange(12),'lost QUIC echo'
            time.sleep(.1)
    def pulses(deadline,stop=None):
        rounds=0
        while time.monotonic()<deadline and (stop is None or not stop.is_set()):
            payload=rounds.to_bytes(4,'big')
            for s in flows: s.sendall(payload)
            for s in flows: assert s.recv(4,socket.MSG_WAITALL)==payload
            rounds+=1
            time.sleep(.25)
        return rounds
    journal=(base/'guard.json').read_bytes()
    def protected():
        assert (base/'guard.json').read_bytes()==journal
        tun.inspect_guard()
    def denied():
        for ip in ips:
            marker=b'datagram:outage:'+os.urandom(8)
            forbidden.add(marker)
            with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM) as d:
                d.sendto(marker,(ip,8124))
    import telemetry
    def totals():
        data=dict(rx=11,tx=17)
        telemetry.add_relay(data,lab_pid())
        return data.get('relay',{})
    # Sample the private relay independently of PF inspections and fault injection.
    # No addresses, file paths or relay secrets are logged.
    finished=threading.Event()
    def chart(start,epoch,initial_pid):
        n=0
        while not finished.is_set():
            now=time.monotonic()
            data=None
            try:
                core=last('coreReady') or initial_pid
                sample=dict(rx=0,tx=0)
                if engine.identity(core)==str(exe):
                    telemetry.add_relay(sample,core)
                if 'relay' not in sample:
                    sample=telemetry.relay_snapshot()
                    core=1  # Separate series, same verified relay epoch.
                if 'relay' in sample:
                    assert sample['relay']['epoch']==epoch
                    data=(core,sample['rx'],sample['tx'])
            except (OSError,ValueError,AttributeError,subprocess.SubprocessError):
                pass
            print('SCOPE',round((now-start)*1000),*(data or (0,0,0)),flush=True)
            n+=1
            finished.wait(max(.01,start+2*n-time.monotonic()))
        return n

    def audit():
        forbidden.add(b'!deny')
        for ip in ips:
            try:
                with socket.create_connection((ip,8124),timeout=2) as stream:
                    stream.sendall(b'!deny')
                    assert closed(stream)
            except (ConnectionResetError,BrokenPipeError,ConnectionRefusedError,socket.timeout): pass
            datagram(ip,8124,False,False)
            datagram(ip,8444,True,False)
        assert not forbidden.intersection(seen)

    # The TCP load generator and both QUIC clients share the fixture's GIL.
    sys.setswitchinterval(.001)
    all_samples=[]
    missing={}
    sessions=[]
    end=float('inf')
    since=None
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        flows=[]
        jobs=[]
        try:
            audits=0
            for fault,duration in [('watcher',600),('xray',900),('smart',1200),('steady',900)]:
                pids=dict(supervisor=int(worker),watcher=last('watcher'),handler=last('handler'),
                          controller=control.pid,xray=lab_pid(),tun=sb.pid)
                if not flows:
                    initial={name:last(name) for name in ('exitPID','keeper')}
                pids.update(initial)
                if last('exitPID')!=initial['exitPID']:
                    pids.update(nextExit=last('exitPID'),nextKeeper=last('keeper'))
                assert all(pids.values())
                if not flows:
                    flows=list(pool.map(open_flow,range(count)))
                wait(lambda:totals().get('rx',0)>=4*count)
                baseline=totals()
                if not sessions: epoch=baseline['epoch']
                assert baseline['epoch']==epoch
                print(mode,fault,'established TCP',len(flows),'refill ms',round((time.monotonic()-since)*1000) if since else 0)
                if not jobs:
                    sessions=[Session(ips[0],8443),Session(ips[1],443)]
                    for q in sessions: assert q.exchange(6)
                    jobs=[pool.submit(continuous,q) for q in sessions]
                    start=time.monotonic()
                    plot=pool.submit(chart,start,epoch,pids["xray"])
                samples=[]
                deadline=time.monotonic()+duration
                tcp_job=pool.submit(pulses,deadline)
                probe=None
                while time.monotonic()<deadline:
                    measure(pids,samples,last,missing,fault)
                    if len(samples)%30==1:
                        protected()
                        if probe: probe.result()
                        probe=pool.submit(audit)
                        audits+=1
                        for task in jobs+[tcp_job]:
                            if task.done(): task.result()
                        print('remaining',mode,fault,round(deadline-time.monotonic()),'RSS',round(samples[-1]['sum'][1],2) if 'sum' in samples[-1] else 'partial')
                    time.sleep(min(2,max(0,deadline-time.monotonic())))
                rounds=tcp_job.result()
                probe.result()
                print('LOAD',mode,fault,duration,'TCP rounds',rounds,'samples',len(samples),
                      'peak gaps so far',*[round(max(q.gaps)) for q in sessions])
                assert rounds>=duration//3 and len(samples)>=duration//4
                wait(lambda:all(totals().get(k,0)>=baseline[k]+4*count*rounds for k in ('rx','tx')))
                current=totals()
                assert current['epoch']==epoch
                print('TRAFFIC',mode,fault,'RX TX',current['rx'],current['tx'])
                all_samples.extend(samples)
                protected()
                if fault=='steady': break
                pid=pids.get(fault,pids['xray'])
                if fault=='watcher':
                    cmd=subprocess.check_output(['/bin/ps','-p',str(pid),'-o','ppid=,command='],text=True)
                    assert cmd.split()[0]==worker and cmd.strip().endswith('/ask_sentinel.py '+str(pids['xray']))
                else: assert pid==lab_pid()
                since=time.monotonic()
                stop=threading.Event()
                live=pool.submit(pulses,since+20,stop)
                if fault=='smart': smart()
                else: os.kill(pid,9)
                denied()
                inspection=pool.submit(protected)
                key='watcher' if fault=='watcher' else 'coreReady'
                wait(lambda:last(key) not in (0,pid))
                ready=round(1000*(time.monotonic()-since))
                with tcp(ips[0],443) as s:
                    assert s.recv(4)==b'ping'
                    if fault=='smart':
                        s.sendall(b'new!')
                        assert s.recv(4)==b'new!'
                first=round(1000*(time.monotonic()-since))
                inspection.result()
                for q in sessions:
                    if jobs[sessions.index(q)].done(): jobs[sessions.index(q)].result()
                    wait(lambda:q.last_sent>since and q.last_echo>q.last_sent)
                print('RECOVERY',mode,fault,'ready/TCP/QUIC cumulative ms',ready,first,round(1000*(time.monotonic()-since)))
                if fault=='watcher':
                    watcher_ms=max(ready,first)
                else:
                    assert lab_pid()==last('coreReady')!=pid
                stop.set()
                print('during fault rounds',live.result())
                for s in flows: s.sendall(b'old!')
                for s in flows: assert s.recv(4,socket.MSG_WAITALL)==b'old!'
                print('SURVIVED',fault,'TCP on A',len(flows),
                      'peak gaps so far',*[round(max(q.gaps)) for q in sessions])
                if fault=='smart':
                    wait(lambda:all(q.exit_port==endpoints[1][1] for q in sessions))
                    assert last('exitPID')!=initial['exitPID']
                    print('SMART fresh TCP and both QUIC on B')
                for ip in ips:
                    datagram(ip,8124,False,False)
                    datagram(ip,8444,True,False)
                protected()
            finished.set()
            elapsed=time.monotonic()-start
            ticks=plot.result()
            print('SOAK seconds/ticks/audits',round(elapsed,2),ticks,audits)
            assert elapsed>=3600 and ticks>=1790 and audits>=45
            end=0
            for task in jobs: task.result()
            for q in sessions:
                assert q.handshakes==1 and q.echoes>=3600
                times=sorted(q.times[1:])
                print('QUIC session',mode,q.peer[0],'handshakes',q.handshakes,'echoes',q.echoes,
                      'first/p95/max ms',round(q.times[0]),round(times[int(.95*len(times))]),round(max(times)),
                      'max echo gap ms',round(max(q.gaps),2))
            cmd=subprocess.check_output(['/bin/ps','-p',worker,'-o','ppid=,command='],text=True)
            assert cmd.split()[0]==str(control.pid) and cmd.split()[-3:]==['worker','--transparent','--guarded']
            protected()
            os.kill(int(worker),9)
            control.wait(timeout=8)
            check_tcp_after(flows)
            wait(lambda:not totals())
            wait(lambda:all(not engine.identity(pids[k]) for k in
                ('supervisor','exitPID','keeper','nextExit','nextKeeper','watcher','handler')))
            protected()
            before=len(seen)
            for ip in ips:
                try:
                    with tcp(ip,443) as s: assert closed(s)
                except (ConnectionResetError,BrokenPipeError,ConnectionRefusedError,socket.timeout): pass
                datagram(ip,8123,False,False)
                datagram(ip,443,True,False)
            assert len(seen)==before
            print('SUPERVISOR killed, children gone, receiver delta 0')
        finally:
            finished.set()
            end=0
            for s in flows: s.close()
            for q in sessions: q.sock.close()
    decisions=log.read_text().splitlines()
    kind='manual' if mode=='manual' else 'automatic'
    assert decisions.count('TCP '+kind)>=count and decisions.count('QUIC '+kind)==2
    print('DENIED TCP UDP QUIC',*[decisions.count(net+' deny') for net in ('TCP','UDP','QUIC')])
    assert all(net+' deny' in decisions for net in ('TCP','UDP','QUIC'))
    for key in sorted(set().union(*all_samples)):
        cpu,rss=zip(*(s[key] for s in all_samples if key in s))
        print('METRIC',mode,key,'CPU avg/max RSS MiB avg/max',
              *(round(v,2) for v in (sum(cpu)/len(cpu),max(cpu),sum(rss)/len(rss),max(rss))))
    assert not forbidden.intersection(seen)
    protected()
    assert lab_pid()==last('coreReady')
    print('RESOURCE coverage',sum('sum' in s for s in all_samples),len(all_samples))
    assert not missing, ('Persistent PID loss',missing)
    assert watcher_ms<=1000 and all(max(q.gaps)<=1000 for q in sessions), 'Watcher/TCP or QUIC exceeded 1 second'


def run(mode,x):
    global guard_control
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
            env={**os.environ,'LAB_QUICK':quick or '','LAB_FIXTURE':str(base),'LAB_SOAK':str(int(bool(fault))),'LAB_XRAY':str(x.pid),'LAB_RESTART':json.dumps(args+['--resume-ask'])})
        port,pin,worker=read(control).split()
        if fault: guard_control=control,worker
        token=tun.application_rules(cfg,json.dumps({path:'ASK'}),'',True,port+':'+pin)
    else:
        tun.application_rules(cfg,json.dumps({path:mode}),'',True)
    if fault in ('manual','silent'):
        # The fixture has no physical uplink. Track the actual relay interface
        # so a runner default-interface refresh cannot reset all local flows.
        assert not cfg['route'].get('auto_detect_interface')
        cfg['route']['default_interface']='lo0'
        print('SOAK relay interface lo0')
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
            try:
                recovery_soak(mode,log,worker,control,x,sb)
            finally:
                stop_guard()
                # Exercise normal stop even after an assertion or injected SIGKILL.
                if lab_pid():
                    clean=launch(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                        env={**os.environ,'LAB_FIXTURE':str(base),'LAB_SOAK':'1','LAB_XRAY':str(lab_pid()),'LAB_RESTART':'null'})
                    _,_,cleanup_pid=read(clean).split()
                    guard_control=clean,cleanup_pid
                    clean.stdin.write(json.dumps(dict(paths=[path],token=token))+'\n')
                    clean.stdin.flush()
                    assert read(clean)=='armed'
                    stop_guard()
                    assert clean.returncode==0
                    print('PASS orderly supervisor shutdown')
        elif quick:
            decision='automatic' if mode=='silent' else 'manual'
            for ip,num,is_quic in [(ips[0],8123,False),(ips[1],8443,True)]:
                net='QUIC' if is_quic else 'UDP'
                for step in ('blocked','extended','expired'):
                    if step=='expired': time.sleep(2.2)
                    allow=step=='expired'
                    datagram(ip,num,is_quic,allow)
                    event=read(control)
                    print('QUICK',mode,step,event)
                    assert event==net+' '+(decision if allow else 'deny')
                    tun.inspect_guard()
            assert 'firewall_tun.py worker' in subprocess.check_output(['/bin/ps','-p',worker,'-o','command='],text=True)
            os.kill(int(worker),15)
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
own_job=False
try:
    (base/'cert.cnf').write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
        '[dn]\nCN=fixture.test\n[ext]\nsubjectAltName=DNS:fixture.test\nextendedKeyUsage=serverAuth\n')
    subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config','cert.cnf',
                    '-keyout','key','-out','cert'],cwd=base,check=True,stderr=subprocess.DEVNULL)
    servercfg=QuicConfiguration(is_client=False,alpn_protocols=['fixture'])
    servercfg.load_cert_chain(str(base/'cert'),str(base/'key'))
    clientcfg=QuicConfiguration(is_client=True,alpn_protocols=['fixture'],server_name='fixture.test')
    clientcfg.load_verify_locations(str(base/'cert'))
    if fault in ('doh','dot'):
        import dns_tun
        endpoints=dns_tun.endpoints(sys.modules[__name__],with_backup=True)
    else:
        endpoints=[echo_server(),echo_server()]
    for endpoint in ([] if fault in ('rtc','doh','dot') else endpoints):
        u=socketserver.UDPServer(endpoint,UDP)
        threading.Thread(target=u.serve_forever,daemon=True).start()
    if fault:
        os.environ['LAB_ID']=sys.argv[3]+fault
        setup_lab(base)
        exe=cores/'xray/26.11.9/xray'
        engine.save(exe.parent/'hash.json',dict(xray=hashlib.sha256(exe.read_bytes()).hexdigest()))
        engine.save(cores/'xray/state.json',dict(pin='26.11.9'))
        profiles=[]
        (cores/'profiles').mkdir(exist_ok=True)
        for host,endpoint in zip(['a.test','b.test'],endpoints):
            profile=dict(inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',
                 settings=dict(udp=True,ip='127.0.0.1'))],outbounds=[dict(protocol='socks',
                 settings=dict(servers=[dict(address=host,port=endpoint[1])]))])
            profiles.append(profile)
            engine.save(cores/'profiles'/(host+'.json'),profile)
        engine.save(base/'pair.json',profiles)
        engine.save(base/'candidate.json',runtime(profiles[1]))
        engine.save(cores/'xray.json',profiles[0])
        username=pwd.getpwuid(exe.stat().st_uid).pw_name
        assert exe.stat().st_uid>0
        plist=cores/'xray.plist'
        plist.write_bytes(plistlib.dumps(dict(Label=engine.label('xray'),UserName=username,
            ProgramArguments=[str(exe),'run','-config',str(cores/'session.json')],
            WorkingDirectory=str(exe.parent),RunAtLoad=True,ThrottleInterval=1)))
        plist.chmod(0o600)
        assert subprocess.run(['/bin/launchctl','print',job()],capture_output=True).returncode!=0
        own_job=True
        from types import SimpleNamespace
        if fault in ('doh','dot'):
            boot()
            dns_tun.check(sys.modules[__name__])
        elif fault in ('privacy','rtc'):
            boot()
            privacy_ice.check(sys.modules[__name__])
        else:
            run(fault,SimpleNamespace(pid=boot()))
    else:
        config=dict(log=dict(loglevel='warning'),inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',
            settings=dict(udp=True,ip='127.0.0.1'))],outbounds=[dict(protocol='freedom',sendThrough='127.0.0.1',
            settings=dict(redirect='127.0.0.1:'+str(endpoints[0][1])))])
        x=start('xray',config)
        for mode in ([quick] if quick else ['NO-QUIC','PROXY','TCP-ONLY','manual','silent']): run(mode,x)
finally:
    try:
        try: stop_guard()
        finally:
            for child in reversed(children): kill(child)
    finally:
        try:
            if own_job and subprocess.run(['/bin/launchctl','print',job()],capture_output=True).returncode==0:
                with (cores/'lock').open('a') as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX)
                    unload()
        finally:
            tun.release_guard()
            wait(lambda:routes()==original)
    assert not forbidden.intersection(seen)
    print('PASS cleanup, zero forbidden UDP or QUIC probes')
