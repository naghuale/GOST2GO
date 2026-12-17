"""Only on disposable arm64 runners. Local authenticated DoT/DoH, no public resolver."""
import concurrent.futures, json, os, select, signal, socket, socketserver, ssl, struct, threading, time
import privacy_ice,re
import base64,contextlib,plistlib,pwd,subprocess

def exact(s,n):
    data=b''
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk: raise EOFError()
        data+=chunk
    return data

def frame(data):
    return struct.pack('!H',len(data))+data

def record(s):
    return exact(s,int.from_bytes(exact(s,2),'big'))

def reply(query,index):
    end=query.index(b'\0',12)+5
    kind=query[end-4:end-2]
    assert kind in (b'\0\1',b'\0\x1c')
    value=socket.inet_pton(socket.AF_INET,'192.0.2.'+str(10+index)) if kind==b'\0\1' else socket.inet_pton(socket.AF_INET6,'2001:db8::'+str(10+index))
    if kind==b'\0\1' and query[12:end].lower()[18:21]==b'g2g':
        value=socket.inet_aton('192.0.2.42')
    if kind==b'\0\x1c' and query[12:end].lower()[18:21]==b'g2g':
        value=socket.inet_pton(socket.AF_INET6,'2001:db8:1::42')
    return query[:2]+b'\x81\x80\0\1\0\1\0\0\0\0'+query[12:end]+b'\xc0\x0c'+kind+b'\0\1\0\0\0\0'+frame(value)

class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        srv=self.server
        raw=self.request
        raw.settimeout(4)
        try:
            if raw.recv(1,socket.MSG_PEEK)!=b'\x16':
                if exact(raw,4)==b'test': raw.sendall(b'test') # Smart health check
                else: srv.invalid+=1
                return
            with srv.ctx.wrap_socket(raw,server_side=True) as conn:
                if srv.https: self.http(conn)
                else:
                    while True: conn.sendall(frame(self.answer(record(conn))))
        except (OSError,EOFError): pass

    def answer(self,data):
        srv=self.server
        question=data[12:data.index(b'\0',12)].lower()
        if question.endswith(b'\x04home\x04arpa'):
            srv.local_hits+=1
            raise EOFError()
        # A temporary system default can also receive unrelated runner traffic.
        # Do not log, resolve, or synthesize successful replies for it.
        if not question.endswith(b'\x04test'):
            return data[:2]+b'\x81\x83\0\1'+bytes(6)+data[12:data.index(b'\0',12)+5]
        if srv.down.is_set():
            srv.refused+=1
            raise EOFError()
        value=reply(data,srv.index)
        srv.answers+=1
        return value

    def http(self,conn):
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import DataReceived,RequestReceived,StreamEnded
        h=H2Connection(config=H2Configuration(client_side=False))
        h.initiate_connection()
        conn.sendall(h.data_to_send())
        requests={}
        while chunk:=conn.recv(16384):
            for e in h.receive_data(chunk):
                if isinstance(e,RequestReceived):
                    headers=dict(e.headers)
                    assert headers[b':method']==b'POST' and headers[b':path']==b'/dns-query'
                    requests[e.stream_id]=b''
                elif isinstance(e,DataReceived):
                    requests[e.stream_id]+=e.data
                    h.acknowledge_received_data(e.flow_controlled_length,e.stream_id)
                elif isinstance(e,StreamEnded):
                    value=self.answer(requests.pop(e.stream_id))
                    h.send_headers(e.stream_id,[(b':status',b'200'),(b'content-type',b'application/dns-message')])
                    h.send_data(e.stream_id,value,end_stream=True)
            conn.sendall(h.data_to_send())

def endpoints(lab,with_backup=False):
    lab.resolvers=[]
    for index in range(3 if with_backup else 2):
        srv=socketserver.ThreadingTCPServer(('127.0.0.1',0),Resolver)
        srv.daemon_threads=True
        srv.index=index
        srv.invalid=srv.answers=srv.refused=srv.local_hits=0
        srv.down=threading.Event()
        srv.https=lab.fault=='doh'
        srv.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.ctx.load_cert_chain(lab.base/'cert',lab.base/'key')
        if srv.https: srv.ctx.set_alpn_protocols(['h2'])
        lab.resolvers.append(srv)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
    return [s.server_address for s in lab.resolvers]

def query(ip,tcp,timeout,token=None):
    v6=':' in ip
    qid=os.urandom(2)
    name=b'\x10'+(token or os.urandom(8).hex()).encode()+b'\x04test\0'
    request=qid+struct.pack('!5H',256,1,0,0,0)+name+struct.pack('!HH',28 if v6 else 1,1)
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip,53))
            sock.sendall(frame(request) if tcp else request)
            data=record(sock) if tcp else sock.recv(4096)
        except (OSError,EOFError): return None
    assert data[:2]==qid and len(data)>=12 and data[2]&128
    if data[3]&15:
        assert data[6:8]==b'\0\0'
        return None
    # The DNS engine may re-encode names, flags and TTLs. Check the actual RR.
    assert data[4:8]==b'\0\1\0\1' and data[12:len(request)]==request[12:]
    rr=data[len(request):]
    if rr.startswith(b'\xc0\x0c'): rr=rr[2:]
    else:
        assert rr.startswith(name)
        rr=rr[len(name):]
    assert rr[:4]==request[-4:]
    size=16 if v6 else 4
    for i in range(3):
        if rr[8:10+size]==reply(request,i)[-size-2:]: return i
    raise AssertionError('unexpected DNS answer')

@contextlib.contextmanager
def ingress(lab,interface,dual=False,ipv4=False):
    # Independent of the sing-box log. Keep only randomized fixture labels
    # and question types in memory. Never print packet data or create a pcap.
    lab.wait(lambda:all(r.get('interface')==interface for r in lab.routes()))
    pattern=re.compile(rb'\b(AAAA|A)\? ([a-f0-9]{16}\.g2g[a-f0-9]{12}\.test)\.',re.I)
    seen=set()
    with subprocess.Popen(['/usr/sbin/tcpdump','-p','-l','-nn','-t','-K','-s','256','-i',interface,
                           ('ip and dst host '+lab.ips[0] if ipv4 else '(dst host '+lab.ips[0]+' or dst host '+lab.ips[1]+')' if dual
                            else 'ip6 and dst host '+lab.ips[1])+' and udp dst port 53'],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'LC_ALL':'C'}) as proc:
        def read():
            for line in proc.stdout:
                m=pattern.search(line)
                if m: seen.add((m[2].decode().lower(),m[1].decode().upper()))
        worker=threading.Thread(target=read,daemon=True)
        worker.start()
        def verify(names,kind,label):
            required={(n,kind) for n in names}
            end=time.monotonic()+1
            while not required<=seen and time.monotonic()<end: time.sleep(.025)
            print('DNS TUN IPv4' if ipv4 else 'DNS TUN dual' if dual else 'DNS TUN IPv6',label,kind,'seen',len(required & seen),'of',len(required))
            return proc.poll() is None and required<=seen
        try:
            lab.ingress=verify
            # select() cannot see a second line already buffered by readline().
            startup=b''
            while b'listening on' not in startup:
                assert select.select([proc.stderr],[],[],5)[0],'TUN monitor startup'
                chunk=os.read(proc.stderr.fileno(),4096)
                assert chunk and len(startup)<8192,'TUN monitor unavailable'
                startup+=chunk
            yield
        finally:
            lab.ingress=None
            if proc.poll() is None: proc.terminate()
            try: proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            worker.join(timeout=2)
            assert not worker.is_alive()

@contextlib.contextmanager
def tunnel(lab,cfg):
    tun=lab.tun
    cfgfile=lab.base/'dns.json'
    cfgfile.write_text(json.dumps(cfg))
    exe=lab.cores/'sing-box/1.14.9/sing-box'
    tun.DNS_FEED=base64.b64encode((lab.src/'dns_feed.py').read_bytes()).decode()
    args=tun.launch_args(cfg,exe,cfgfile,str(lab.lab_pid()))
    label='local.gost2go.dns.'+os.environ['LAB_ID']
    job=lab.base/'dns.plist'
    job.write_bytes(plistlib.dumps(dict(Label=label,ProgramArguments=args,
        WorkingDirectory=str(lab.base),RunAtLoad=True,**tun.dns_launch_policy())))
    job.chmod(0o600)
    target='system/'+label
    def ctl(*args):
        return subprocess.run(['/bin/launchctl',*args],capture_output=True,timeout=10).returncode
    assert ctl('print',target)!=0
    assert ctl('bootstrap','system',job)==0
    try:
        with ingress(lab,cfg["inbounds"][0]["interface_name"]):
            yield
    finally:
        assert ctl('bootout',target)==0
        lab.wait(lambda:ctl('print',target)!=0)

def journal(lab):
    account=pwd.getpwuid(lab.exe.stat().st_uid)
    assert account.pw_uid>=501
    data=subprocess.check_output(['/usr/bin/python3','-ISB',lab.src/'dns_feed.py','read'],
        user=account.pw_uid,group=account.pw_gid,extra_groups=[],timeout=4)
    return json.loads(data)['rows']

def identify(lab,backup):
    # Test the actual account running the GUI, independently of the privileged traffic generator.
    account=pwd.getpwuid(lab.exe.stat().st_uid)
    assert account.pw_uid>=501
    run=dict(user=account.pw_uid,group=account.pw_gid,extra_groups=[],timeout=10,
             env={'PATH':'/usr/bin:/bin','HOME':account.pw_dir},stderr=subprocess.DEVNULL)
    index=2 if backup else 1
    # Allow interface discovery after boot. Still exercise the startup window in the background.
    time.sleep(2)
    tokens=[os.urandom(8).hex() for _ in range(4)]
    code="""import sys
sys.path.insert(0,sys.argv[1])
import dns_tun
assert dns_tun.query(sys.argv[2],sys.argv[3]=='tcp',6,sys.argv[4])==int(sys.argv[5])
"""
    for offset,net in enumerate(('tcp','udp')):
        subprocess.run(['/usr/bin/python3','-IB','-c',code,str(lab.src.parent/'tests'),
                        lab.ips[0],net,tokens[offset*2],str(index)],check=True,**run)
        answer=subprocess.check_output(['/usr/bin/dig','+tcp' if net=='tcp' else '+notcp',
            '+short','+tries=1','+time=6','@'+lab.ips[0],tokens[offset*2+1]+'.test.','A'],**run)
        assert answer.strip()==('192.0.2.'+str(10+index)).encode()
    def matched():
        rows={r['host']:r for r in journal(lab)}
        return [rows.get(t+'.test',{}) for t in tokens]
    lab.wait(lambda: all(r.get('status')=='NOERROR' for r in matched()))
    rows=matched()
    found=[r['process'].lower().startswith(expected) and bool(r['app'])
           for expected,r in zip(('python','dig')*2,rows)]
    print('DNS journal TCP Python/dig UDP Python/dig',found,'known',[bool(r['app']) for r in rows],
          'backup',[r['backup'] for r in rows])
    return all(found) and all(r['backup']==backup for r in rows)

@contextlib.contextmanager
def system_zone(lab,ipv4=False):
    # Only an isolated suffix. Never replace the default DNS service.
    from pathlib import Path
    root=Path('/private/etc/resolver')
    created=not root.exists()
    root.mkdir(exist_ok=True)
    zone='g2g'+os.urandom(6).hex()+'.test'
    path=root/zone
    address=lab.ips[0 if ipv4 else 1]
    body='nameserver '+address+'\ntimeout 1\n'
    def active():
        data=subprocess.check_output(['/usr/sbin/scutil','--dns'],timeout=3).decode()
        return any(zone in block and address in block for block in data.split('resolver #'))
    with path.open('x') as out: out.write(body)
    try:
        lab.wait(active)
        print('DNS system zone active',4 if ipv4 else 6)
        yield zone
    finally:
        assert path.read_text()==body
        path.unlink()
        lab.wait(lambda:not active())
        if created and not any(root.iterdir()): root.rmdir()
        print('PASS DNS system zone cleanup')

def system_probe(lab,zone,label,expected):
    account=pwd.getpwuid(lab.exe.stat().st_uid)
    assert account.pw_uid>=501
    name=os.urandom(8).hex()+'.'+zone
    code="""
import ctypes as c,select,socket,sys
host,target=sys.argv[1:]
dns=c.CDLL('/usr/lib/libSystem.B.dylib')
ref=c.c_void_p()
callback=c.CFUNCTYPE(None,c.c_void_p,c.c_uint32,c.c_uint32,c.c_int32,c.c_char_p,
                     c.c_uint16,c.c_uint16,c.c_uint16,c.c_void_p,c.c_uint32,c.c_void_p)
@callback
def answer(service,flags,interface,error,name,kind,rrclass,size,data,ttl,ctx):
    if error:
        print('blocked',flush=True)
    elif kind==28 and size==16 and c.string_at(data,size)==socket.inet_pton(socket.AF_INET6,target):
        print('resolved',flush=True)
    else:
        print('unexpected',flush=True)
query=dns.DNSServiceQueryRecord
query.argtypes=[c.POINTER(c.c_void_p),c.c_uint32,c.c_uint32,c.c_char_p,c.c_uint16,c.c_uint16,callback,c.c_void_p]
assert query(c.byref(ref),0,0,(host+'.').encode(),28,1,answer,None)==0
try:
    fd=dns.DNSServiceRefSockFD(ref)
    assert fd>=0
    print('started',flush=True)
    if select.select([fd],[],[],2)[0]: assert dns.DNSServiceProcessResult(ref)==0
finally:
    dns.DNSServiceRefDeallocate(ref)
"""
    try:
        proc=subprocess.run(['/usr/bin/python3','-ISB','-c',code,name,lab.ips[1]],
            user=account.pw_uid,group=account.pw_gid,extra_groups=[],capture_output=True,timeout=2.5)
        output=proc.stdout
        assert proc.returncode==0,(label,proc.returncode)
    except subprocess.TimeoutExpired as e:
        output=e.stdout or b''
    assert output.startswith(b'started')
    resolved=b'resolved' in output
    print('DNS system AAAA',label,'resolved',resolved,'unexpected',b'unexpected' in output)
    valid=resolved==(expected is not None) and b'unexpected' not in output
    if label=='continuous':
        assert b'unexpected' not in output
        return resolved
    if label=="TUN-down": return valid
    time.sleep(.15)
    rows=[r for r in journal(lab) if r['host']==name and r['kind']=='AAAA']
    print('DNS AAAA transport',label,[r.get('family') for r in rows])
    valid=lab.ingress([name],'AAAA',label) and valid and all(r.get('family') in ((4,) if label=='forced' else (4,6) if label in ('network-change','rival-restored') else (6,)) for r in rows)
    daemon=any(r['process']=='mDNSResponder' for r in rows)
    if expected is None:
        print('DNS system blocked journal',label,'rows',len(rows),'daemon',daemon)
        return valid and bool(rows) and all(r['status']!='NOERROR' for r in rows)
    verified=any(r['status']=='NOERROR' and r['backup']==(expected==2) for r in rows)
    print('DNS system AAAA journal',label,'rows',len(rows),'daemon',daemon,'known',any(r['process'] for r in rows),'verified',verified)
    return valid and verified

def concurrent_clients(lab,zone,label,expected,shared=False):
    account=pwd.getpwuid(lab.exe.stat().st_uid)
    assert account.pw_uid>=501
    names=[os.urandom(8).hex()+'.'+zone for _ in range(2)]
    if shared: names[1]=names[0]
    code="""
import sys,socket,ssl
name,target=sys.argv[1:]
print('ready',flush=True)
assert input()=='go'
try:
    result=socket.getaddrinfo(name+'.',443,socket.AF_INET,socket.SOCK_STREAM)
except socket.gaierror:
    print('blocked',flush=True)
    sys.exit(0)
if {r[4][0] for r in result}!={target}: sys.exit(3)
print('resolved',flush=True)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
    conn.settimeout(1)
    conn.connect((target,443))
    try: ssl.create_default_context().wrap_socket(conn,server_hostname=name)
    except OSError: pass
"""
    clients=[]
    try:
        for cmd,name in zip((['/usr/bin/python3','-ISB','-c',code],[lab.base/'DNSClient15']),names):
            clients.append(subprocess.Popen([*cmd,name,lab.ips[0]],user=account.pw_uid,
                group=account.pw_gid,extra_groups=[],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL))
        for p in clients:
            assert select.select([p.stdout],[],[],5)[0] and p.stdout.readline()==b'ready\n'
        for p in clients:
            p.stdin.write(b'go\n')
            p.stdin.flush()
        deadline=time.monotonic()+3
        answers=[]
        for p in clients:
            try: p.wait(timeout=max(0,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            assert p.returncode==0 or (expected is None and p.returncode==-signal.SIGKILL),p.returncode
            answers.append(b'resolved' in p.stdout.read())
    finally:
        for p in clients:
            if p.poll() is None: p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()
    print('DNS IPv6 pair',label,'shared',shared,'answers',answers)
    assert answers==[expected is not None]*2
    if label=='TUN-down': return True
    time.sleep(.2)
    rows=[r for r in journal(lab) if r['host'] in names and r['kind']=='A']
    print('DNS A transport',label,[r.get('family') for r in rows])
    transport=lab.ingress(names,'A',label) and all(r.get('family') in ((4,) if label=='forced' else (4,6) if label in ('network-change','rival-restored') else (6,)) for r in rows)
    if expected is None:
        return transport and set(r['host'] for r in rows)==set(names) and all(r['status']!='NOERROR' for r in rows)
    linked=[any(r['host']==name and (r.get('buffered') and r['process']=='dnsproxy'
                if label=='buffered' else r['process'] in ('mDNSResponder','')) and r['status']=='NOERROR'
                and r['backup']==(expected==2) and
                (r.get('candidate')=='' if shared else r.get('candidate','').lower().startswith(app))
                for r in rows) for name,app in zip(names,('python','dnsclient15'))]
    if label=='buffered':
        print('DNS buffer tagged',sum(bool(r.get('buffered')) for r in rows),'candidates',sum(bool(r.get('candidate')) for r in rows))
    print('DNS IPv6 sources known',sum(bool(r['process']) for r in rows),'daemon',sum(r['process']=='mDNSResponder' for r in rows))
    print('DNS IPv6 journal',label,'shared',shared,'rows',len(rows),'matched',linked)
    return transport and all(linked) and (not shared or not any(r.get('candidate') for r in rows))

def local_probe(lab,host):
    # Send a fresh query to the intercepted address. No changes to the LAN.
    name=b''.join(bytes([len(part)])+part.encode() for part in host.split('.'))+b'\0'
    for kind,addr in [(1,'192.168.1.20'),(28,'fd00::20')]:
        qid=os.urandom(2)
        req=qid+struct.pack('!5H',256,1,0,0,0)+name+struct.pack('!HH',kind,1)
        with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.connect((lab.ips[1],53))
            s.send(req)
            data=s.recv(4096)
        answer=socket.inet_pton(socket.AF_INET if kind==1 else socket.AF_INET6,addr)
        assert data[:2]==qid and data[3]&15==0 and data[6:8]==b'\0\1' and frame(answer) in data[len(req):]
    assert not any(srv.local_hits for srv in lab.resolvers)
    print('PASS DNS local A AAAA upstream=0')

@contextlib.contextmanager
def owned_default(lab,cfg,old,buffered=False):
    import tempfile
    from pathlib import Path
    account=pwd.getpwuid(lab.exe.stat().st_uid)
    name=cfg['inbounds'][0]['interface_name']
    target='system/local.gost2go.dns.'+os.environ['LAB_ID']
    with tempfile.TemporaryDirectory(prefix='session-',dir=lab.base) as tmp, subprocess.Popen(
            [lab.base/'DNSOwner17'],user=account.pw_uid,group=account.pw_gid,extra_groups=[],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE) as app:
        folder=Path(tmp)
        try:
            assert select.select([app.stdout],[],[],5)[0] and int(app.stdout.readline())==app.pid
            lab.tun.begin_dns(folder,app.pid,target,name,lab.ips[1],buffered,monitor=buffered)
            print('PASS DNS production session started')
            yield app,folder,target
        finally:
            app.stdin.close()
            try: app.wait(timeout=3)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
            lab.tun.end_dns(folder)
            lab.wait(lambda:lab.tun.default_resolvers()==old)
            print('PASS DNS session released')

@contextlib.contextmanager
def network_change(lab):
    assert os.uname().machine=='arm64'
    with subprocess.Popen([lab.base/'DNSNetwork18','github-arm64-dns18'],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as helper:
        try:
            assert select.select([helper.stdout],[],[],5)[0] and helper.stdout.readline()==b'ready\n'
            yield
        finally:
            helper.stdin.close()
            assert helper.wait(timeout=5)==0

def test_transitions(lab,cfg,observe,owner,zone):
    app,folder,target=owner
    tun=lab.tun
    name=cfg['inbounds'][0]['interface_name']
    label,key=tun.dns_service(folder)
    watcher=tun.dns_job_pid('system/'+label)
    core=tun.dns_job_pid(target)
    def protected():
        return tun.default_resolvers()==[lab.ips[1]] and tun.dns_key_active(key)
    def command(value):
        app.stdin.write(value+b'\n')
        app.stdin.flush()
        assert select.select([app.stdout],[],[],4)[0] and app.stdout.readline()==value+b'\n'
    def check_dns(stage):
        tun.inspect_guard()
        if stage in ('network-change','rival-restored'):
            current=tun.default_resolvers()
            print('DNS network resolver families',[6 if ':' in ip else 4 for ip in current])
            assert current and set(current)<=set(lab.ips) and tun.dns_key_active(key)
        else:
            assert protected()
        assert system_probe(lab,zone,stage,1)
        assert concurrent_clients(lab,zone,stage,1)
        assert not observe(),stage+' bypass'
        print('PASS DNS',stage,'system A AAAA fallback=0')
    def probes(expected):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs=[pool.submit(query,ip,tcp,1) for ip in lab.ips for tcp in (False,True)]
            answers=[job.result() for job in jobs]
            print('DNS direct readiness',answers)
            assert answers==[expected]*4
        assert not observe(),'transition bypass'
    with network_change(lab):
        time.sleep(.5)
        with ingress(lab,name,dual=True):
            check_dns('network-change')
        from pathlib import Path
        uid=lab.exe.stat().st_uid
        def history():
            data=json.loads(Path('/private/var/run/local.gost2go.dns-history.'+str(uid)).read_text())
            assert data['session']==key
            rows=data['events']
            start=max(i for i,row in enumerate(rows) if row['status']=='active')
            return rows[start:]
        def forced():
            # A more specific resolver must win for these fresh names even
            # when the global IPv6 resolver has the same search order.
            with ingress(lab,name,ipv4=True):
                assert system_probe(lab,priority_zone,'forced',1)
                assert concurrent_clients(lab,priority_zone,'forced',1)
                assert not observe(),'forced DNS bypass'
            print('PASS DNS forced IPv4 priority A AAAA fallback=0')
        with system_zone(lab,ipv4=True) as priority_zone:
            forced()
            for cycle in range(3):
                # Wait only for the remaining restart budget interval.
                if cycle: time.sleep(max(0,3.2-(time.monotonic()-restored)))
                print('DNS starting crash cycle',cycle+1)
                probes(1)
                command(b'sleep')
                os.kill(app.pid,signal.SIGSTOP)
                stop=threading.Event()
                cases=[(ip,tcp) for ip in lab.ips for tcp in (False,True)]
                samples=[[] for _ in cases]
                system=[]
                crash=threading.Event()
                def stream(index):
                    while not stop.is_set():
                        start=time.monotonic()
                        result=query(*cases[index],.14)
                        assert result in (1,None),'unexpected DNS upstream'
                        samples[index].append((start,result))
                        stop.wait(.05)
                def system_stream():
                    while not stop.is_set():
                        current=tun.default_resolvers()
                        assert current and set(current)<=set(lab.ips)
                        start=time.monotonic()
                        system.append((start,system_probe(lab,zone,'continuous',1)))
                        if len(system)==1: crash.wait(6)
                        else: stop.wait(.08)
                def recovered():
                    try:
                        return (tun.dns_job_pid(target)!=core and
                                all(r.get('interface')==name for r in lab.routes()))
                    except RuntimeError:
                        return False
                with concurrent.futures.ThreadPoolExecutor(5) as pool:
                    jobs=[pool.submit(stream,i) for i in range(4)]+[pool.submit(system_stream)]
                    try:
                        def ready():
                            for future in jobs:
                                if future.done(): future.result()
                            return all(any(v for _,v in series) for series in samples+[system])
                        try: lab.wait(ready)
                        except AssertionError:
                            print('DNS readiness counts',[(len(row),sum(bool(v) for _,v in row)) for row in samples+[system]])
                            raise
                        tun.inspect_guard()
                        assert tun.dns_job_pid(target)==core
                        started=time.monotonic()
                        os.kill(core,signal.SIGKILL)
                        crash.set()
                        lab.wait(recovered)
                        restored=time.monotonic()
                        print('DNS automatic TUN restart ms',round(1000*(restored-started)))
                        tun.inspect_guard()
                        assert tun.dns_key_active(key) and tun.dns_job_pid('system/'+label)==watcher
                        lab.wait(lambda:all(any(t>restored and v for t,v in series) for series in samples+[system]))
                        assert not observe(),'DNS bypass during automatic restart'
                    finally:
                        stop.set()
                        if app.poll() is None: os.kill(app.pid,signal.SIGCONT)
                    for job in jobs: job.result()
                for index,series in enumerate(samples+[system]):
                    print('DNS continuous',index,'total',len(series),'miss',sum(not v for _,v in series),
                          'during',sum(started<=t<restored for t,_ in series))
                    assert any(started<=t<restored for t,_ in series)
                command(b'wake')
                lab.wait(lambda:history()[-1]['status']=='restored' and
                         sum(e['status']=='restored' for e in history())==cycle+1)
                print('DNS watchdog ms',history()[-1]['ms'])
                with ingress(lab,name,dual=True):
                    check_dns('rival-restored')
                forced()
                core=tun.dns_job_pid(target)
        assert [row['status'] for row in history()]==['active']+['recovering','restored']*3
        assert not observe()
        print('PASS DNS automatic restart under competing DNS fallback=0')
    lab.wait(protected)
    with ingress(lab,name):
        check_dns('TUN-restarted')
        command(b'sleep')
        os.kill(app.pid,signal.SIGSTOP)
        try:
            probes(1)
        finally:
            os.kill(app.pid,signal.SIGCONT)
        command(b'wake')
        check_dns('wake-restored')
    assert protected() and not observe()
    print('PASS DNS underlying network reverted')
    # Keep a controlled resolver underneath the temporary lease during
    # exhaustion. Never direct a system query at the runner's default.
    with network_change(lab):
        time.sleep(.5)
        assert tun.dns_job_pid(target)==core
        tun.inspect_guard()
        started=time.monotonic()
        os.kill(core,signal.SIGKILL)
        lab.wait(lambda:history()[-1]['status']=='limit')
        lab.wait(lambda:not tun.dns_key_active(key) and tun.default_resolvers()==[lab.ips[0]])
        lab.wait(lambda:all(r.get('interface')!=name for r in lab.routes()))
        tun.inspect_guard()
        probes(None)
        assert system_probe(lab,zone,'TUN-down',None)
        assert concurrent_clients(lab,zone,'TUN-down',None)
        assert not observe(),'DNS bypass after budget exhaustion'
        assert time.monotonic()-started>=3
        state=tun.launch('print',target)
        assert state.returncode==0 and not re.search(r'(?m)^\s*pid = \d+\s*$',state.stdout)
        assert [e['status'] for e in history()][-2:]==['recovering','limit']
        tun.inspect_guard()
        print('PASS DNS fourth crash budget exhausted, PF active, TCP UDP A AAAA blocked fallback=0')

def burst(count):
    # One loopback socket, distinct names and IDs, no client retransmits.
    requests=[struct.pack('!6H',i,256,1,0,0,0)+b'\x10'+os.urandom(8).hex().encode()+
              b'\x04test\0\0\1\0\1' for i in range(count)]
    seen=set()
    times=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
        for size in (1048576,524288,262144,131072):
            try:
                client.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,size)
                break
            except OSError: pass
        client.connect(('127.0.0.1',53))
        start=time.monotonic()
        for i,data in enumerate(requests):
            client.send(data)
            if i%16==15: time.sleep(.0008)
        sent=time.monotonic()-start
        while len(seen)<count:
            left=start+2.2-time.monotonic()
            if left<=0: break
            client.settimeout(left)
            try: answer=client.recv(65535)
            except socket.timeout: break
            index=int.from_bytes(answer[:2],'big')
            assert index<count and index not in seen and len(answer)>=12 and answer[2]&128
            seen.add(index)
            if answer[3]&15==2:
                assert len(answer)==12 and answer[4:]==bytes(8)
                continue
            assert not answer[3]&15 and answer[12:len(requests[index])]==requests[index][12:]
            assert answer[-4:]==socket.inet_aton('192.0.2.11')
            times.append(round(1000*(time.monotonic()-start)))
    print('DNS load',count,'sent ms',round(sent*1000),'answers',len(times),'SERVFAIL',len(seen)-len(times),
          'missing',count-len(seen),'last ms',max(times,default=0))
    assert len(times)>=475
    if count==500: assert len(times)==len(seen)
    else: assert len(seen)>len(times)

def test_buffer(lab,native,observe,old):
    # Exercise the production loopback service separately. Direct 140 ms
    # probes above are not retried, reclassified or pooled with these results.
    tun=lab.tun
    zone='g2g'+os.urandom(6).hex()+'.test'
    with tunnel(lab,native),owned_default(lab,native,old,buffered=True) as owner:
        app,folder,target=owner
        label,key=tun.dns_service(folder)
        watcher=tun.dns_job_pid('system/'+label)
        def assigned():
            return tun.dns_key_active(key) and tun.default_resolvers()==['127.0.0.1']
        def send(tcp):
            start=time.monotonic()
            value=query('127.0.0.1',tcp,2)
            assert value in (None,1),'unexpected buffered answer'
            return value,round(1000*(time.monotonic()-start))
        assert assigned()
        time.sleep(1)
        for tcp in (False,True):
            result=send(tcp)
            print('DNS buffer baseline',tcp,result)
            assert result[0]==1
        assert system_probe(lab,zone,'continuous',1)
        assert not observe()
        for cycle in range(3):
            if cycle: time.sleep(3.2)
            core=tun.dns_job_pid(target)
            tun.inspect_guard()
            assert assigned()
            with concurrent.futures.ThreadPoolExecutor(12) as pool:
                os.kill(core,signal.SIGKILL)
                started=time.monotonic()
                # Submit fresh queries during the gap and measure the same
                # requests to completion, without any retry by the client.
                time.sleep(.025)
                assert assigned()
                if cycle:
                    burst(500 if cycle==1 else 1024)
                    assert assigned() and not observe()
                    assert tun.dns_job_pid(target)!=core and tun.dns_job_pid('system/'+label)==watcher
                    tun.inspect_guard()
                    assert all(send(tcp)[0]==1 for tcp in (False,True))
                    continue
                system=pool.submit(system_probe,lab,zone,'continuous',1)
                jobs=[]
                for _ in range(5):
                    jobs.extend(pool.submit(send,tcp) for tcp in (False,True))
                    time.sleep(.025)
                rows=[job.result() for job in jobs]
                ok=system.result()
            print('DNS buffer cycle',cycle+1,'UDP TCP replies',*[sum(r[0]==1 for r in rows[i::2]) for i in range(2)],
                  'of 5 each max ms',max(r[1] for r in rows),'system',ok)
            assert ok and time.monotonic()-started<5
            assert tun.dns_job_pid(target)!=core and tun.dns_job_pid('system/'+label)==watcher
            assert assigned() and not observe(),'buffered DNS bypass'
            tun.inspect_guard()
            total=sum(r[0]==1 for r in rows)
        print('DNS buffered answered',total,'of 10')
        assert total==10
        with ingress(lab,native['inbounds'][0]['interface_name']):
            assert concurrent_clients(lab,zone,'buffered',1)
            assert concurrent_clients(lab,zone,'buffered',1,True)
    assert not observe()
    print('PASS DNS buffered lease cleanup fallback=0')

def test_default(lab,cfg,observe):
    # No supplemental zone for these names. Require macOS to select only the
    # lab address before asking the system APIs. Never probe the old resolver.
    import copy
    native=copy.deepcopy(cfg)
    assert native['inbounds'][0]['dns_mode']=='disabled'
    old=lab.tun.default_resolvers()
    assert old and lab.ips[1] not in old
    zone='g2g'+os.urandom(6).hex()+'.test'
    try:
        with tunnel(lab,native),owned_default(lab,native,old) as owner:
            lab.tun.inspect_guard()
            lab.wait(lambda:lab.tun.default_resolvers()==[lab.ips[1]])
            print('PASS DNS default selected IPv6')
            time.sleep(1)
            assert system_probe(lab,zone,'default',1)
            assert concurrent_clients(lab,zone,'default',1)
            local_probe(lab,'printer.home.arpa')
            assert not observe(),'default DNS bypass'
            for server in lab.resolvers: server.down.set()
            try:
                assert lab.tun.default_resolvers()==[lab.ips[1]]
                assert system_probe(lab,zone,'default-down',None)
                assert concurrent_clients(lab,zone,'default-down',None)
                local_probe(lab,'nas.home.arpa')
                assert not observe(),'default outage bypass'
                print('PASS DNS default outage no replies fallback=0')
            finally:
                for server in lab.resolvers: server.down.clear()
            # A stale HTTP/2 stream can fail over immediately after both
            # fixtures come back. Require primary responses before the next
            # scenario, while keeping the fallback sensor armed.
            for attempt in range(3):
                ready=[query(ip,False,2) for ip in lab.ips]
                print('DNS post-outage readiness',attempt+1,ready)
                assert not observe(),'bypass while waiting for primary'
                if ready==[1,1]: break
                time.sleep(.25)
            else: raise AssertionError('primary resolver did not recover')
            test_transitions(lab,native,observe,owner,zone)
        with tunnel(lab,native),owned_default(lab,native,old) as owner:
            app,folder,target=owner
            _,key=lab.tun.dns_service(folder)
            core=lab.tun.dns_job_pid(target)
            started=time.monotonic()
            app.kill()
            assert app.wait(timeout=3)==-signal.SIGKILL
            lab.wait(lambda:not lab.tun.dns_key_active(key) and lab.tun.default_resolvers()==old)
            elapsed=round(1000*(time.monotonic()-started))
            lab.tun.inspect_guard()
            assert lab.tun.dns_job_pid(target)==core
            assert not observe(),'app crash bypass'
            print('PASS DNS app crash restored ms',elapsed,'PF active TUN unchanged')
            # Do not query the runner's restored resolver. Probe only the two
            # controlled destinations and check the independent fallback sink.
            results=[query(ip,tcp,3) for ip in lab.ips for tcp in (False,True)]
            print('DNS post-crash direct v4/v6 UDP/TCP',results)
            assert results==[1]*4 and not observe()
        with tunnel(lab,native):
            with owned_default(lab,native,old) as (app,folder,target):
                assert lab.tun.default_resolvers()==[lab.ips[1]]
                lab.tun.end_dns(folder)
                lab.wait(lambda:lab.tun.default_resolvers()==old)
                assert app.poll() is None
                lab.tun.inspect_guard()
                print('PASS DNS normal stop restored')
        assert not observe(),'stop bypass'
        test_buffer(lab,native,observe,old)
    finally:
        lab.wait(lambda:lab.tun.default_resolvers()==old)
        print('PASS DNS default restored')

def check(lab):
    attribution=[]
    system=[]
    pairs=[]
    tun=lab.tun
    sink,fallback=privacy_ice.sensor()
    cfg=tun.full_config('1.1.1.1,9.9.9.9')
    kind='https' if lab.fault=='doh' else 'tls'
    local='\n'.join(host+'='+ip for host in ('printer.home.arpa','nas.home.arpa','cold.home.arpa')
                    for ip in ('192.168.1.20','fd00::20'))
    tun.application_rules(cfg,json.dumps({'$dns':'google/'+kind,'$backup':'quad9','$monitor':'1','$local':local}),'',True)
    cfg['route']['rules'].append(dict(network='tcp',port=443,action='reject'))
    primary,backup,hosts=cfg['dns']['servers']
    assert hosts['type']=='hosts'
    assert [primary['server'],backup['server']]==['8.8.8.8','9.9.9.9']
    for server in (primary,backup):
        assert server['detour']=='xray' and server['tls']['enabled']
        server['tls'].update(server_name='fixture.test',certificate_path=str(lab.base/'cert'))
    inbound=cfg['inbounds'][0]
    name=inbound['interface_name']
    assert inbound.pop('dns_address')==['8.8.8.8']
    # Preserve the runner's own DNS. Exercise the real port 53 rule on both test routes.
    inbound.update(dns_mode='disabled',route_address=[lab.ips[0]+'/32',lab.ips[1]+'/128'])
    rule=tun.guard_rules(name,'1.1.1.1,9.9.9.9','443,443').splitlines()[1]
    assert rule.endswith('to ! <g2g>')
    scoped=rule.replace('to ! <g2g>','to { '+', '.join(lab.ips)+' }')+'\n'
    def at(interface): return all(x.get('interface')==interface for x in lab.routes())
    def observe():
        found=set()
        until=time.monotonic()+.2
        while select.select([sink],[],[],max(0,until-time.monotonic()))[0]:
            p=sink.recv(65535)[4:]
            v4=p[0]>>4==4
            dest=socket.inet_ntop(socket.AF_INET,p[16:20]) if v4 else socket.inet_ntop(socket.AF_INET6,p[24:40])
            if dest in lab.ips: found.add((dest,p[9 if v4 else 6]))
        return found
    cases=[(ip,tcp) for ip in lab.ips for tcp in (False,True)]
    def batch(timeout,tokens=(None,)*4):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs=[pool.submit(query,ip,tcp,timeout,t) for (ip,tcp),t in zip(cases,tokens)]
            return [j.result() for j in jobs]
    def check_clients(backup):
        try:
            attribution.append(identify(lab,backup))
        except (AssertionError, KeyError, OSError, subprocess.SubprocessError) as err:
            print('DNS attribution failed',type(err).__name__,getattr(err,'returncode',None))
            attribution.append(False)
    def phase(label,expected=None):
        tun.inspect_guard()
        started=time.monotonic()
        tokens=[os.urandom(8).hex() for _ in cases]
        results=batch(1 if expected is None else 5,tokens)
        elapsed=round(1000*(time.monotonic()-started))
        found=observe()
        print('DNS',lab.fault,label,'v4 udp/tcp v6 udp/tcp',results,'ms',elapsed,'fallback',len(found),
              'answers/refused',[(s.answers,s.refused) for s in lab.resolvers])
        assert not found and results==[expected]*4
        assert not any(s.invalid for s in lab.resolvers)
        if label in ('A','Smart-B','backup','both-down','backup-restored','primary-restored'):
            # HTTP/2 can close multiple streams on one failed connection. Correlate
            # each client request with the journal instead of counting connections.
            rows={r['host']:r for r in journal(lab)}
            matches=[rows.get(t+'.test',{}) for t in tokens]
            verified=[r.get('backup')==(label in ('backup','both-down','backup-restored')) and
                      (r.get('status')=='NOERROR' if expected is not None else
                       r.get('status') not in ('NOERROR','NXDOMAIN')) for r in matches]
            print('DNS correlated',label,verified)
            if not all(verified): attribution.append(False)
        if label in ('A','Smart-B','backup','both-down','primary-restored','Xray-down','TUN-down','TUN-restored'):
            system.append(system_probe(lab,zone,label,expected))
            pairs.append(concurrent_clients(lab,zone,label,expected))
            if label=='Smart-B':
                pairs.append(concurrent_clients(lab,zone,label,expected,True))
            assert not observe(),'system DNS bypass'
            print('DNS IPv6 sensor',label,'fallback 0')
    with sink,system_zone(lab) as zone:
        lab.wait(lambda:at(fallback))
        batch(.25)
        assert observe()=={(ip,n) for ip in lab.ips for n in (6,17)},'sensor control'
        print('PASS positive control IPv4 IPv6 TCP UDP')
        with lab.patch.object(tun,'guard_rules',return_value=scoped):
            tun.arm_guard(name,'1.1.1.1,9.9.9.9','443,443')
        phase('before')
        stop=threading.Event()
        def continuous():
            rounds=0
            while not stop.is_set():
                batch(.18)
                rounds+=1
                stop.wait(.08)
            return rounds
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            traffic=pool.submit(continuous)
            try:
                with tunnel(lab,cfg):
                    lab.wait(lambda:at(name))
                    time.sleep(2)
                    phase('A',0)
                    old=lab.lab_pid()
                    lab.smart()
                    assert lab.lab_pid()!=old and at(name)
                    phase('Smart-B',1)
                    check_clients(False)
                    main,spare=lab.resolvers[1:]
                    # Background queries can reach backup during Smart restart.
                    # Foreground replies and their journal flags are checked per name.
                    print('DNS backup answers before outage',spare.answers)
                    prior=spare.answers
                    main.down.set()
                    phase('backup',2)
                    assert main.refused>0 and spare.answers>=prior+4
                    check_clients(True)
                    spare.down.set()
                    counters=[s.refused for s in (main,spare)]
                    phase('both-down')
                    local_probe(lab,'cold.home.arpa')
                    assert all(s.refused>n for s,n in zip((main,spare),counters))
                    spare.down.clear()
                    phase('backup-restored',2)
                    main.down.clear()
                    phase('primary-restored',1)
                    old=lab.lab_pid()
                    os.kill(old,signal.SIGKILL)
                    lab.wait(lambda:not lab.engine.identity(old))
                    lab.unload()
                    phase('Xray-down')
                    assert lab.boot()!=old
                    phase('Xray-restored',1)
                lab.wait(lambda:at(fallback))
                phase('TUN-down')
                with tunnel(lab,cfg):
                    lab.wait(lambda:at(name))
                    time.sleep(2)
                    phase('TUN-restored',1)
                    check_clients(False)
            finally:
                stop.set()
            rounds=traffic.result()
        assert rounds>0
        print('DNS background rounds',rounds)
        assert not observe()
        print('PASS DNS',lab.fault,'launchd failover fallback=0')
        assert len(attribution)==3 and all(attribution),'DNS journal process or resolver mismatch'
        print('PASS DNS attribution TCP UDP')
        print('DNS system checks',system,'pair checks',pairs)
        assert len(system)==8 and all(system),'system DNS process correlation'
        assert len(pairs)==9 and all(pairs),'concurrent IPv6 DNS attribution'
        print('PASS DNS IPv6 concurrent and shared names')
        print('PASS DNS system AAAA, guard and concurrent A over IPv6')
        test_default(lab,cfg,observe)
