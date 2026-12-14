"""Private cross-core TCP interoperability. No trusted roots installed on the host."""
import base64, hashlib, json, os, secrets, signal, socket, struct, subprocess, sys
import tempfile, time, uuid
from pathlib import Path
if not (__debug__ and os.getuid()!=0 and os.getenv('GITHUB_ACTIONS')=='true'
        and os.getenv('GITHUB_REPOSITORY')=='naghuale/GOST2GO'
        and Path.home()==Path(os.environ['RUNNER_TEMP'])/'gost-lab'):
    sys.exit('Only in the unprivileged GitHub lab')
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import engine, profile

HOST='127.0.0.1'
VERSION='26.11.9'
XR=engine.ROOT/'xray'/VERSION/'xray'
SB=engine.ROOT/'sing-box/1.14.9/sing-box'
engine.domain='gui/'+str(os.getuid())
os.umask(0o077)

def certs():
    def run(*args):
        subprocess.run(['openssl',*args],check=True,capture_output=True,timeout=15)
    run('req','-new','-newkey','rsa:2048','-nodes','-x509','-days','1',
        '-keyout','ca.key','-out','ca.crt','-subj','/CN=Disposable Lab CA')
    run('req','-new','-newkey','rsa:2048','-nodes','-keyout','server.key',
        '-out','request','-subj','/CN=server.test')
    Path('ext').write_text('subjectAltName=DNS:server.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    run('x509','-req','-in','request','-CA','ca.crt','-CAkey','ca.key','-set_serial','2',
        '-days','1','-extfile','ext','-out','server.crt')

def read(s,n):
    buf=b''
    while len(buf)<n:
        chunk=s.recv(n-len(buf))
        if not chunk: raise EOFError()
        buf+=chunk
    return buf

def connect(listener):
    s=socket.create_connection((HOST,19081),timeout=4)
    try:
        s.sendall(bytes([5,1,0]))
        assert read(s,2)==bytes([5,0])
        s.sendall(bytes([5,1,0,1])+socket.inet_aton(HOST)+struct.pack('!H',listener.getsockname()[1]))
        assert read(s,4)==bytes([5,0,0,1])
        read(s,6)
        payload=secrets.token_bytes(128)
        s.sendall(payload)
        peer,addr=listener.accept()
        with peer:
            peer.settimeout(4)
            assert addr[0]==HOST and read(peer,len(payload))==payload
            peer.sendall(payload[::-1])
            assert read(s,len(payload))==payload[::-1]
        return s
    except BaseException:
        s.close()
        raise

def fixture(kind,port):
    pwd=secrets.token_hex(18)
    uid=str(uuid.uuid4())
    dst=f'{HOST}:{port}'
    server=dict(type=kind,listen=HOST,listen_port=port)
    if kind=='shadowsocks':
        server.update(method='aes-128-gcm',password=pwd)
        link=f'ss://aes-128-gcm:{pwd}@{dst}'
    elif kind=='vmess':
        server.update(users=[dict(uuid=uid)])
        blob=json.dumps(dict(id=uid,add=HOST,port=port,tls='tls',net='tcp',sni='server.test'))
        link='vmess://'+base64.b64encode(blob.encode()).decode()
    elif kind=='vless':
        server.update(users=[dict(uuid=uid)])
        link=f'vless://{uid}@{dst}?security=tls&sni=server.test'
    elif kind=='trojan':
        server.update(users=[dict(password=pwd)])
        link=f'trojan://{pwd}@{dst}?sni=server.test'
    else:
        server.update(users=[dict(username='lab',password=pwd)])
        link=f'socks5://lab:{pwd}@{dst}' if kind=='socks' else f'https://lab:{pwd}@{dst}?sni=server.test'
    outbound,meta=profile.parse_profile(link)
    assert meta['kind']==kind and meta['host']==HOST
    if kind not in ('socks','shadowsocks'):
        server['tls']=dict(enabled=True,certificate_path='server.crt',key_path='server.key')
        tls=outbound['streamSettings']['tlsSettings']
        tls.update(disableSystemRoot=True,certificates=[dict(usage='verify',
            certificate=Path('ca.crt').read_text().splitlines())])
    return server,outbound

def managed_pid():
    pid=engine.process('xray')
    if not pid:
        state=engine.call('/bin/launchctl','print',engine.domain+'/'+engine.label('xray'))
        import re
        pid=int(re.search(r'(?m)^\s*pid = (\d+)',state)[1])
    assert engine.identity(pid)==str(XR)
    return pid

smart=os.getenv("SMART_LAB")=="true"
fallback=os.getenv("FALLBACK")=="true"
watcher=os.getenv("WATCHER")=="true"
watch_binary=Path.cwd()/"build/Watch.app/Contents/MacOS/GOST2GO"

def watch(listener,old,primary=None,load=None):
    flag=Path(os.environ['RUNNER_TEMP'])/'watch-ready'
    assert not flag.exists()
    proc=subprocess.Popen([watch_binary,str(old)])
    try:
        for _ in range(250):
            assert proc.poll() is None
            if flag.exists(): break
            time.sleep(.1)
        assert flag.exists()
        if load: load.phase(b'A')
        started=time.monotonic()
        if primary:
            if not smart:
                primary.kill()
                primary.wait(timeout=4)
            marker=flag.with_name("backup-ready")
            for _ in range(3600 if smart else 850):
                assert proc.poll() is None
                if marker.exists(): break
                time.sleep(.1)
            assert marker.exists() and managed_pid()!=old
            connect(listener).close()
            print('PASS backup payload',round(time.monotonic()-started,2),'seconds')
            return proc
        else:
            os.kill(old,signal.SIGKILL)
        assert proc.wait(timeout=85)==0
        assert managed_pid()!=old
        connect(listener).close()
        print('PASS automatic fallback' if primary else 'PASS automatic VLESS recovery',round(time.monotonic()-started,2),'seconds')
    finally:
        if not primary or sys.exc_info()[0]:
            if proc.poll() is None: proc.kill()
            proc.wait(timeout=3)

streams=smart and watcher

def start_gate():
    child=subprocess.Popen([sys.executable,'-IBu',Path(__file__).with_name('gate_driver.py')],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    assert child.stdout.readline()==b'ready\n'
    return child

def failover():
    global gate
    import ssl, threading, http.server
    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'192.0.2.77')
        def log_message(self,*args): pass
    engine.ROOT.joinpath('ca.crt').write_bytes(Path('ca.crt').read_bytes())
    profiles=engine.ROOT/'profiles'
    profiles.mkdir(exist_ok=True)
    load=None
    if os.getenv('INTEGRATED')=='true':
        sys.path.insert(0,str(watch_binary.parents[4]/'tests'))
        from lab_load import Load
        if streams:
            from stream_control import StreamLoad
            load=StreamLoad(Path(os.environ['RUNNER_TEMP'])/'quic-env/bin/python')
        else:
            load=Load()
    proxies=[]
    bridges=[]
    if smart:
        import multi
        engine.save(SB.parent/'hash.json',{'sing-box':hashlib.sha256(SB.read_bytes()).hexdigest()})
        engine.save(SB.parent.parent/'state.json',dict(pin=SB.parent.name))
    with socket.socket() as listener, http.server.ThreadingHTTPServer((HOST,24443),Health) as web:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('server.crt','server.key')
        if smart: load.tls=ctx
        web.socket=ctx.wrap_socket(web.socket,server_side=True)
        threading.Thread(target=web.serve_forever,daemon=True).start()
        listener.bind((HOST,0))
        listener.listen()
        listener.settimeout(5)
        try:
            for name in (HOST,HOST+'~2'):
                with socket.socket() as reserve:
                    reserve.bind((HOST,0))
                    server,outbound=fixture('socks',reserve.getsockname()[1])
                if smart:
                    kind='hysteria2' if name==HOST else 'tuic'
                    token=secrets.token_hex(18)
                    user=dict(password=token)
                    if kind=='tuic':
                        user['uuid']=str(uuid.uuid4())
                        token=user['uuid']+':'+token
                    server.update(type=kind,users=[user],tls=dict(enabled=True,certificate_path='server.crt',
                                  key_path='server.key',alpn=['h3']))
                    raw=f"{kind}://{token}@{HOST}:{server['listen_port']}?sni=server.test"
                    stored=multi.saved(raw)
                    local=multi.bridge(stored)
                    local['outbounds'][0]['tls']['certificate_path']='ca.crt'
                    proc=subprocess.Popen([SB,'run','-c','stdin'],stdin=subprocess.PIPE,
                                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    bridges.append(proc)
                    proc.stdin.write(json.dumps(local).encode())
                    proc.stdin.close()
                    time.sleep(.6)
                    multi.require_bridge(stored)
                    print('PASS authenticated Smart bridge',kind,flush=True)
                echo=dict(type='direct',tag='echo')
                if smart: echo['inet4_bind_address']=HOST
                engine.save(Path(name+'.json'),dict(inbounds=[server],outbounds=[echo],
                    route=dict(rules=(load.rules(server['listen_port']) if load else [])+[dict(ip_cidr=['127.0.0.1/32'],port=[listener.getsockname()[1],24443],
                        action='route',outbound='echo'),dict(action='reject')])))
                cfg=dict(inbounds=[dict(listen=HOST,port=19081,protocol='socks',settings=dict(udp=True))],
                         outbounds=[outbound])
                if smart: cfg=stored
                engine.save(profiles/(name+'.json'),cfg)
                if name==HOST: engine.save(engine.ROOT/'xray.json',cfg)
                proxies.append(subprocess.Popen([SB,'run','-c',name+'.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
                time.sleep(.5)
                assert proxies[-1].poll() is None
            engine.manage('xray','start',VERSION)
            connect(listener).close()
            if load: load.start()
            watcher_app=watch(listener,managed_pid(),proxies[0],load)
            try:
                assert json.loads((engine.ROOT/'xray.json').read_text())==cfg
                if load: load.phase(b'B')
                backup=managed_pid()
                if smart:
                    assert all(p.poll() is None for p in proxies)
                    load.slow = b'B'
                    for step,tag in [(2,b'A'),(3,b'B')]:
                        flag=Path(os.environ['RUNNER_TEMP'])/('step-'+str(step))
                        deadline=time.monotonic()+210
                        while not flag.exists():
                            assert watcher_app.poll() is None and time.monotonic()<deadline
                            time.sleep(.1)
                        load.phase(tag)
                        load.slow=tag
                else:
                    proxies.append(subprocess.Popen(proxies[0].args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
                if streams:
                    deadline=time.monotonic()+210
                    while not (Path(os.environ['RUNNER_TEMP'])/'baseline-ready').exists():
                        assert watcher_app.poll() is None and time.monotonic()<deadline
                        time.sleep(.1)
                    load.phase(b'A')
                    load.failure(gate,proxies[0],watcher_app)
                    assert json.loads((engine.ROOT/'xray.json').read_text())==cfg
                    load.finish()
                    connect(listener).close()
                    print('PASS active B after server and relay failures')
                    return
                started=time.monotonic()
                assert watcher_app.wait(timeout=395 if smart else 105)==0
                if load: load.phase(b'A')
                assert managed_pid()!=backup
                assert json.loads((engine.ROOT/'xray.json').read_text())==json.loads((profiles/(HOST+'.json')).read_text())
                if smart:
                    Path('quic-stop').touch()
                    assert client.wait(timeout=18)==0
                proxies[1].terminate()
                proxies[1].wait(timeout=4)
                connect(listener).close()
                print('PASS Smart return with both proxies live' if smart else 'PASS primary restored after two probes',round(time.monotonic()-started,2),'seconds')
            finally:
                if watcher_app.poll() is None: watcher_app.kill()
                watcher_app.wait(timeout=4)
        finally:
            if load: load.close()
            for proxy in proxies+bridges:
                proxy.terminate()
                proxy.wait(timeout=4)
            engine.stop('xray')
            web.shutdown()

def case(kind):
    with socket.socket() as listener:
        listener.bind((HOST,0))
        listener.listen()
        listener.settimeout(5)
        with socket.socket() as reserve:
            reserve.bind((HOST,0))
            server,outbound=fixture(kind,reserve.getsockname()[1])
        engine.save(Path('server.json'),dict(inbounds=[server],outbounds=[dict(type='direct',tag='echo')],
            route=dict(rules=[dict(ip_cidr=['127.0.0.1/32'],port=listener.getsockname()[1],
                                   action='route',outbound='echo'),dict(action='reject')])))
        cfg=dict(inbounds=[dict(listen=HOST,port=19081,protocol='socks',settings=dict(udp=True))],
                 outbounds=[outbound])
        engine.save(engine.ROOT/'xray.json',cfg)
        proxy=subprocess.Popen([SB,'run','-c','server.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(.5)
            assert proxy.poll() is None, 'server startup'
            engine.manage('xray','start',VERSION)
            connect(listener).close()
            assert proxy.poll() is None
            print('PASS roundtrip',kind)
            if kind=='vless':
                old=managed_pid()
                if watcher:
                    watch(listener,old)
                    return
                os.kill(old,signal.SIGKILL)
                for _ in range(60):
                    if not engine.running('xray')[1]: break
                    time.sleep(.1)
                assert not engine.running('xray')[1]
                started=time.monotonic()
                engine.manage('xray','recover',VERSION)
                assert managed_pid()!=old
                connect(listener).close()
                print('PASS engine recover',round(time.monotonic()-started,2),'seconds')
                proxy.kill()
                proxy.wait(timeout=4)
                try: connect(listener).close()
                except (OSError,AssertionError,EOFError): pass
                else: raise AssertionError('unexpected bypass')
                proxy=subprocess.Popen([SB,'run','-c','server.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                time.sleep(.7)
                connect(listener).close()
                print('PASS server restart')
        finally:
            proxy.terminate()
            proxy.wait(timeout=5)
            engine.stop('xray')

assert not engine.running('xray')[0]
engine.save(XR.parent/'hash.json',{'xray':hashlib.sha256(XR.read_bytes()).hexdigest()})
engine.save(XR.parent.parent/'state.json',dict(pin=VERSION))
failures=[]
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    certs()
    if fallback:
        if os.getenv('INTEGRATED')=='true':
            import udp_gate
            gate=start_gate()
            try:
                if smart and not streams:
                    python=Path(os.environ['RUNNER_TEMP'])/'quic-env/bin/python'
                    client=subprocess.Popen([python,'-IBu',Path(__file__).with_name('quic_soak.py')])
                    try:
                        for _ in range(100):
                            assert client.poll() is None
                            if Path('quic-ready').exists(): break
                            time.sleep(.1)
                        assert Path('quic-ready').exists()
                        failover()
                    finally:
                        Path('quic-stop').touch()
                        result=client.wait(timeout=18)
                    assert result==0
                else:
                    failover()
            finally:
                gate.terminate()
                gate.wait(timeout=4)
        else:
            failover()
        os.chdir(Path.home())
        sys.exit(0)
    for kind in ('socks','http','shadowsocks','vmess','trojan','vless'):
        if watcher and kind!='vless': continue
        try: case(kind)
        except Exception as e:
            import traceback
            print('FAIL',kind,type(e).__name__,[(Path(r.filename).name,r.lineno) for r in traceback.extract_tb(e.__traceback__)])
            failures.append(kind)
    os.chdir(Path.home())
assert not failures,failures
