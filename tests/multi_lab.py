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
    Path('ext').write_text('subjectAltName=DNS:server.test,IP:127.0.0.1,IP:192.0.2.42\nextendedKeyUsage=serverAuth\n')
    run('x509','-req','-in','request','-CA','ca.crt','-CAkey','ca.key','-set_serial','2',
        '-days','1','-extfile','ext','-out','server.crt')

def read(s,n):
    buf=b''
    while len(buf)<n:
        chunk=s.recv(n-len(buf))
        if not chunk: raise EOFError()
        buf+=chunk
    return buf

import ssl, multi, contextlib, threading, select
assert os.environ['RUNNER_ENVIRONMENT']=='github-hosted'
def keys(kind):
    priv=subprocess.check_output(['/opt/homebrew/opt/openssl@3/bin/openssl','genpkey','-algorithm','X25519','-outform','DER'])
    pub=subprocess.check_output(['/opt/homebrew/opt/openssl@3/bin/openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=priv)
    encode=lambda x: base64.b64encode(x[-32:]).decode() if kind=='wireguard' else base64.urlsafe_b64encode(x[-32:]).decode().rstrip('=')
    return encode(priv),encode(pub)

@contextlib.contextmanager
def process(args,data=None,keep=False):
    p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        if data is not None:
            p.stdin.write(json.dumps(data).encode()+b'\n')
            p.stdin.flush()
        if not keep:
            p.stdin.close()
        time.sleep(.6)
        assert p.poll() is None, 'fixture stopped'
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=5)

def echo(listener):
    while True:
        try: c,_=listener.accept()
        except OSError: return
        with c:
            try: c.sendall(read(c,4096))
            except (OSError,EOFError): pass

def probe(target):
    with socket.create_connection((HOST,19081),timeout=10) as c:
        c.sendall(bytes([5,1,0]))
        assert read(c,2)==bytes([5,0])
        c.sendall(bytes([5,1,0,1])+socket.inet_aton(target)+struct.pack('!H',19410))
        h=read(c,4)
        assert h[1]==0
        read(c,{1:4,4:16}[h[3]]+2)
        data=os.urandom(4096)
        c.sendall(data)
        assert read(c,len(data))==data

import http.server, profile_probe
class Speed(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        body=bytes(profile_probe.SIZE)
        self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        assert int(self.headers['Content-Length'])==profile_probe.UPLOAD_SIZE
        assert len(self.rfile.read(profile_probe.UPLOAD_SIZE))==profile_probe.UPLOAD_SIZE
        self.send_response(204)
        self.end_headers()

def speed(kind,path):
    target='192.0.2.42' if kind=='wireguard' else HOST
    profile_probe.SPEED_URL=f'https://{target}:19413/down'
    profile_probe.UPLOAD_URL=f'https://{target}:19413/up'
    result=profile_probe.measure(path.read_bytes(),XR,lambda:False,speed=True)
    assert result['mbps']>0 and result['upload']>0 and result['ms']>=0
    print('PASS Speed Test 4+1 MiB',kind)

def test(kind):
    uid=str(uuid.uuid4())
    password=secrets.token_hex(18)
    port=19411
    tls=dict(enabled=True,certificate_path='server.crt',key_path='server.key',alpn=['h3'])
    inbound=dict(type=kind,listen=HOST,listen_port=port,tls=tls,users=[dict(password=password)])
    cmd=[SB,'run','-c','stdin']
    if kind=='wireguard':
        a,b=keys('wireguard')
        c,d=keys('wireguard')
        raw=f'[Interface]\nPrivateKey={a}\nAddress=10.10.0.2/32\n[Peer]\nPublicKey={d}\nEndpoint={HOST}:{port}\nAllowedIPs=0.0.0.0/0'
        inbound=dict(protocol='wireguard',listen=HOST,port=port,
                     settings=dict(secretKey=c,address=['10.10.0.1/32'],mtu=1280,noKernelTun=True,peers=[dict(publicKey=b,allowedIPs=['10.10.0.2/32'])]))
        cmd=[XR,'run','-config','stdin:']
        output=dict(protocol='freedom',settings=dict(redirect=HOST+':0',finalRules=[dict(action='allow',network='tcp',ip=['127.0.0.1/32'],port='19410,19413'),dict(action='block')]))
    else:
        output=dict(type='direct')
        if kind=='vless':
            priv,pub=keys('reality')
            cmd=[XR,'run','-config','stdin:']
            inbound=dict(protocol='vless',listen=HOST,port=port,
                         settings=dict(clients=[dict(id=uid)],decryption='none'),
                         streamSettings=dict(network='tcp',security='reality',
                            realitySettings=dict(target=HOST+':19412',serverNames=['server.test'],
                                                 privateKey=priv,shortIds=['1234abcd'])))
            output=dict(protocol='freedom',settings=dict(redirect=HOST+':0',finalRules=[dict(action='allow',network='tcp',ip=['127.0.0.1/32'],port='19410,19413'),dict(action='block')]))
            raw=f'vless://{uid}@{HOST}:{port}?security=reality&sni=server.test&pbk={pub}&sid=1234abcd'
        else:
            if kind=='tuic':
                inbound['users'][0]['uuid']=uid
                password=uid+':'+password
            raw=f'{kind}://{password}@{HOST}:{port}?sni=server.test'
    name=multi.save_profile(raw)
    path=engine.ROOT/'profiles'/(name+'.json')
    assert path.stat().st_mode & 0o077==0
    profile=json.loads(path.read_bytes())
    cfg=multi.bridge(profile)
    if kind in ('tuic','hysteria2'):
        cfg['outbounds'][0]['tls']['certificate_path']='ca.crt'
    server=dict(inbounds=[inbound],outbounds=[output])
    if cmd[0]==XR:
        server['log']=dict(loglevel='debug',error='fixture.log')
        cfg['log']=dict(level='debug',output='client.log')
    with process(cmd,server):
        with process([sys.executable,'-IB','-c',
                      'import sys,json;sys.path.insert(0,sys.argv[1]);import multi;multi.serve(sys.argv[2],json.loads(sys.stdin.readline()))',
                      str(Path(multi.__file__).parent),SB],cfg,True) as client:
            try:
                assert select.select([client.stdout],[],[],8)[0] and client.stdout.readline()==b'ready\n'
                multi.require_bridge(profile)
                with process([XR,'run','-config','stdin:'],profile):
                    probe('192.0.2.42' if kind=='wireguard' else HOST)
                speed(kind,path)
            finally:
                client.stdin.close()
                client.wait(timeout=6)
            assert client.returncode==0
    print('PASS echo 4096',kind)

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    certs()
    # No public STUN traffic. The guarded Smart lab exercises local UDP separately.
    profile_probe.link_quality.inbound=lambda cfg: None
    profile_probe.link_quality.probe=lambda *args: {}
    original=profile_probe.child
    def private_child(args,**kw):
        if args[0]=='/usr/bin/curl':
            assert args[-1].startswith(('https://127.0.0.1:19413/','https://192.0.2.42:19413/'))
            assert '--proxy' in args and args[args.index('--proxy')+1].startswith('socks5h://127.0.0.1:')
            args[2:2]=['--cacert',str(Path('ca.crt').resolve())]
        return original(args,**kw)
    profile_probe.child=private_child
    web=http.server.ThreadingHTTPServer((HOST,19413),Speed)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('server.crt','server.key')
    web.socket=ctx.wrap_socket(web.socket,server_side=True)
    threading.Thread(target=web.serve_forever,daemon=True).start()
    for exe in (XR,SB):
        engine.save(exe.parent/'hash.json',{exe.name:hashlib.sha256(exe.read_bytes()).hexdigest()})
        engine.save(exe.parent.parent/'state.json',dict(pin=exe.parent.name))
    with socket.socket() as listener, process(['/opt/homebrew/opt/openssl@3/bin/openssl',
                's_server','-accept',HOST+':19412','-tls1_3','-groups','X25519',
                '-alpn','h2,http/1.1','-cert','server.crt','-key','server.key','-www','-quiet']):
        listener.bind((HOST,19410))
        listener.listen()
        threading.Thread(target=echo,args=(listener,),daemon=True).start()
        failures=[]
        for kind in ['hysteria2','tuic','vless','wireguard']:
            try: test(kind)
            except Exception as e:
                import traceback
                print('FAIL',kind,type(e).__name__,[f.lineno for f in traceback.extract_tb(e.__traceback__)])
                for filename in ['fixture.log','client.log']:
                    if Path(filename).exists():
                        log=Path(filename).read_text().lower()
                        print('FAIL indicators',filename,[x for x in ('timeout','handshake','invalid','received','established','accepted','refused','reset','rejected','certificate','no route','unreachable','verify','tls','broken pipe','response','unsupported','eof','failed','dial','connected','wireguard','outbound','inbound') if x in log])
                failures.append(kind)
            finally:
                for filename in ['fixture.log','client.log']:
                    Path(filename).unlink(missing_ok=True)
        if failures: sys.exit(1)
