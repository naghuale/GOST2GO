"""Private SOCKS chain. No system proxy, TUN, DNS resolver or external endpoints."""
import json, socket, struct, subprocess, sys, tempfile, time
from pathlib import Path
from contextlib import closing
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import tun
ip='127.0.0.1'
root=Path.home()/'Library/Application Support/GOST2GO'
sb=root/'sing-box/1.14.9/sing-box'
xr=root/'xray/26.11.9/xray'
def listener(udp=False):
    s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind((ip,0))
    s.settimeout(1)
    if not udp: s.listen()
    return s

def read(s,n):
    b=b''
    while len(b)<n:
        chunk=s.recv(n-len(b))
        if not chunk: raise ConnectionError()
        b+=chunk
    return b

def request(s,cmd,port):
    s.sendall(bytes([5,1,0]))
    if read(s,2)!=bytes([5,0]): raise ConnectionError()
    addr=socket.inet_aton(ip)+struct.pack('!H',port)
    s.sendall(bytes([5,cmd,0,1])+addr)
    if read(s,4)!=bytes([5,0,0,1]): raise ConnectionError()
    host,port=struct.unpack('!4sH',read(s,6))
    assert socket.inet_ntoa(host) in (ip,'0.0.0.0')
    return ip,port

def exchange():
    with socket.create_connection((ip,front),timeout=1) as c:
        request(c,1,tcp.getsockname()[1])
        c.sendall(b'hello')
        with closing(tcp.accept()[0]) as peer:
            peer.settimeout(1)
            assert read(peer,5)==b'hello'
            peer.sendall(b'reply')
            assert read(c,5)==b'reply'

def dns(kind):
    # Synthetic test.invalid question and empty response, both local.
    msg=bytes.fromhex('020301000001000000000000')+b'\x04test\x07invalid\0'+struct.pack('!HH',kind,1)
    with socket.create_connection((ip,front),timeout=1) as c, listener(True) as u:
        relay=request(c,3,0)
        prefix=bytes([0,0,0,1])+socket.inet_aton(ip)+struct.pack('!H',udp.getsockname()[1])
        u.sendto(prefix+msg,relay)
        data,addr=udp.recvfrom(1024)
        assert data==msg and addr[0]==ip
        reply=data[:2]+bytes.fromhex('8180')+data[4:]
        udp.sendto(reply,addr)
        assert u.recv(1024)==prefix+reply

def start(exe,config):
    path=Path(tmp)/(exe.name+'.json')
    path.write_text(json.dumps(config))
    proc=subprocess.Popen([exe,'run','-c',path],cwd=tmp,env={'HOME':tmp})
    children.append(proc)
    port=back if exe==xr else front
    for _ in range(80):
        if proc.poll() is not None: raise RuntimeError(exe.name)
        try:
            with socket.create_connection((ip,port),timeout=.1): return proc
        except OSError: time.sleep(.05)
    raise TimeoutError()

with tempfile.TemporaryDirectory() as tmp, listener() as tcp, listener(True) as udp:
    with listener() as a,listener() as b:
        front,back=a.getsockname()[1],b.getsockname()[1]
    config=tun.full_config('1.1.1.1')
    out=config['outbounds'][0]
    out['server_port']=back
    config['inbounds']=[dict(type='socks',listen=ip,listen_port=front)]
    config['route']={'final':'xray'}
    config['log']={'level':'panic'}
    xconfig=dict(log=dict(loglevel='none'),inbounds=[dict(listen=ip,port=back,protocol='socks',
        settings=dict(udp=True,ip=ip))],outbounds=[dict(protocol='freedom',settings={})])
    children=[]
    try:
        x=start(xr,xconfig)
        s=start(sb,config)
        for _ in range(100): exchange()
        dns(1)
        dns(28)
        print('PASS 100 TCP round trips and UDP DNS A/AAAA')
        for victim in (x,s):
            victim.kill()
            victim.wait(timeout=3)
            for probe in (exchange,lambda:dns(1)):
                try: probe()
                except OSError: pass
                else: raise AssertionError('unexpected delivery')
            for sock in (tcp,udp):
                sock.settimeout(.3)
                try: sock.accept() if sock is tcp else sock.recv(1024)
                except socket.timeout: pass
                else: raise AssertionError('unexpected fallback')
                sock.settimeout(1)
            if victim is x: x=start(xr,xconfig)
            else: s=start(sb,config)
            exchange()
            dns(28)
            print('PASS crash and manual restart',Path(victim.args[0]).name)
    finally:
        for proc in children:
            if proc.poll() is None: proc.kill()
            proc.wait(timeout=3)
