"""One private mixed listener. No profile writes, system routes or fallback."""
import base64, configparser, ipaddress, json, os, re, select, socket
import subprocess, sys, time, uuid
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit
sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine

PORT = 19182

def require(ok):
    if not ok:
        raise ValueError('Invalid profile')

def host(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        require(value and len(value)<=253 and all(
            re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', x)
            for x in value.split('.')))
        return value

def key(value):
    require(len(base64.b64decode(value, validate=True)) == 32)
    return value

def wireguard(raw):
    cfg = configparser.ConfigParser(interpolation=None, delimiters=('=',), inline_comment_prefixes=('#',))
    cfg.read_string(raw)
    require(cfg.sections()==['Interface','Peer'] and not cfg.defaults())
    i,p = cfg['Interface'],cfg['Peer']
    require(set(i)=={'address','privatekey'})
    require(set(p)<={'endpoint','publickey','allowedips','presharedkey','persistentkeepalive'})
    ep=urlsplit('//'+p['endpoint'])
    require(ep.port and ep.username is None and not (ep.path or ep.query or ep.fragment))
    ips=[str(ipaddress.ip_interface(x.strip())) for x in i['address'].split(',')]
    allowed=[str(ipaddress.ip_network(x.strip())) for x in p['allowedips'].split(',')]
    require(allowed and set(allowed)<={'0.0.0.0/0','::/0'})
    peer=dict(address=host(ep.hostname),port=ep.port,public_key=key(p['publickey']),allowed_ips=allowed)
    if 'presharedkey' in p:
        peer['pre_shared_key']=key(p['presharedkey'])
    if 'persistentkeepalive' in p:
        peer['persistent_keepalive_interval']=int(p['persistentkeepalive'])
        require(0<=peer['persistent_keepalive_interval']<=65535)
    return dict(type='wireguard',tag='proxy',system=False,address=ips,
                private_key=key(i['privatekey']),peers=[peer])

def outbound(raw):
    require(not any(c.isspace() for c in raw) and not re.search(r'%(?![0-9a-fA-F]{2})',raw))
    u=urlsplit(raw)
    require(u.port and u.username and u.path in ('','/'))
    pairs=parse_qsl(u.query,strict_parsing=True,errors='strict')
    q=dict(pairs)
    require(len(q)==len(pairs))
    name=host(q.pop('sni',u.hostname))
    tls=dict(enabled=True,server_name=name)
    out=dict(tag='proxy',server=host(u.hostname),server_port=u.port,tls=tls)
    user=unquote(u.username,errors='strict')
    if u.scheme in ('hy2','hysteria2','tuic'):
        require(q.pop('insecure','0') in ('0','false'))
        require(q.pop('alpn','h3')=='h3')
        tls['alpn']=['h3']
        if u.scheme=='tuic':
            cc=q.pop('congestion_control','cubic')
            require(cc in ('bbr','cubic','new_reno') and u.password)
            out.update(type='tuic',uuid=str(uuid.UUID(user)),password=unquote(u.password,errors='strict'),congestion_control=cc)
        else:
            require(u.password is None)
            out.update(type='hysteria2',password=user)
    else:
        require(u.scheme=='vless' and u.password is None and q.pop('security')=='reality')
        require(q.pop('type','tcp') in ('tcp','raw') and q.pop('encryption','none')=='none')
        flow=q.pop('flow','')
        require(flow in ('','xtls-rprx-vision'))
        pbk=q.pop('pbk')
        sid=q.pop('sid','')
        require(re.fullmatch('[A-Za-z0-9_-]{43}',pbk) and re.fullmatch('(?:[a-fA-F0-9]{2}){0,8}',sid))
        tls.update(utls=dict(enabled=True,fingerprint=q.pop('fp','chrome')),
                   reality=dict(enabled=True,public_key=pbk,short_id=sid))
        out.update(type='vless',uuid=str(uuid.UUID(user)),flow=flow)
    require(not q)
    return out

def config(raw):
    require(0<len(raw.encode())<=65536)
    raw=raw.strip()
    cfg=dict(log=dict(disabled=True),inbounds=[dict(type='mixed',listen='127.0.0.1',listen_port=PORT)],
             route=dict(final='proxy'))
    if raw.startswith('[Interface]'):
        cfg['endpoints']=[wireguard(raw)]
    else:
        cfg['outbounds']=[outbound(raw)]
    return cfg

def serve(exe,cfg):
    from telemetry import owner
    data=json.dumps(cfg).encode()
    subprocess.run([exe,'check','-c','stdin'],input=data,check=True,timeout=6,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    with subprocess.Popen([exe,'run','-c','stdin'],stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as child:
        try:
            child.stdin.write(data)
            child.stdin.close()
            deadline=time.monotonic()+5
            while child.poll() is None and time.monotonic()<deadline:
                try:
                    with socket.create_connection(('127.0.0.1',PORT),timeout=.5) as s:
                        require(owner('127.0.0.1:'+str(PORT),exe)==child.pid)
                        s.sendall(bytes([5,1,0]))
                        require(s.recv(2)==bytes([5,0]))
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError()
            print('ready',flush=True)
            while child.poll() is None:
                if select.select([sys.stdin],[],[],.3)[0]:
                    return
            raise RuntimeError()
        finally:
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=3)
                except subprocess.TimeoutExpired: child.kill()

if __name__=='__main__':
    try:
        require(os.getuid()!=0)
        raw=json.loads(sys.stdin.buffer.readline(400000))
        cfg=config(raw)
        node=(cfg.get('endpoints') or cfg.get('outbounds'))[0]
        if sys.argv[1]=='preview':
            peer=node.get('peers',[{}])[0]
            print(json.dumps(dict(kind=node['type'],host=node.get('server') or peer['address'],
                                  port=node.get('server_port') or peer['port'])))
        elif sys.argv[1]=='run':
            serve(engine.verified(engine.SB,sys.argv[2]),cfg)
        else:
            raise ValueError()
    except Exception:
        sys.exit('Profile or listener unavailable')
