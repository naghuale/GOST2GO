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

def destination(cfg):
    node=(cfg.get('endpoints') or cfg.get('outbounds'))[0]
    peer=node.get('peers',[{}])[0]
    return dict(kind=node['type'],host=node.get('server') or peer['address'],
                port=node.get('server_port') or peer['port'])

def saved(raw):
    import secrets
    meta=destination(config(raw))
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1',0))
        port=reserve.getsockname()[1]
    account={'user':'g2g-multi','pass':secrets.token_hex(24)}
    server=dict(address='127.0.0.1',port=port,users=[account])
    return dict(gostMulti=dict(raw=raw,**meta),
                inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',settings=dict(udp=True))],
                outbounds=[dict(protocol='socks',settings=dict(servers=[server]))])

def bridge(profile):
    meta=profile['gostMulti']
    cfg=config(meta['raw'])
    require(dict(raw=meta['raw'],**destination(cfg))==meta)
    ob,=profile['outbounds']
    server,=ob['settings']['servers']
    account,=server['users']
    require(ob['protocol']=='socks' and server['address']=='127.0.0.1'
            and 1024<=server['port']<=65535 and account['user']=='g2g-multi'
            and re.fullmatch('[0-9a-f]{48}',account['pass']))
    cfg['inbounds']=[dict(type='socks',listen='127.0.0.1',listen_port=server['port'],
                          users=[dict(username=account['user'],password=account['pass'])])]
    return cfg

def authenticate(sock,inbound):
    def exact(n):
        buf=b''
        while len(buf)<n:
            part=sock.recv(n-len(buf))
            require(part)
            buf+=part
        return buf
    users=inbound.get('users')
    method=2 if users else 0
    sock.sendall(bytes([5,1,method]))
    require(exact(2)==bytes([5,method]))
    if users:
        u=users[0]['username'].encode()
        pwd=users[0]['password'].encode()
        sock.sendall(bytes([1,len(u)])+u+bytes([len(pwd)])+pwd)
        require(exact(2)==bytes([1,0]))

def require_bridge(profile):
    if 'gostMulti' not in profile:
        return
    from telemetry import owner
    inbound=bridge(profile)['inbounds'][0]
    port=inbound['listen_port']
    pin=json.loads((engine.ROOT/'sing-box/state.json').read_bytes())['pin']
    exe=engine.verified('sing-box',pin)
    with socket.create_connection(('127.0.0.1',port),timeout=1) as sock:
        owner('127.0.0.1:'+str(port),exe)
        authenticate(sock,inbound)

def save_profile(raw):
    import fcntl, profile_store
    root=engine.ROOT
    obj=saved(raw)
    with (root/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for k,data in [('sing-box',bridge(obj)),('xray',obj)]:
            pin=json.loads((root/k/'state.json').read_bytes())['pin']
            exe=engine.verified(k,pin)
            args=['check','-c','stdin'] if k=='sing-box' else ['run','-test','-format','json','-config','stdin:']
            subprocess.run([exe,*args],input=json.dumps(data).encode(),capture_output=True,timeout=10,check=True)
        return profile_store.duplicate(profile_store.directory(root/'profiles'),'127.0.0.1',
                                       json.dumps(obj).encode()).split()[-1]

def serve(exe,cfg):
    from telemetry import owner
    inbound=cfg['inbounds'][0]
    port=inbound['listen_port']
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
                    with socket.create_connection(('127.0.0.1',port),timeout=.5) as s:
                        require(owner('127.0.0.1:'+str(port),exe)==child.pid)
                        authenticate(s,inbound)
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
        if sys.argv[1]=='save':
            print(save_profile(raw))
        elif sys.argv[1]=='saved':
            import profile_store
            name=profile_store.valid(raw)
            profile_store.unprotected(engine.ROOT,name)
            _,obj=profile_store.read(engine.ROOT/'profiles'/(name+'.json'),name)
            serve(engine.verified(engine.SB,sys.argv[2]),bridge(obj))
        elif sys.argv[1]=='preview':
            print(json.dumps(destination(config(raw))))
        elif sys.argv[1]=='run':
            serve(engine.verified(engine.SB,sys.argv[2]),config(raw))
        else:
            raise ValueError()
    except Exception:
        sys.exit('Profile or listener unavailable')
