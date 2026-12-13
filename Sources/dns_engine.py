"""Saved routing DNS checks. No system resolver calls, profile activation or traffic logs."""
import hashlib
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import engine
from profile_probe import HOST, child, configuration, guard
from rulecompile import domain, resolvers, dns_routes
from sessionconfig import routed_session
from ruleconfig import parse


def selected(options, host):
    name = domain(host)
    rows = resolvers(options)
    return next((r for r in rows[1:] if ('.'+name).endswith('.'+r['suffix'])),rows[0])


def audit(parsed, root):
    options = parsed.get('dns')
    if not options:
        return dict(servers=[], risks=['Routing DNS is off'])
    entries = resolvers(options)
    risks = []
    if any(row['scheme']=='tcp' for row in entries):
        risks.append('Plain DNS between proxy and resolver')
    if any(rule['action']=='DIRECT' for rule in parsed['rules']):
        risks.append('DIRECT can use local DNS')
    try:
        profile = json.loads((root/'xray.json').read_bytes())
        from profile_store import server
        address = server(profile)['address']
        try:
            ipaddress.ip_address(address)
        except ValueError:
            risks.append('Proxy hostname may require system DNS')
        session = json.loads((root/'session.json').read_bytes())
        from rulecompile import dns_config
        routes, dots = dns_routes(options)
        if session.get('dns') != dns_config(options) or session['routing']['rules'][:len(routes)] != routes:
            risks.append('Session DNS differs from saved rules')
        for i,ip in enumerate(dots):
            tag = 'g2g-dot' if not i else 'g2g-dot-'+str(i)
            stream = next(o['streamSettings'] for o in session['outbounds'] if o.get('tag') == tag)
            if (stream['security'] != 'tls' or stream['sockopt']['dialerProxy'] != 'proxy'
                    or stream['tlsSettings'] != {'serverName':ip}):
                risks.append('Check DoT tunnel')
                break
    except (OSError,ValueError,TypeError,KeyError,IndexError,StopIteration):
        risks.append('Session DNS unavailable')
    return dict(servers=entries, risks=risks)


def read_exact(sock, size):
    data = sock.recv(size,socket.MSG_WAITALL)
    if len(data)!=size:
        raise ValueError()
    return data


def query(port, password, name, kind):
    qid = secrets.token_bytes(2)
    labels = b''.join(bytes([len(part)])+part.encode('ascii') for part in domain(name).split('.'))
    request = qid+struct.pack('!5H',256,1,0,0,0)+labels+b'\0'+struct.pack('!HH',kind,1)
    with socket.create_connection((HOST,port),timeout=10) as sock:
        sock.sendall(b'\x05\x01\x02')
        if read_exact(sock,2)!=b'\x05\x02':
            raise ValueError()
        sock.sendall(b'\x01\x05probe'+bytes([len(password)])+password.encode())
        if read_exact(sock,2)!=b'\x01\x00':
            raise ValueError()
        sock.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x35')
        if read_exact(sock,4)!=b'\x05\x00\x00\x01':
            raise ValueError()
        read_exact(sock,6)
        start = time.monotonic()
        sock.sendall(struct.pack('!H',len(request))+request)
        data = read_exact(sock,int.from_bytes(read_exact(sock,2),'big'))
        ms = round((time.monotonic()-start)*1000,1)
        if len(data)<12 or data[:2]!=qid or not data[2]&128:
            raise ValueError()
        code = data[3]&15
        count = int.from_bytes(data[6:8],'big')
        return dict(ms=ms, status=('OK' if count else 'NODATA') if not code else 'RCODE '+str(code), answers=count)


def measure(cfg, exe, name, kind, env=None):
    # Only the DNS outbound accepts the authenticated probe. No user DIRECT rules.
    with socket.socket() as sock:
        sock.bind((HOST,0))
        port = sock.getsockname()[1]
    password = secrets.token_hex(18)
    cfg['inbounds'] = [dict(tag='test',listen=HOST,port=port,protocol='socks',
        settings=dict(auth='password',accounts=[{'user':'probe','pass':password}],udp=False))]
    cfg['outbounds'] = [dict(protocol='blackhole',tag='deny'),dict(protocol='dns',tag='lookup',
        settings=dict(nonIPQuery='drop'))]+[o for o in cfg['outbounds'] if o['tag']=='proxy' or o['tag'].startswith('g2g-dot')]
    rules = [r for r in cfg['routing']['rules'] if r.get('inboundTag')==['g2g-dns']]
    cfg['routing'] = dict(domainStrategy='AsIs',rules=[
        dict(type='field',inboundTag=['test'],port='53',outboundTag='lookup')]+rules)
    cfg['log'] = dict(loglevel='none')
    exe = engine.runtime_exe(exe,cfg)
    with child([exe,'run','-format','json','-config','stdin:'],stdout=subprocess.DEVNULL,
               env=env or {'NO_PROXY':'*'},cwd=exe.parent) as proc:
        proc.stdin.write(json.dumps(cfg).encode())
        proc.stdin.close()
        for _ in range(35):
            time.sleep(.08)
            try:
                guard(proc,exe,port)
                break
            except subprocess.CalledProcessError:
                continue
        else:
            raise ValueError()
        result = query(port,password,name,kind)
        guard(proc,exe,port)
        return result


def revision(root,text):
    hasher = hashlib.sha256(text.encode())
    hasher.update(b'\0')
    path = root/'xray.json'
    if path.is_file():
        hasher.update(path.read_bytes())
    return hasher.hexdigest()


def probe(root, name, family, token):
    text = (root/'routing.conf').read_text(encoding='utf-8-sig')
    raw = (root/'xray.json').read_bytes()
    if token != hashlib.sha256(text.encode()+b'\0'+raw).hexdigest():
        raise ValueError()
    options = parse(text)['dns']
    row = selected(options,name)
    if family not in ('A','AAAA') or options.get('family','auto').lower() not in ('auto',{'A':'ipv4','AAAA':'ipv6'}[family]):
        raise ValueError()
    if (root/'chain.json').exists() or (root/'session-policy.json').exists():
        raise ValueError()
    clean = configuration(raw,0,'unused')
    cfg = routed_session(clean,text)
    pin = json.loads((root/'xray/state.json').read_bytes())['pin']
    try:
        result = measure(cfg,engine.verified('xray',pin),name,1 if family=='A' else 28)
    except socket.timeout:
        result = dict(status='Timeout',answers=0)
    return dict(result,server=row['url'])


if __name__ == '__main__':
    try:
        req = json.load(sys.stdin)
        print(json.dumps(probe(engine.ROOT,req['name'],req['family'],req['token'])))
    except Exception:
        sys.exit(1)
