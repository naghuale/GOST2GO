"""Nonprivileged preflight. Only the canonical IP, server port and listener PID cross the boundary."""
import json, sys, subprocess, tempfile
from pathlib import Path
if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import engine, proxycheck, tun

def remote(cfg):
    if 'gostMulti' in cfg:
        import multi
        multi.bridge(cfg)
        meta=cfg['gostMulti']
        return dict(address=meta['host'],port=meta['port'])
    import profile_store
    return profile_store.server(cfg)

def endpoint(cfg):
    inbound, = cfg['inbounds']
    if (inbound.get('listen'),inbound.get('port'),inbound.get('protocol'),inbound['settings'].get('udp')) != ('127.0.0.1',19081,'socks',True):
        raise ValueError()
    ob, = cfg['outbounds']
    if ob.get('protocol') not in ('vless','vmess','trojan','shadowsocks','socks') or any(k in cfg for k in ('routing','dns','reverse','observatory')):
        raise ValueError()
    server=remote(cfg)
    ip, = tun.parse_targets(server['address'])
    if ip != str(tun.ipaddress.ip_address(server['address'])):
        raise ValueError()
    return ip

def pair(current,backup):
    import profile_store
    configs=[current,backup]
    ips=','.join(endpoint(cfg) for cfg in configs)
    ports=','.join(str(remote(cfg)['port']) for cfg in configs)
    tun.guard_rules('utun0',ips,ports)
    return ips,ports

def verify_pair(raw):
    ips,ports=pair(json.loads((engine.ROOT/'xray.json').read_bytes()),json.loads(raw))
    interfaces={tun.route_to(ip).get('interface') for ip in tun.probes(ips)}
    name,=interfaces
    if not name or not name.startswith('utun') or tun.MARKER.stat().st_uid or tun.MARKER.read_text()!=tun.pair_digest(name,ips,ports):
        raise ValueError('Guard pair changed')
    uplinks={tun.route_to(ip).get('interface') for ip in ips.split(',')}
    uplink,=uplinks
    if not uplink or uplink.startswith('utun'):
        raise ValueError('Invalid server route')

def check(pin,raw,guarded,bridge=None,backup=None):
    pid=proxycheck.managed_pid('xray',19081)
    session=json.loads((engine.ROOT/'session.json').read_bytes())
    import multi
    multi.require_bridge(session)
    target=endpoint(session)
    port=int(remote(session)['port'])
    if backup:
        import profile_store
        if not guarded: raise ValueError()
        profile_store.unprotected(engine.ROOT,backup)
        _,candidate=profile_store.read(engine.ROOT/'profiles'/(profile_store.valid(backup)+'.json'),backup)
        multi.require_bridge(candidate)
        target,port=pair(session,candidate)
    if pin not in tun.TRUST:
        raise ValueError()
    exe=engine.verified('sing-box',pin)
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'check.json'
        config=tun.full_config(target)
        # Check the outbound schema without binding a listener or changing routes.
        if not bridge and 'ASK' in json.loads(raw).values():
            from transparent_ask import identity
            bridge='49152:'+identity()[1]
        tun.application_rules(config,raw,tun.route_to(target.split(',')[0]).get('interface',''),guarded,bridge)
        path.write_text(json.dumps(config))
        subprocess.run([exe,'check','-c',path],cwd=tmp,check=True,timeout=10,capture_output=True)
    proxycheck.handshake('xray',19081,pid)
    return target,pid,port

if __name__=='__main__':
    try:
        print(*check(sys.argv[1],sys.stdin.read(24577),sys.argv[2]=="guard",*sys.argv[3:]))
    except Exception:
        sys.exit('Check Xray, UDP, server IP, default routing and sing-box pin')
