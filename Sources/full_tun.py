"""Nonprivileged preflight. Only the canonical IP, server port and listener PID cross the boundary."""
import json, sys, subprocess, tempfile
from pathlib import Path
if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import engine, proxycheck, tun

def endpoint(cfg):
    inbound, = cfg['inbounds']
    if (inbound.get('listen'),inbound.get('port'),inbound.get('protocol'),inbound['settings'].get('udp')) != ('127.0.0.1',19081,'socks',True):
        raise ValueError()
    ob, = cfg['outbounds']
    if ob.get('protocol') not in ('vless','vmess','trojan','shadowsocks','socks') or any(k in cfg for k in ('routing','dns','reverse','observatory')):
        raise ValueError()
    settings=ob['settings']
    server, = settings.get('vnext') or settings['servers']
    ip, = tun.parse_targets(server['address'])
    if ip != str(tun.ipaddress.ip_address(server['address'])):
        raise ValueError()
    return ip

def check(pin,raw,guarded,bridge=None):
    pid=proxycheck.managed_pid('xray',19081)
    session=json.loads((engine.ROOT/'session.json').read_bytes())
    target=endpoint(session)
    settings=session['outbounds'][0]['settings']
    port=int((settings.get('vnext') or settings['servers'])[0]['port'])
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
        tun.application_rules(config,raw,tun.route_to(target).get('interface',''),guarded,bridge)
        path.write_text(json.dumps(config))
        subprocess.run([exe,'check','-c',path],cwd=tmp,check=True,timeout=10,capture_output=True)
    proxycheck.handshake('xray',19081,pid)
    return target,pid,port

if __name__=='__main__':
    try:
        print(*check(sys.argv[1],sys.stdin.read(24577),sys.argv[2]=="guard",sys.argv[3] if len(sys.argv)>3 else None))
    except Exception:
        sys.exit('Check Xray, UDP, server IP, default routing and sing-box pin')
