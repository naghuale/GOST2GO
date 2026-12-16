"""Read only the managed SOCKS inbound. Never aggregate both cores."""
import ipaddress, time, os
import json
from pathlib import Path
import re
import socket
import subprocess
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine

VERSION = '26.11.9'
PREFIX = 'inbound>>>gost2go>>>traffic>>>'
HOST = '127.0.0.1'


def enable(cfg, version):
    # Only the disposable session, and only the tested stock layout.
    inputs = cfg.get('inbounds', [])
    if version != VERSION or len(inputs) != 1 or any(
            key in cfg for key in ('api', 'stats', 'policy', 'metrics')):
        return
    inbound = inputs[0]
    if (inbound.get('listen'), inbound.get('port'), inbound.get('protocol'),
            inbound.get('tag')) != (HOST, 19081, 'socks', None):
        return
    if any(o.get('tag') in ('gost2go', 'g2g-api') for o in cfg['outbounds']):
        return
    try:
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
    except OSError:
        return
    inbound['tag'] = 'gost2go'
    cfg.update(stats={}, api=dict(tag='g2g-api', listen=f'{HOST}:{port}',
                                  services=['StatsService']),
               policy=dict(system=dict(statsInboundUplink=True, statsInboundDownlink=True)))


def counters(payload):
    values = {}
    for entry in payload['stat']:
        name = entry['name']
        if name not in (PREFIX+'uplink', PREFIX+'downlink'):
            continue
        # The protobuf JSON encoder omits zero int64 values.
        raw = entry.get('value', 0)
        if name in values or not re.fullmatch(r'[0-9]{1,19}', str(raw)) or int(raw) >= 2**63:
            raise ValueError()
        values[name] = int(raw)
    return dict(rx=values[PREFIX+'downlink'], tx=values[PREFIX+'uplink'])


def owner(address, exe):
    lines = subprocess.check_output(
        ['/usr/sbin/lsof', '-nP', '-a', '-iTCP:'+address.split(':')[1],
         '-sTCP:LISTEN', '-Fn'], text=True, timeout=1).splitlines()
    if [line for line in lines if line.startswith('n')] != ['n'+address]:
        raise ValueError()
    pid = int(lines[0][1:])
    if engine.identity(pid) != str(exe):
        raise ValueError()
    return pid


def managed_chain(cfg):
    outputs = cfg.get('outbounds', [])
    if not isinstance(outputs, list) or len(outputs) != 2 or 'routing' in cfg:
        return False
    end, start = outputs
    for ob, tag in ((end, 'g2g-exit'), (start, 'g2g-entry')):
        if not isinstance(ob, dict) or set(ob) - {'tag','protocol','settings','streamSettings'}:
            return False
        if ob.get('tag') != tag or ob.get('protocol') not in ('vless','trojan','vmess','shadowsocks','http','socks'):
            return False
        stream = ob.get('streamSettings', {})
        if not isinstance(stream, dict) or stream.get('network','tcp') != 'tcp':
            return False
        if set(stream) - {'network','security','tlsSettings','sockopt'}:
            return False
    return (end.get('streamSettings', {}).get('sockopt') == {'dialerProxy':'g2g-entry'}
            and 'sockopt' not in start.get('streamSettings', {}))


def can_probe(cfg):
    # A DIRECT rule could make a successful SOCKS request misleading.
    return managed_chain(cfg) or ('routing' not in cfg and len(cfg['outbounds']) == 1 and
            cfg['outbounds'][0]['protocol'] in ('vless', 'trojan','vmess','shadowsocks', 'http', 'socks'))


def probe(cfg):
    if not can_probe(cfg):
        raise ValueError()
    result = subprocess.check_output([
        '/usr/bin/curl', '-q', '--silent', '--fail', '--proto', '=https',
        '--proxy', 'socks5h://127.0.0.1:19081', '--noproxy', '',
        '--connect-timeout', '4', '--max-time', '8', '--max-filesize', '128',
        '--write-out', '\\n%{http_code} %{time_total} %{time_appconnect} %{time_namelookup} %{time_connect} %{time_starttransfer}', 'https://api.ipify.org'],
        env={'LC_ALL': 'C'}, timeout=9, text=True)
    return parse_response(result)


def parse_response(result):
    body, meta = result.rsplit('\n', 1)
    status, elapsed, tls, *timings = meta.split()
    extra = {}
    if timings:
        lookup, connected, first = map(float,timings)
        if not 0 <= lookup <= connected <= float(tls) <= first <= float(elapsed):
            raise ValueError()
        # curl connects to the local SOCKS socket. appconnect includes proxy setup.
        extra = dict(localTCPMS=(connected-lookup)*1000, firstByteMS=first*1000,
                     readyMS=float(tls)*1000)
    if status != '200' or not 0 < float(tls) <= float(elapsed) <= 9:
        raise ValueError()
    return dict(ip=str(ipaddress.ip_address(body.strip())), ms=round(float(elapsed)*1000),
                tlsMS=round(float(tls)*1000), **extra)


def add_relay(data,pid,*,standalone=False):
    # Guarded ASK and legacy handoff are mutually exclusive.
    names=('ask-stats.json',) if standalone else ('ask-stats.json','handoff-stats.json')
    for name in names:
        try:
            extra=json.loads((engine.ROOT/name).read_bytes())
            if standalone:
                import ask_recovery
                if extra['guard']!=list(ask_recovery.marker()): continue
            elif name=='ask-stats.json' and extra['core']!=pid: continue
            if not 0<=time.time()-extra['stamp']<2: continue
            if type(extra['pid']) is not int or extra['pid']<2: continue
            if not all(type(extra[k]) is int and 0<=extra[k]<2**63 for k in ('rx','tx')): continue
            if not re.fullmatch('[0-9a-f]{32}',extra['epoch']): continue
            os.kill(extra['pid'],0)
            for k in ('rx','tx'): data[k]+=extra[k]
            data['relay']={k:extra[k] for k in ('epoch','rx','tx')}
            return
        except (OSError,KeyError,ValueError,TypeError,OverflowError):
            continue


def read(expected_session=None, path=engine.ROOT/'session.json'):
    raw = path.read_text()
    cfg = json.loads(raw)
    address = cfg['api']['listen']
    if (cfg['api'].get('tag') != 'g2g-api' or cfg['api'].get('services') != ['StatsService']
            or cfg['inbounds'][0].get('tag') != 'gost2go'):
        raise ValueError()
    if not re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{3,4}', address):
        raise ValueError()
    exe = engine.session_exe(engine.ROOT/'xray'/VERSION/'xray',cfg)
    pid = owner(address, exe)
    session = f'{pid}@{address}'
    via_chain = managed_chain(cfg)
    if via_chain:
        session += '/chain'
    if expected_session is not None:
        if expected_session != session or owner(HOST+':19081', exe) != pid:
            raise ValueError()
        try:
            data = probe(cfg)
        except subprocess.TimeoutExpired:
            data = dict(failure='timeout')
        except subprocess.CalledProcessError as error:
            data = dict(failure={28:'timeout', 35:'tls', 60:'tls', 22:'http'}.get(error.returncode, 'connection'))
        if path.read_text() != raw or owner(address, exe) != pid or owner(HOST+':19081', exe) != pid:
            raise ValueError()
    else:
        output = subprocess.check_output(
            [exe, 'api', 'statsquery', '-s', address, '-t', '1', '-pattern', PREFIX],
            timeout=2, env={'NO_PROXY': '*'}, text=True)
        data = counters(json.loads(output))
        add_relay(data,pid)
        data['canProbe'] = can_probe(cfg)
    return dict(data, session=session, viaChain=via_chain)


def relay_snapshot():
    # Graph only. Never report core availability or run probes on this fallback.
    data=dict(rx=0,tx=0,canProbe=False,viaChain=False)
    add_relay(data,None,standalone=True)
    if 'relay' not in data: raise ValueError('No live guarded relay')
    data['session']='ask/'+data['relay']['epoch']
    return data


def chart_read():
    try:
        sample=read()
    except (OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError):
        return relay_snapshot()
    if 'relay' not in sample:
        # StatsService may become ready before the publisher adopts its PID.
        try: return relay_snapshot()
        except (ValueError,OSError): pass
    return sample


if __name__ == '__main__':
    try:
        if len(sys.argv) == 1:
            print(json.dumps(chart_read()))
        elif sys.argv[1:] == ['health']:
            snapshot = read()
            if not snapshot['canProbe'] or snapshot['viaChain']:
                sys.exit(1)
            result = read(snapshot['session'])
            print('failed' if 'failure' in result else 'healthy')
        elif len(sys.argv) == 3 and sys.argv[1] == 'probe':
            print(json.dumps(read(sys.argv[2])))
        else:
            sys.exit(1)
    except Exception:
        # Never pass core output or profile contents into the UI.
        sys.exit(1)
