"""Read-only preflight for the managed local proxy chain. No destination requests."""
import json
import os
from pathlib import Path
import re
import socket
import time
import subprocess
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
import hop_rtt
from telemetry import HOST, owner


def validate(xray, mixed=None):
    inputs = xray.get('inbounds', [])
    if len(inputs) != 1:
        raise ValueError()
    local = inputs[0]
    if (local.get('listen'), local.get('port'), local.get('protocol')) != (HOST, 19081, 'socks'):
        raise ValueError()
    if local.get('settings', {}).get('auth', 'noauth') != 'noauth':
        raise ValueError()
    if not xray.get('outbounds') or xray['outbounds'][0].get('protocol') not in ('http', 'socks', 'trojan','vmess','shadowsocks', 'vless'):
        raise ValueError()
    if mixed is not None:
        # Only the managed, single-path config can be attributed to Xray.
        if mixed != dict(inbounds=[dict(type='mixed', listen=HOST, listen_port=19080)],
                         outbounds=[dict(type='socks', server=HOST, server_port=19081, version='5')]):
            raise ValueError()


def managed_pid(core, port):
    pin = json.loads((engine.ROOT/core/'state.json').read_text())['pin']
    if not re.fullmatch(r'\d+\.\d+\.\d+', pin):
        raise ValueError()
    exe = engine.ROOT/core/pin/core
    pid = owner(f'{HOST}:{port}', engine.session_exe(exe) if core=='xray' else exe)
    if engine.process(core) != pid:
        job = f'gui/{os.getuid()}/{engine.label(core)}'
        info = subprocess.check_output(['/bin/launchctl', 'print', job], text=True, timeout=1)
        if not re.search(rf'(?m)^\s*pid = {pid}\s*$', info):
            raise ValueError()
    return pid


def check(mixed):
    xr = json.loads((engine.ROOT/'session.json').read_text())
    sb = json.loads((engine.ROOT/'sing-box.json').read_text()) if mixed else None
    if mixed and not isinstance(sb, dict):
        raise ValueError()
    validate(xr, sb)
    targets = [('xray', 19081)]
    if mixed:
        targets.append(('sing-box', 19080))
    for core, port in targets:
        handshake(core, port)


def handshake(core, port, expected=None):
    pid = managed_pid(core, port)
    if expected is not None and pid != expected:
        raise ValueError()
    started = time.monotonic_ns()
    with socket.create_connection((HOST, port), timeout=1) as sock:
        # SOCKS method negotiation only, no CONNECT or DNS resolution.
        sock.sendall(b'\x05\x01\x00')
        reply = sock.recv(2)
        if len(reply) == 1:
            reply += sock.recv(1)
        if reply != b'\x05\x00':
            raise ValueError()
    elapsed = (time.monotonic_ns() - started) / 1e6
    if managed_pid(core, port) != pid:
        raise ValueError()
    return elapsed


def dns_link(config):
    dns = config.get('dns', {})
    if dns.get('tag') != 'g2g-dns':
        return None
    servers = dns.get('servers', [])
    if len(servers)>1 and dns.get('disableFallbackIfMatch') is True:
        targets = [r.get('outboundTag') for r in config.get('routing',{}).get('rules',[])
                   if r.get('inboundTag') == ['g2g-dns']]
        if targets and targets[-1]=='proxy' and all(str(t).startswith('g2g-dot') for t in targets[:-1]):
            return 'Split DNS'
    if len(servers) != 1:
        return None
    server = servers[0]
    target = next((r.get('outboundTag') for r in config.get('routing', {}).get('rules', [])
                   if r.get('inboundTag') == ['g2g-dns']), None)
    if target == 'g2g-dot' and server.startswith('tcp://') and server.endswith(':853'):
        for out in config.get('outbounds', []):
            stream = out.get('streamSettings', {})
            if (out.get('tag') == target and stream.get('security') == 'tls'
                    and stream.get('sockopt', {}).get('dialerProxy') == 'proxy'):
                return 'DoT'
    if target == 'proxy':
        if server.startswith('https://'):
            return 'DoH'
        if server.startswith('tcp://'):
            return 'TCP'
    return None


def service_map(xpid, spid, measure):
    report = dict(mixed=False, dns=None, samples={})
    if xpid < 2:
        return report
    xr = json.loads((engine.ROOT/'session.json').read_text())
    validate(xr)
    report['dns'] = dns_link(xr)
    report['chain'] = hop_rtt.descriptor(xr)
    targets = [('xray', 19081, xpid)]
    if spid > 1:
        try:
            sb = json.loads((engine.ROOT/'sing-box.json').read_text())
            if not isinstance(sb, dict):
                raise ValueError()
            validate(xr, sb)
            report['mixed'] = True
            targets.append(('sing-box', 19080, spid))
        except (ValueError, OSError):
            pass
    if measure:
        for core, port, expected in targets:
            try:
                report['samples'][core] = [handshake(core, port, expected) for _ in range(3)]
            except (OSError, ValueError, subprocess.SubprocessError):
                report['samples'][core] = []
    return report


def readiness(mixed):
    """Only local SOCKS greetings on listeners owned by our managed cores."""
    result = dict(pid=None, socks=False, mixed=False if mixed else None)
    try:
        pid = managed_pid('xray', 19081)
        result['pid'] = pid
        handshake('xray', 19081, pid)
        result['socks'] = True
        if mixed:
            handshake('sing-box', 19080)
            result['mixed'] = True
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    return result


if __name__ == '__main__':
    try:
        if sys.argv[1:] in (['ready'], ['ready', 'mixed']):
            import signal
            signal.alarm(9)
            print(json.dumps(readiness(len(sys.argv) == 3)))
            sys.exit(0)
        if len(sys.argv) == 5 and sys.argv[1] == 'hops':
            path = engine.ROOT/'session.json'
            raw = path.read_bytes()
            cfg = json.loads(raw)
            validate(cfg)
            pid = int(sys.argv[2])
            def guard():
                if path.read_bytes() != raw or managed_pid('xray',19081) != pid:
                    raise ValueError()
            import signal
            signal.alarm(22)
            print(json.dumps(hop_rtt.measure(cfg,sys.argv[3],sys.argv[4],guard)))
            sys.exit(0)
        if len(sys.argv) == 4 and sys.argv[1] in ('layout','latency'):
            print(json.dumps(service_map(int(sys.argv[2]), int(sys.argv[3]), sys.argv[1]=='latency')))
            sys.exit(0)
        if sys.argv[1:] not in (['mixed'], ['socks']):
            raise ValueError()
        check(sys.argv[1] == 'mixed')
    except Exception:
        sys.exit(1)
