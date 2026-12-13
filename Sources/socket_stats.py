"""One numeric nettop sample. Only the verified Xray SOCKS ingress on lo0."""
import csv
import json
import re
import subprocess
from collections import Counter


def parse(text, listener):
    lines = csv.reader(text.splitlines())
    header = next(lines, [])
    prefix = f'tcp4 127.0.0.1:{listener}<->127.0.0.1:'
    result = {}
    for fields in lines:
        if not fields or not fields[0].startswith(prefix):
            continue
        row = dict(zip(header, fields))
        port = fields[0][len(prefix):]
        if not port.isdecimal() or row.get('interface') != 'lo0' or row.get('state') != 'Established':
            continue
        if port in result:
            result[port] = None
            continue
        # Xray writes the client's downloads, and reads its uploads.
        rx, tx = row.get('bytes_out',''), row.get('bytes_in','')
        if not rx.isdecimal() or not tx.isdecimal() or max(int(rx),int(tx)) >= 2**64:
            continue
        rtt = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?) ms',row.get('rtt_avg','').strip())
        ms = float(rtt[1]) if rtt else None
        result[port] = dict(rx=int(rx),tx=int(tx),rtt=ms if ms and 0 < ms < 60000 else None)
    return result


def sample(ports, listener=19081, exe=None):
    counts = Counter(ports.values())
    candidates = {key:port for key,port in ports.items() if counts[port] == 1}
    if not candidates:
        return {}
    import telemetry
    if exe is None:
        exe = telemetry.engine.session_exe(telemetry.engine.ROOT/'xray'/telemetry.VERSION/'xray')
    pid = telemetry.owner('127.0.0.1:'+str(listener),exe)
    output = subprocess.check_output(['/usr/bin/nettop','-n','-m','tcp','-x','-t','loopback',
        '-p',str(pid),'-L','1','-J','interface,state,bytes_in,bytes_out,rtt_avg'],
        text=True,timeout=1.5,stderr=subprocess.DEVNULL,env={'LC_ALL':'C'})
    if telemetry.engine.identity(pid) != str(exe):
        return {}
    stats = parse(output, listener)
    return {key:stats[port] for key,port in candidates.items() if stats.get(port)}


def client_pids(text, listener, server_pid):
    """Match both ends of a loopback connection, never just the process name."""
    address = f'127.0.0.1:{listener}'
    remote = re.compile(r'127\.0\.0\.1:(\d{1,5})')
    clients, accepted = {}, Counter()
    pid = None
    for line in text.splitlines():
        if line.startswith('p'):
            pid = int(line[1:]) if line[1:].isdigit() else None
        elif pid and line.startswith('n'):
            local, _, peer = line[1:].partition('->')
            if local == address and pid == server_pid and remote.fullmatch(peer):
                accepted[peer] += 1
            if peer == address and pid != server_pid and remote.fullmatch(local):
                clients.setdefault(local, []).append(pid)
    return {local.split(':')[1]: owners[0] for local, owners in clients.items()
            if len(owners) == 1 and accepted[local] == 1}


def applications(ports, listener=19081, exe=None):
    """Only request TCP metadata for the SOCKS port. No arguments or file paths in output."""
    import engine
    from pathlib import Path
    if exe is None:
        pin = json.loads((engine.ROOT/'xray'/'state.json').read_bytes())['pin']
        if not isinstance(pin,str) or not re.fullmatch(r'\d+\.\d+\.\d+',pin):
            return {}
        exe = engine.session_exe(engine.ROOT/'xray'/pin/'xray')
    records = subprocess.check_output(['/usr/sbin/lsof','-nP','-a',f'-iTCP:{listener}',
        '-sTCP:LISTEN,ESTABLISHED','-Fpn'],stderr=subprocess.DEVNULL,text=True,timeout=1.5)
    servers = []
    pid = None
    for line in records.splitlines():
        if line.startswith('p'):
            pid = int(line[1:])
        if line == f'n127.0.0.1:{listener}':
            servers.append(pid)
    if len(servers) != 1 or not servers[0] or engine.identity(servers[0]) != str(exe):
        return {}
    clients = client_pids(records,listener,servers[0])
    counts = Counter(ports.values())
    names, result = {}, {}
    for key, port in ports.items():
        pid = clients.get(port)
        if not pid or counts[port] != 1:
            continue
        if pid not in names:
            names[pid] = engine.identity(pid)
        if names[pid]:
            result[key] = dict(pid=pid, name=Path(names[pid]).name, executable=names[pid])
    return result
