"""Access metadata only. Never copy raw log lines to the interface."""
import json,re,sys,os,hashlib,subprocess
from pathlib import Path
root=Path.home()/'Library/Application Support/GOST2GO'
def endpoint(obj):
    ob=obj['outbounds'][0]
    row=(ob.get('settings',{}).get('servers') or ob.get('settings',{}).get('vnext') or [{}])[0]
    return ob['protocol'],row.get('address',''),row.get('port',0)
def current():
    return endpoint(json.loads((root/'xray.json').read_text()))
ROUTES = {'direct':'DIRECT', 'proxy':'PROXY', 'reject':'REJECT',
          'gost2go-block':'REJECT', 'g2g-exit':'CHAIN', 'g2g-dot':'DoT'}
ROUTES.update({f'g2g-dot-{i}':'DoT' for i in range(1,17)})
EVENT = re.compile(
    r'(\d\d:\d\d:\d\d)(?:\.\d+)? from \S+ (accepted|rejected)\s+'
    r'(?:(tcp|udp):)?(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9_.-]{1,253}):(\d{1,5})\b'
    r'(?: \[(?:[a-zA-Z0-9_.-]* (?:->|>>|==>) )?([a-zA-Z0-9_.-]+)\])?')


def site_rule(tag):
    match = re.fullmatch(r'g2gs\.(PROXY|DIRECT|REJECT)\.([1-9][0-9]{0,6})\.([0-9a-f]{2,126})',tag or '')
    if match:
        try:
            code = bytes.fromhex(match[3]).decode('ascii')
            if re.fullmatch('[A-Z0-9][A-Z0-9_!.-]{0,62}',code):
                return dict(category=code,line=int(match[2]),action=match[1])
        except ValueError:
            pass


def events(data, ids=None, ports=None, sites=None):
    rows = []
    seen_ports = {}
    for line in reversed(data.splitlines()):
        match = EVENT.search(line)
        if not match:
            continue
        stamp, state, net, dest, port, tag = match.groups()
        if not 0 < int(port) <= 65535:
            continue
        # A listener rejection is not evidence that a routing rule ran.
        route = ROUTES.get(tag, 'Unknown') if state == 'accepted' else 'Unknown'
        site = site_rule(tag) if state == 'accepted' else None
        if site:
            route = site['action']
        rows.append([stamp, state, net or '—', dest, port, route])
        if ids is not None:
            # Opaque keys distinguish repeated requests without exposing raw metadata.
            ids.append(hashlib.sha256(line.encode()).hexdigest()[:32])
            if site and sites is not None:
                sites[ids[-1]] = site
            if ports is not None and net == 'tcp':
                source = re.search(r' from (?:tcp:)?127\.0\.0\.1:(\d{1,5}) ', match[0])
                if source:
                    local = source[1]
                    if local in seen_ports:
                        # Reuse makes ownership ambiguous even if one request was rejected.
                        ports.pop(seen_ports[local], None)
                    elif state == 'accepted' and route not in ('REJECT','DoT'):
                        ports[ids[-1]] = local
                    seen_ports[local] = ids[-1]
        if len(rows) == 250:
            break
    return rows


def session_key(folder):
    try:
        st = (folder/'session.json').stat()
        return f'{st.st_ino}-{st.st_mtime_ns}'
    except OSError:
        return ''


def snapshot(measure=False, identify=False):
    key = session_key(root)
    proto,host,port=current()
    log=root/'access.log'
    rows=[]
    ids=[]
    sites = {}
    ports = {}
    if log.is_file():
        with log.open('rb') as f:
            size=os.fstat(f.fileno()).st_size
            f.seek(max(0,size-131072))
            data=f.read(131072).decode(errors='replace')
        rows = events(data, ids, ports, sites)
        if size>4194304:
            with log.open('r+b') as out:out.truncate(0)
    owners = {}
    if identify and key and ports:
        try:
            from socket_stats import applications
            owners = applications(ports)
        except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError):
            pass
    samples = {}
    if measure and key and ports:
        try:
            from socket_stats import sample
            samples = sample(ports)
        except (ValueError, OSError, subprocess.SubprocessError, IndexError):
            pass
    if key != session_key(root):
        key, samples, owners = '', {}, {}
    print(json.dumps(dict(sites=sites,owners=owners,samples=samples,session=key,proto=proto,host=host,port=port,rows=rows,ids=ids)))
if __name__=='__main__':
    if sys.argv[1:] == ['--host']:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from profile_store import active_name
        print(active_name(root,json.loads((root/'xray.json').read_text())))
    else:
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        snapshot("--tcp" in sys.argv, "--owners" in sys.argv)
