"""One session launchd job. No installed daemon, no user configuration at root."""
import socket,re
import hashlib,ipaddress,json,os,plistlib,subprocess,sys,tempfile,time,shutil,fcntl
from pathlib import Path
TRUST={'1.14.9':'6024a94629970495a6ccbb610b30ea5a68a0f6bf491143ae4003a2f2ab384c97',
       '1.14.8':'f74f8161e8f6c690df4dbd1e159d777eb0df58ce8a8bbe3a9ec87ab302343d92'}
LABEL='local.gost2go.utun'
JOB='system/'+LABEL
BASE=Path('/private/var/run/'+LABEL)
def launch(*args):
    return subprocess.run(['/bin/launchctl',*args],capture_output=True,text=True,timeout=12)
# Split the public space into disjoint prefixes. Never install a default route.
EXCLUDED = ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8',
            '169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','198.18.0.0/15',
            '224.0.0.0/3','2002::/16','2001::/32')
# Fixed probes from the dual-stack pilot. Never add a proxy endpoint back to TUN.
STUN_PROBES=('162.159.207.0','2606:4700:49::')

def pin_routes(routes,addresses):
    routes=list(routes)
    for addr in addresses:
        host=ipaddress.ip_network(addr)
        parent=next((net for net in routes if net.version==host.version and host.subnet_of(net)),None)
        if parent is None or parent==host: continue
        routes.remove(parent)
        routes.extend(parent.address_exclude(host))
        routes.append(host)
    return routes

def family_paths(name,addresses=STUN_PROBES):
    return [route_to(addr).get('interface')==name for addr in addresses]

def full_config(endpoint):
    endpoints = parse_targets(endpoint)
    if len(endpoints)>2 or endpoints != endpoint.split(','):
        raise ValueError('Expected one or two distinct public IPs')
    config = make_config(endpoints[0],dual=True)
    # The TUN relay always talks to the IPv4 SOCKS listener on loopback.
    config['outbounds'][0]['inet4_bind_address']='127.0.0.1'
    routes = list(map(ipaddress.ip_network, ('0.0.0.0/0','2000::/3')))
    for hole in map(ipaddress.ip_network, (*EXCLUDED,*endpoints)):
        parent = next((net for net in routes if net.version == hole.version and hole.subnet_of(net)),None)
        if parent is None:
            raise ValueError('Unsupported endpoint')
        routes.remove(parent)
        routes.extend(parent.address_exclude(hole))
    for address in config['inbounds'][0]['address']:
        host=ipaddress.ip_network(address)
        for net in routes:
            if host.version==net.version and host.subnet_of(net):
                routes.remove(net)
                routes.extend(net.address_exclude(host))
                break
    # A client may reuse its UDP source port for a different destination.
    # Do not keep the previous SOCKS association for the next peer.
    config['inbounds'][0].update(route_address=list(map(str,pin_routes(routes,STUN_PROBES))),
                                 udp_mapping='address_and_port_dependent')
    config['route']={'rules':[{'process_name':['xray','xray-mtls','sing-box'],'action':'reject'},
                              # Bound idle SOCKS associations that can outlive a restarted Xray.
                              {'network':'udp','port':53,'action':'route-options','udp_timeout':'5s'},
                              {'network':'udp','port':443,'action':'route-options','udp_timeout':'15s'}],
                     'final':'xray'}
    return config

def guarded_udp(config,port):
    if not 1024<=port<=65535 or port==19081: raise ValueError('Invalid UDP control port')
    config['outbounds'].append(dict(config['outbounds'][0],tag='handoff',server_port=port))
    # Preserve process exclusions, ASK and REJECT, including explicit proxy rules.
    rules=config['route']['rules']
    for rule in rules:
        # A reused source port must not inherit a dormant pre-switch SOCKS
        # association. Active QUIC flows refresh this idle timer on traffic.
        if (rule.get('action')=='route-options' and rule.get('network')=='udp'
                and rule.get('port')==443):
            rule['udp_timeout']='3s'
        if rule.get('outbound')=='xray': rule['outbound']='handoff'
    config['route']['final']='handoff'

def ask_environment(config):
    # Limit competing Go workers only for the local ASK bridge.
    if any(o.get('tag','').startswith('ask-') for o in config.get('outbounds',[])):
        return {'GOMAXPROCS':'2'}
    return {}

class ProcessReady:
    """Check sing-box's view of the TUN addresses without a packet on the uplink."""
    def __init__(self,config):
        tun=config['inbounds'][0]
        self.receiver=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.receiver.bind(('127.0.0.1',0))
        self.receiver.settimeout(.12)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            probe.bind(('127.0.0.1',0))
            self.addr=probe.getsockname()
        self.sender=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.sender.bind(('127.0.0.1',0))
        config['inbounds'].append(dict(type='direct',tag='ready',listen='127.0.0.1',
            listen_port=self.addr[1],network='udp',override_address='127.0.0.1',
            override_port=self.receiver.getsockname()[1]))
        config['outbounds'].append(dict(type='direct',tag='ready-local',inet4_bind_address='127.0.0.1'))
        addresses=[str(ipaddress.ip_interface(a).ip) for a in tun['address']]
        conditions=[dict(interface_address={tun['interface_name']:[ip+('/128' if ':' in ip else '/32')]})
                    for ip in addresses]
        selector=dict(inbound=['ready'],source_port=self.sender.getsockname()[1],
                      source_ip_cidr=['127.0.0.1/32'])
        config['route']['rules'][:0]=[dict(type='logical',mode='and',rules=[selector]+conditions,
            action='route',outbound='ready-local'),dict(inbound=['ready'],action='reject',method='drop')]

    def wait(self):
        started=time.monotonic()
        try:
            while time.monotonic()-started<6:
                nonce=os.urandom(24)
                self.sender.sendto(nonce,self.addr)
                try: packet,peer=self.receiver.recvfrom(128)
                except socket.timeout: continue
                if packet==nonce and peer[0]=='127.0.0.1':
                    return round((time.monotonic()-started)*1000)
            raise RuntimeError('TUN process search not ready')
        finally:
            self.sender.close()
            self.receiver.close()

DNS_PROVIDERS={'cloudflare':('1.1.1.1','cloudflare-dns.com'),
               'quad9':('9.9.9.9','dns.quad9.net'),
               'google':('8.8.8.8','dns.google')}

def default_resolvers():
    data=subprocess.check_output(['/usr/sbin/scutil','--dns'],text=True,timeout=3)
    return parse_resolvers(data)

def local_records(raw):
    if not isinstance(raw,str) or len(raw)>4096: raise ValueError('Invalid local DNS table')
    records={}
    for entry in raw.splitlines():
        if not entry.strip(): continue
        name,sep,value=entry.partition('=')
        name=name.strip().lower().removesuffix('.')
        if (not sep or len(name)>253 or not name.endswith(('.lan','.internal','.home.arpa','.local'))
            or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
                       for part in name.split('.'))):
            raise ValueError('Expected a local host name')
        ip=ipaddress.ip_address(value.strip())
        if '%' in value or not any(ip in ipaddress.ip_network(net) for net in
                                  ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fc00::/7')):
            raise ValueError('Expected a private IPv4 or ULA address')
        row=records.setdefault(name,[])
        if len(records)>32 or str(ip) in row or len(row)>=8: raise ValueError('Invalid local DNS records')
        row.append(str(ip))
    return records

def install_local_dns(config,records):
    if not records: return
    dns=config['dns']
    dns['servers'].append(dict(type='hosts',tag='private-hosts',predefined=records))
    # Terminal local route precedes both encrypted upstreams, including fallback.
    dns.setdefault('rules',[]).insert(0,dict(domain=list(records),action='route',server='private-hosts'))

def encrypted_dns(selection):
    provider,transport=selection.split('/')
    ip,host=DNS_PROVIDERS[provider]
    if transport not in ('https','tls'): raise ValueError('Encrypted DNS required')
    server=dict(type=transport,tag='secure',server=ip,server_port=443 if transport=='https' else 853,
                tls=dict(enabled=True,server_name=host),detour='xray')
    if transport=='https': server['path']='/dns-query'
    return dict(servers=[server],final='secure')

def protect_dns(config,selection,apps,backup=None,monitor=False):
    config['dns']=encrypted_dns(selection)
    if backup is not None:
        if backup not in DNS_PROVIDERS or backup==selection.split('/')[0]:
            raise ValueError('Choose a distinct fallback resolver')
        second=encrypted_dns(backup+'/'+selection.split('/')[1])['servers'][0]
        second['tag']='backup'
        # Explicit bootstrap resolver for direct readiness probes in 1.14.
        config['route']['default_domain_resolver']='secure'
        config['dns'].update(servers=config['dns']['servers']+[second],final='backup',rules=[
            dict(action='evaluate',server='secure',timeout='3s'),
            *[dict(match_response=True,response_rcode=code,action='respond') for code in ('NOERROR','NXDOMAIN','REFUSED')]])
    if monitor:
        config['log']=dict(level='debug',disabled=False)
        config['route']['find_process']=True
    # Explicit addresses prevent automatic handling ahead of process restrictions.
    inbound=config['inbounds'][0]
    resolver=ipaddress.ip_address(config['dns']['servers'][0]['server'])
    if not any(resolver in ipaddress.ip_network(net) for net in inbound['route_address']):
        raise ValueError('Resolver overlaps an excluded route')
    inbound.update(dns_mode='native',dns_address=[str(resolver)])
    guards=[]
    for path,action in apps.items():
        if action in ('ASK','REJECT','TCP-ONLY'):
            guards.append(dict(process_path=[path],port=53,action='reject',
                               network='udp' if action=='TCP-ONLY' else ['tcp','udp']))
    if 'ASK' in apps.values():
        guards.append(dict(process_path_regex=['^/'],port=53,action='hijack-dns'))
        guards.append(dict(port=53,action='reject'))
    else:
        guards.append(dict(port=53,action='hijack-dns'))
    if monitor:
        # Metadata only, never override the destination or inspect decrypted bytes.
        guards.append(dict(network='tcp',port=443,action='sniff',sniffer=['tls'],timeout='100ms'))
    config['route']['rules'][1:1]=guards

def application_rules(config, raw, uplink, guarded=False, bridge=None):
    if len(raw.encode())>24576:
        raise ValueError('Application rules too large')
    apps=json.loads(raw)
    if isinstance(apps,dict) and '$dns' in apps:
        if not guarded: raise ValueError('DNS requires Kill Switch')
        selection=apps.pop('$dns')
        backup=apps.pop('$backup',None)
        monitor=apps.pop('$monitor','0')
        if monitor not in ('0','1'): raise ValueError('Invalid monitor flag')
        local=local_records(apps.pop('$local',''))
        protect_dns(config,selection,apps,backup,monitor=='1')
        install_local_dns(config,local)
    if not isinstance(apps,dict) or len(apps)>32:
        raise ValueError('Invalid application rules')
    if apps: config['route']['find_process']=True
    rules=config['route']['rules']
    token=None
    if 'ASK' in apps.values():
        if not bridge or not re.fullmatch(r'[1-9][0-9]{3,4}:[A-Za-z0-9+/]{43}=',bridge):
            raise ValueError('Start Transparent ASK first')
        port,pin=bridge.split(':')
        if not 1024<=int(port)<=65535:
            raise ValueError('Invalid ASK listener')
        token=os.urandom(32).hex()
    for path,action in apps.items():
        if (not path.startswith('/') or path.startswith('//') or str(Path(path))!=path
                or '..' in Path(path).parts or not path.isprintable() or len(path.encode())>1024
                or Path(path).name in ('','xray','xray-mtls','sing-box') or action not in ('PROXY','DIRECT','REJECT','ASK','TCP-ONLY','NO-QUIC')):
            raise ValueError('Invalid application rule')
        if action=='TCP-ONLY':
            rules.append(dict(process_path=[path],network='udp',action='reject'))
            rules.append(dict(process_path=[path],network='tcp',action='route',outbound='xray'))
        elif action=='NO-QUIC':
            # Cover UDP/443 even when the QUIC handshake cannot be classified.
            selector=dict(process_path=[path],network='udp')
            rules.append(dict(**selector,port=443,action='reject'))
            rules.append(dict(**selector,action='sniff',sniffer=['quic'],timeout='300ms'))
            rules.append(dict(**selector,protocol=['quic'],action='reject'))
            rules.append(dict(process_path=[path],action='route',outbound='xray'))
        elif action=='ASK':
            user=hashlib.sha256(path.encode()).hexdigest()
            tag='ask-'+user[:24]
            config['outbounds'].append(dict(type='http',tag=tag,server='127.0.0.1',server_port=int(port),
                username=user,password=token,tls=dict(enabled=True,server_name='localhost',
                certificate_public_key_sha256=[pin])))
            rules.append(dict(process_path=[path],network='tcp',action='route',outbound=tag))
            udp=dict(process_path=[path],network='udp')
            rules.append(dict(**udp,action='sniff',sniffer=['quic'],timeout='300ms'))
            for net in ('QUIC','UDP'):
                channel=tag+'-'+net.lower()
                config['outbounds'].append(dict(type='trojan',tag=channel,server='127.0.0.1',
                    server_port=int(port),password=hashlib.sha256((token+':'+net+':'+path).encode()).hexdigest(),
                    tls=dict(enabled=True,server_name='localhost',certificate_public_key_sha256=[pin])))
                selector=dict(udp,protocol=['quic']) if net=='QUIC' else udp
                rules.append(dict(**selector,action='route',outbound=channel))
            rules.append(dict(process_path=[path],action='reject'))
        elif action=='REJECT':
            rules.append(dict(process_path=[path],action='reject'))
        else:
            rules.append(dict(process_path=[path],action='route',
                              outbound='app-direct' if action=='DIRECT' else 'xray'))
    if 'DIRECT' in apps.values():
        if guarded:
            raise ValueError('Remove DIRECT rules before enabling Kill Switch')
        if not re.fullmatch('en[0-9]{1,4}',uplink):
            raise ValueError('DIRECT requires a physical en interface')
        config['outbounds'].append(dict(type='direct',tag='app-direct',bind_interface=uplink))

    if token:
        # Without a process path an ASK client must not silently take the default exit.
        rules.append(dict(process_path_regex=['^/'],action='route',outbound='xray'))
        rules.append(dict(network=['tcp','udp'],action='reject'))
    elif any(a in ('TCP-ONLY','NO-QUIC') for a in apps.values()):
        rules.append(dict(process_path_regex=['^/'],network='udp',action='route',outbound='xray'))
        rules.append(dict(network='udp',action='reject'))
    return token

def route_to(ip):
    result=subprocess.run(['/sbin/route','-n','get',*(['-inet6'] if ':' in ip else []),ip],
                          capture_output=True,text=True,timeout=4)
    if result.returncode:
        return {}
    return dict(re.findall(r'^\s*(interface|gateway):\s*(\S+)',result.stdout,re.M))

def probes(endpoint):
    return [next(ip for ip in pair if ip not in endpoint.split(','))
            for pair in [('1.1.1.1','8.8.8.8','9.9.9.9'),('2606:4700:4700::1111','2001:4860:4860::8888','2620:fe::fe')]]

def check_listener(pid):
    if not re.fullmatch('[1-9][0-9]{0,8}',pid):
        raise ValueError('Invalid Xray PID')
    result=subprocess.run(['/usr/sbin/lsof','+c','0','-nP','-a','-p',pid,'-iTCP:19081','-sTCP:LISTEN','-Fnc'],
                          capture_output=True,text=True,timeout=5)
    lines=result.stdout.splitlines()
    if result.returncode or not {'cxray','cxray-mtls'}.intersection(lines) or 'n127.0.0.1:19081' not in lines:
        raise RuntimeError('Xray listener changed')

def job_active():
    state=launch('print',JOB)
    if state.returncode==113:
        return False
    if state.returncode or str(BASE/'session-') not in state.stdout:
        raise RuntimeError('Cannot verify TUN job ownership')
    return True

# Keep this inside the isolated root helper. No configuration or rule text from the UI.
MARKER=Path('/private/var/run/local.gost2go.guard')
def paths_file(): return MARKER.with_suffix('.paths')

def publish_paths(name):
    inspect_guard()
    tmp=BASE/'paths.tmp'
    tmp.write_text(json.dumps([name,socket.if_nametoindex(name),MARKER.stat().st_ino]))
    tmp.chmod(0o644)
    tmp.replace(paths_file())

def read_paths(addresses=STUN_PROBES):
    if not MARKER.exists(): return 'off'
    try:
        if paths_file().is_symlink() or paths_file().stat().st_uid or paths_file().stat().st_mode & 0o022: return 'unknown'
        name,index,inode=json.loads(paths_file().read_text())
        if not re.fullmatch('utun[0-9]+',name) or interfaces().get(name)!=index: return 'unknown'
        flags=family_paths(name,addresses)
        if MARKER.stat().st_ino!=inode: return 'unknown'
        return ''.join('1' if ok else '0' for ok in flags)
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
        return 'unknown'

def pair_digest(name,targets,ports):
    pairs=sorted(zip(targets.split(','),ports.split(',')))
    return hashlib.sha256(json.dumps([name,pairs]).encode()).hexdigest()

def guard_rules(name,target,port):
    targets=parse_targets(target)
    ports=port.split(',')
    if (not re.fullmatch(r'utun[0-9]{1,3}',name) or targets!=target.split(',')
            or len(targets)>2 or len(ports)!=len(targets)):
        raise ValueError('Invalid guard interface or IP')
    if any(not re.fullmatch('[1-9][0-9]{0,4}',p) or int(p)>65535 or int(p) in (53,853,5353,5355) for p in ports):
        raise ValueError('Unsupported server port')
    return (f'table <g2g> const {{ 127.0.0.0/8, ::1, {target} }}\n'
            f'block drop out quick on ! {name} proto {{ tcp udp }} from any to ! <g2g>\n'
            + ''.join(f'block drop out quick proto {{ tcp udp }} from any to {ip} port != {p}\n'
                      for ip,p in zip(targets,ports)))

def pf(*args,rules=None):
    cmd=subprocess.run(['/sbin/pfctl',*args],input=rules,capture_output=True,text=True,
                       env={'LC_ALL':'C','PATH':'/usr/bin:/bin:/sbin:/usr/sbin'},timeout=8)
    if cmd.returncode:
        raise RuntimeError('PF operation failed · check recovery')
    return cmd.stdout+cmd.stderr

def save_guard(record):
    path=BASE/'guard.tmp'
    path.write_text(json.dumps(record))
    path.replace(BASE/'guard.json')

def verify_guard(anchor):
    if not re.fullmatch(r'com\.apple/000\.g2g\.[a-f0-9]{16}',anchor):
        raise RuntimeError('Invalid guard journal')
    if 'Status: Enabled' not in pf('-si') or 'anchor "com.apple/*"' not in pf('-sr'):
        raise RuntimeError('PF or anchor unavailable')
    rules=pf('-a',anchor,'-sr')
    if sum(line.startswith('block ') for line in rules.splitlines())<4:
        raise RuntimeError('PF rule verification failed')
    return hashlib.sha256(rules.encode()).hexdigest()

def inspect_guard():
    path=BASE/'guard.json'
    if not path.exists():
        raise RuntimeError('No Kill Switch journal')
    record=json.loads(path.read_text())
    if verify_guard(record['anchor'])!=record.get('fingerprint'):
        raise RuntimeError('PF rules changed · recover network')

def arm_guard(name,target,port):
    rules=guard_rules(name,target,port)
    anchor='com.apple/000.g2g.'+os.urandom(8).hex()
    if 'anchor "com.apple/*"' not in pf('-sr'):
        raise RuntimeError('PF anchor unavailable')
    pf('-a',anchor,'-nf','-',rules=rules)
    record=dict(anchor=anchor)
    save_guard(record)
    MARKER.touch(exist_ok=False)
    response=pf('-E')
    match=re.search(r'Token\s*:\s*([0-9]+)',response)
    if not match:
        raise RuntimeError('PF reference unavailable')
    record['token']=match[1]
    save_guard(record)
    pf('-a',anchor,'-f','-',rules=rules)
    record['fingerprint']=verify_guard(anchor)
    save_guard(record)

def release_guard():
    path=BASE/'guard.json'
    if not path.exists():
        return
    record=json.loads(path.read_text())
    anchor=record['anchor']
    if not re.fullmatch(r'com\.apple/000\.g2g\.[a-f0-9]{16}',anchor):
        raise RuntimeError('Invalid guard journal')
    if 'token' in record:
        if not re.fullmatch('[0-9]+',record['token']):
            raise RuntimeError('Invalid PF token')
        pf('-a',anchor,'-F','rules')
        if any(line.startswith('block ') for line in pf('-a',anchor,'-sr').splitlines()):
            raise RuntimeError('PF release pending')
        pf('-X',record['token'])
    paths_file().unlink(missing_ok=True)
    MARKER.unlink(missing_ok=True)
    path.unlink()

# The Dynamic Store session belongs to this one-shot launchd job. The DNS
# entry disappears even on SIGKILL. Never write network service preferences.
RESOLVER_PARSER = r"""
def parse_resolvers(data):
    section=data.split('DNS configuration (for ')[0]
    for block in re.split(r'(?m)^resolver #\d+\s*$',section)[1:]:
        if re.search(r'(?m)^\s*domain\s*:',block): continue
        addresses=re.findall(r'(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)',block)
        if addresses: return list(dict.fromkeys(addresses))
    return []

"""
exec(RESOLVER_PARSER)
DNS_LEASE = RESOLVER_PARSER + r"""
import concurrent.futures,contextlib,ctypes as c,hashlib,ipaddress,json,tempfile,os,plistlib,re,select,subprocess,sys,time
if os.geteuid()!=0: sys.exit(1)
owner,core=map(int,sys.argv[1:3])
job,job_path,interface,anchor,fingerprint=sys.argv[5:10]
def output(*args):
    result=subprocess.run(args,check=True,capture_output=True,text=True,timeout=2,
                                   env={'PATH':'/usr/bin:/bin:/sbin:/usr/sbin','LC_ALL':'C'})
    # Match pf() exactly, including any pfctl diagnostics in the saved hash.
    return result.stdout+result.stderr if args[0]=="/sbin/pfctl" else result.stdout

# Loopback is retained by the lease holder, not the restarting core. Only
# standard DNS questions may enter the bounded queue. No disk or ISP fallback.
import queue as fifo,socket,threading,stat
local='127.0.0.1'
buffered=sys.argv[11]=='1'
ready=threading.Event()
pending=fifo.Queue(512)
# A separate TCP budget prevents idle sockets from consuming all file
# descriptors. Waiting UDP packets contain at most 4096 bytes each.
tcp_slots=threading.BoundedSemaphore(128)

generation=0

def read_exact(sock,count,until):
    data=b''
    while len(data)<count:
        sock.settimeout(max(0,until-time.monotonic()))
        part=sock.recv(count-len(data))
        if not part: raise EOFError
        data+=part
    return data

def packet(sock,until):
    length=int.from_bytes(read_exact(sock,2,until),'big')
    if not 12<=length<=65535: raise EOFError
    return read_exact(sock,length,until)

def tag_relay(port):
    if sys.argv[12]!='1': return
    try:
        # Only send an ephemeral port to the requesting account's private
        # journal socket. No hostnames, raw queries or DNS transaction IDs.
        uid=int(sys.argv[10])
        path='/private/tmp/gost2go-dns-'+str(uid)
        st=os.lstat(path)
        if st.st_uid!=uid or st.st_mode&0o077 or not stat.S_ISDIR(st.st_mode): return
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
            channel.settimeout(.01)
            channel.connect(path+'/events')
            user,group=c.c_uint(),c.c_uint()
            if c.CDLL(None).getpeereid(channel.fileno(),c.byref(user),c.byref(group)) or user.value!=uid: return
            if channel.recv(1)==b'B':
                channel.sendall(port.to_bytes(2,'big'))
                channel.recv(1) # Journal consumes the tag before forwarding.
    except OSError: pass

def relay(data,tcp,until):
    addr=sys.argv[4]
    family,level,option=(socket.AF_INET6, socket.IPPROTO_IPV6,125) if ':' in addr else (socket.AF_INET,socket.IPPROTO_IP,25)
    while time.monotonic()<until:
        if not ready.wait(max(0,until-time.monotonic())): return
        epoch=generation
        try:
            with socket.socket(family,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as out:
                # Darwin IPV6_BOUND_IF / IP_BOUND_IF. Never send unbound.
                out.setsockopt(level,option,socket.if_nametoindex(interface))
                if not ready.is_set() or epoch!=generation: continue
                out.settimeout(max(0,until-time.monotonic()))
                out.connect((addr,53))
                tag_relay(out.getsockname()[1])
                out.sendall(len(data).to_bytes(2,'big')+data if tcp else data)
                answer=packet(out,until) if tcp else out.recv(65535)
                if (epoch==generation and ready.is_set() and len(answer)>=12
                        and answer[:2]==data[:2] and answer[2]&128): return answer
        except (OSError,EOFError):
            if ready.is_set() and epoch==generation: return

def serve():
    while True:
        conn,udp,peer,data,until=pending.get()
        try:
            if time.monotonic()>=until: continue
            if conn: data=packet(conn,min(until,time.monotonic()+.35))
            if not (12<=len(data)<=4096 and not data[2]&0xf8 and data[4:6]==b'\x00\x01'): continue
            result=relay(data,conn is not None,until)
            if result and time.monotonic()<until:
                if conn:
                    conn.settimeout(.1)
                    conn.sendall(len(result).to_bytes(2,'big')+result)
                else: udp.sendto(result,peer)
        except (OSError,EOFError): pass
        finally:
            if conn:
                conn.close()
                tcp_slots.release()
            pending.task_done()

def receive(listener,tcp):
    while True:
        conn=None
        try:
            if tcp:
                conn,peer=listener.accept()
                data=None
            else:
                data,peer=listener.recvfrom(4097)
            if peer[0]!=local:
                if conn: conn.close()
                continue
            if tcp and not tcp_slots.acquire(False):
                conn.close()
                continue
            if not tcp and len(data)>4096: continue
            pending.put_nowait((conn,listener,peer,data,time.monotonic()+1.8))
        except fifo.Full:
            if conn:
                conn.close()
                tcp_slots.release()
            elif len(data)>=12 and not data[2]&0xf8:
                # A bounded, non-amplifying SERVFAIL. Never forward overflow.
                try: listener.sendto(data[:2]+bytes([128|(data[2]&1),2])+bytes(8),peer)
                except OSError: pass
        except OSError:
            time.sleep(.05)

def start_buffer():
    udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    tcp=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    for size in (1048576,524288,262144,131072):
        try:
            udp.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,size)
            break
        except OSError: pass
    udp.bind((local,53))
    tcp.bind((local,53))
    tcp.listen(128)
    for _ in range(24):
        threading.Thread(target=serve,daemon=True).start()
    for listener in (udp,tcp):
        threading.Thread(target=receive,args=(listener,listener is tcp),daemon=True).start()
    ready.set()

def guarded():
    # Independent read-only checks. All three must finish before kickstart.
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        status=pool.submit(output,'/sbin/pfctl','-si')
        root=pool.submit(output,'/sbin/pfctl','-sr')
        rules=pool.submit(output,'/sbin/pfctl','-a',anchor,'-sr')
        return ('Status: Enabled' in status.result() and 'anchor "com.apple/*"' in root.result()
                and hashlib.sha256(rules.result().encode()).hexdigest()==fingerprint)

def routed(addr):
    addr=str(ipaddress.ip_address(addr))
    route=output('/sbin/route','-n','get',*(['-inet6'] if ':' in addr else []),addr)
    return bool(re.search(r'(?m)^\s*interface: '+re.escape(interface)+r'\s*$',route))

def replacement():
    state=output('/bin/launchctl','print',job)
    if not re.search(r'(?m)^\s*path = '+re.escape(job_path)+r'\s*$',state): sys.exit(5)
    match=re.search(r'(?m)^\s*pid = (\d+)\s*$',state)
    if not match:
        # Never replace a live job (-k), bootstrap a removed one or start
        # while the original owner is gone or its PF rules have changed.
        now=time.monotonic()
        attempts[:]=[t for t in attempts if now-t<60]
        if len(attempts)>=3: sys.exit(7)
        if attempts and now-attempts[-1]<3: return None
        if not guarded() or queue.control([],1,0): sys.exit(6)
        attempts.append(now)
        output('/bin/launchctl','kickstart',job)
        return None
    if int(match[1])==core: return None
    # A competing default may win. Require every selected address and
    # our own address to enter the same port-53 interception path.
    selected=parse_resolvers(output('/usr/sbin/scutil','--dns'))
    if not selected or not all((buffered and ip==local) or routed(ip) for ip in set(selected+[sys.argv[4]])): return None
    if not guarded(): sys.exit(6)
    return int(match[1])

attempts=[]
history='/private/var/run/local.gost2go.dns-history.'+str(int(sys.argv[10]))
def event(status,elapsed=0):
    # No addresses, queries, command lines or credentials. The log is
    # diagnostic only and must never prevent recovery or release of DNS.
    try:
        try:
            with open(history) as f: rows=json.load(f)['events'][-19:]
        except (OSError,ValueError,TypeError,KeyError): rows=[]
        rows.append(dict(status=status,time=time.time(),ms=elapsed))
        with tempfile.NamedTemporaryFile(mode='w',dir='/private/var/run',delete=False) as f:
            json.dump(dict(session=sys.argv[3],buffered=buffered,events=rows),f)
            os.fchmod(f.fileno(),0o644)
        os.replace(f.name,history)
    except (OSError,ValueError,TypeError,AttributeError): pass

with contextlib.closing(select.kqueue()) as queue:
    events=[select.kevent(pid,filter=select.KQ_FILTER_PROC,
            flags=select.KQ_EV_ADD|select.KQ_EV_ONESHOT,fflags=select.KQ_NOTE_EXIT)
            for pid in (owner,core)]
    if queue.control(events,2,0): sys.exit(2)
    cf=c.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
    sc=c.CDLL('/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration')
    ptr=c.c_void_p
    def function(lib,name,result,*args):
        f=getattr(lib,name)
        f.restype=result
        f.argtypes=args
        return f
    def obj(value):
        data=plistlib.dumps(value)
        raw=function(cf,'CFDataCreate',ptr,ptr,c.c_char_p,c.c_long)(None,data,len(data))
        result=function(cf,'CFPropertyListCreateWithData',ptr,ptr,ptr,c.c_ulong,ptr,ptr)(None,raw,0,None,None)
        if not result: sys.exit(3)
        return result
    create=function(sc,'SCDynamicStoreCreate',ptr,ptr,ptr,ptr,ptr)
    title=obj('GOST2GO DNS')
    key=obj(sys.argv[3])
    if buffered: start_buffer()
    policy=obj(dict(ServerAddresses=[local if buffered else sys.argv[4]],SupplementalMatchDomains=[''],
                    SearchOrder=1,SupplementalMatchOrders=[1],ServerTimeout=1))
    add=function(sc,'SCDynamicStoreAddTemporaryValue',c.c_ubyte,ptr,ptr,ptr)
    # Keep the temporary DNS preference during a crash. PF stays armed
    # across the gap. Closing this process still releases the session.
    store=create(None,title,None,None)
    if not store or queue.control([],2,0) or not add(store,key,policy): sys.exit(4)
    event("active")
    while True:
        ended=queue.control([],2,None)
        ready.clear()
        generation+=1
        if any(event.ident==owner for event in ended): break
        started=time.monotonic()
        event("recovering")
        delay=0
        while time.monotonic()-started<60:
            if queue.control([],1,delay): sys.exit(0)
            delay=.02 if time.monotonic()-started<1 else .25
            try:
                new=replacement()
                if not new: continue
                watch=select.kevent(new,filter=select.KQ_FILTER_PROC,
                    flags=select.KQ_EV_ADD|select.KQ_EV_ONESHOT,fflags=select.KQ_NOTE_EXIT)
                if queue.control([watch],2,0): sys.exit(0)
                core=new
                ready.set()
                event("restored",round((time.monotonic()-started)*1000))
                break
            except SystemExit as error:
                if error.code: event("limit" if error.code==7 else "failed")
                raise
            except (OSError,subprocess.SubprocessError):
                continue
        else:
            event('failed')
            sys.exit(8)
    event('stopped')
    function(cf,'CFRelease',None,ptr)(store)
"""

def dns_service(folder):
    label='local.gost2go.dns-session.'+folder.name
    return label,'State:/Network/Service/'+label+'/DNS'

def dns_key_active(key):
    out=subprocess.check_output(['/usr/sbin/scutil'],input='show '+key+'\n',stderr=subprocess.STDOUT,text=True,timeout=3)
    if 'No such key' in out: return False
    if '<dictionary>' in out: return True
    raise RuntimeError('Cannot verify temporary DNS')

def dns_job_pid(target):
    result=launch('print',target)
    match=re.search(r'(?m)^\s*pid = (\d+)\s*$',result.stdout)
    if result.returncode or not match: raise RuntimeError('DNS session process unavailable')
    return int(match[1])

def dns_launch_policy():
    # Keep launchd from delaying a second recovery behind its own throttle.
    # The watcher separately enforces a three-second gap and three starts/min.
    return dict(ThrottleInterval=1)

def begin_dns(folder,owner,tun_job,name,ip,buffered=False,monitor=False):
    inspect_guard()
    if not isinstance(owner,int) or owner<=1 or route_to(ip).get('interface')!=name:
        raise RuntimeError('DNS requires an active app and TUN route')
    uid=int(subprocess.check_output(['/bin/ps','-p',str(owner),'-o','uid='],timeout=3))
    if uid<501 or uid!=os.stat('/dev/console').st_uid: raise RuntimeError('DNS app owner changed')
    label,key=dns_service(folder)
    path=folder/'dns-session.plist'
    guard=json.loads((BASE/'guard.json').read_text())
    path_match=re.search(r'(?m)^\s*path = (.+)$',launch('print',tun_job).stdout)
    if not path_match: raise RuntimeError('Cannot identify TUN service')
    args=['/usr/bin/python3','-ISBu','-c',DNS_LEASE,str(owner),str(dns_job_pid(tun_job)),key,ip,
          tun_job,path_match[1].strip(),name,guard['anchor'],guard['fingerprint'],str(uid),str(int(buffered)),str(int(monitor))]
    with path.open('xb') as f:
        os.fchmod(f.fileno(),0o600)
        plistlib.dump(dict(Label=label,ProgramArguments=args,RunAtLoad=True,
                           WorkingDirectory=str(folder)),f)
    if launch('bootstrap','system',str(path)).returncode: raise RuntimeError('DNS session start failed')
    for _ in range(40):
        if dns_key_active(key) and default_resolvers()==['127.0.0.1' if buffered else ip]:
            dns_job_pid('system/'+label)
            return
        time.sleep(.15)
    raise RuntimeError('macOS did not select the protected DNS resolver')

def end_dns(folder):
    path=folder/'dns-session.plist'
    if not path.exists(): return
    label,key=dns_service(folder)
    target='system/'+label
    state=launch('print',target)
    if not state.returncode:
        if str(path) not in state.stdout or launch('bootout',target).returncode:
            raise RuntimeError('Cannot release DNS session')
    elif state.returncode!=113:
        raise RuntimeError('Cannot inspect DNS session')
    for _ in range(40):
        if not dns_key_active(key) and launch('print',target).returncode==113:
            path.unlink()
            return
        time.sleep(.1)
    raise RuntimeError('DNS release pending, Kill Switch retained')

def stop(emergency=False):
    for folder in BASE.glob('session-*'):
        end_dns(folder)
    if job_active():
        result=launch('bootout',JOB)
        if result.returncode:
            raise RuntimeError('Cannot unload TUN')
    folders=list(BASE.glob('session-*'))
    records=[json.loads(path.read_text()) for path in BASE.glob('session-*/recovery.json')]
    for _ in range(25):
        if not job_active() and all(row['name'] not in interfaces() for row in records):
            break
        time.sleep(.2)
    else:
        raise RuntimeError('TUN release pending')
    changed=any(route_to(ip)!=old for row in records for ip,old in row['before'].items())
    # Only explicit emergency recovery may accept a different uplink.
    # Always wait for the owned interface to disappear, even on recovery.
    if MARKER.exists() and not (BASE/'guard.json').exists():
        raise RuntimeError('Missing Kill Switch journal · check PF')
    if changed and not emergency and (BASE/'guard.json').exists():
        raise RuntimeError('Routes changed · Kill Switch retained · review before Emergency recovery')
    release_guard()
    for folder in folders:
        shutil.rmtree(folder)
    if changed:
        raise RuntimeError('TUN released · network path changed, check routes')
def interfaces():
    return {name:i for i,name in socket.if_nameindex() if re.fullmatch('utun[0-9]+',name)}
def parse_targets(target):
    parts = re.split(r'[,\s]+', target.strip())
    if not parts or len(parts)>32:raise ValueError('Enter 1 to 32 IP addresses')
    result=[]
    for part in parts:
        ip=ipaddress.ip_address(part)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or (ip.version == 6 and (ip.ipv4_mapped or ip.scope_id or ip.sixtofour or ip.teredo)):raise ValueError('Only public IPv4 or IPv6 addresses without transition mechanisms are allowed')
        if str(ip) not in result:result.append(str(ip))
    return result

def occupied_networks():
    # Darwin prints e.g. 198.18/15 and 10 (classful), plus scoped IPv6 routes.
    used=set()
    for family in ('inet','inet6'):
        raw=subprocess.check_output(['/usr/sbin/netstat','-rn','-f',family],text=True,timeout=5)
        if 'Destination' not in raw:
            raise RuntimeError('Cannot read interface routes')
        for line in raw.splitlines():
            fields=line.split()
            if len(fields)<3 or fields[0] in ('default','Destination'):continue
            addr,sep,length=fields[0].partition('/')
            addr=addr.split('%')[0]
            if family=='inet' and re.fullmatch(r'[0-9.]+',addr):
                parts=addr.split('.')
                length=length if sep else str(8*len(parts))
                addr='.'.join(parts+['0']*(4-len(parts)))
                sep='/'
            try: net=ipaddress.ip_network(addr+sep+length,strict=False)
            except ValueError: continue
            # Split default routes cover the Internet, not dedicated address pools.
            if net.prefixlen >= (8 if net.version==4 else 2): used.add(net)
    raw=subprocess.check_output(['/sbin/ifconfig','-a'],text=True,timeout=5)
    for ip,mask in re.findall(r'\binet ([\d.]+).*?netmask (0x[\da-fA-F]+)',raw):
        used.add(ipaddress.ip_network((ip,str(ipaddress.IPv4Address(int(mask,16)))),strict=False))
    for ip,prefix in re.findall(r'\binet6 ([\da-fA-F:]+)(?:%\S+)? prefixlen (\d+)',raw):
        used.add(ipaddress.ip_network(ip+'/'+prefix,strict=False))
    if not used: raise RuntimeError('Cannot read interface routes')
    return used

def tunnel_addresses(dual,used=None):
    if used is None: used=occupied_networks()
    pools=[('198.19.255.253','10.253.254.253','172.31.253.253','192.168.253.253','10.77.245.253',
            '203.0.113.253','192.0.2.253','198.51.100.253')]
    if dual:pools.append(('fdfe:dcba:9876::1','fd51:2ab3:af09::1','fd7a:5ca1:302e::1'))
    result=[]
    for pool in pools:
        for host in pool:
            ip=ipaddress.ip_address(host)
            block=ipaddress.ip_network((ip,30 if ip.version==4 else 64),strict=False)
            if not any(n.version==ip.version and n.overlaps(block) for n in used):
                result.append(host+('/32' if ip.version==4 else '/128'))
                break
        else: raise RuntimeError('No free TUN address. Check VPN and LAN routes.')
    return result

def make_config(target,name='auto',other='',process='',inverse='0',dual=False):
    used=interfaces()
    if name=='auto':
        name=next(('utun'+str(i) for i in range(256) if 'utun'+str(i) not in used),None)
        if name is None:raise ValueError('No available utun')
    if not re.fullmatch('utun[0-9]{1,3}',name) or name in used:raise ValueError('Interface busy or unknown')
    targets=parse_targets(target)
    addresses=tunnel_addresses(dual or any(':' in ip for ip in targets))
    obj={'log':{'level':'warn'},'inbounds':[{'type':'tun','interface_name':name,'address':addresses,
        'mtu':1360,'auto_route':True,'route_address':[ip+('/128' if ':' in ip else '/32') for ip in targets],'stack':'gvisor'}],
        'outbounds':[{'type':'socks','tag':'xray','server':'127.0.0.1','server_port':19081,'version':'5'}]}
    if inverse not in ('0','1'):raise ValueError('Invalid direction')
    if other:
        dest,idx=other.split(':')
        if str(used.get(dest))!=idx or dest not in used:raise ValueError('Exit interface changed')
        if not re.fullmatch(r'[a-zA-Z0-9 ._+-]{1,80}',process):raise ValueError('Check the process name')
        obj['outbounds'].append({'type':'direct','tag':'alternate','bind_interface':dest})
        obj['route']={'rules':[{'process_name':[process],'action':'route','outbound':'xray' if inverse=='1' else 'alternate'}],
                      'final':'alternate' if inverse=='1' else 'xray'}
    return obj
# Keep the original launchd PID and executable after setup. Only the helper
# running as the Xray user consumes diagnostics. Never persist debug lines.
DNS_READER = """
import os,pwd,sys
uid=int(sys.argv[1])
if uid<501 or os.stat('/dev/console').st_uid!=uid: raise PermissionError()
gid=pwd.getpwuid(uid).pw_gid
os.setgroups([])
os.setgid(gid)
os.setuid(uid)
if os.getuid()!=uid or os.geteuid()!=uid or os.getgid()!=gid: raise PermissionError()
# Do not read the pipe or decode any payload while privileged.
import base64
src=base64.b64decode(sys.argv[2],validate=True)
sys.argv=['dns_feed',sys.argv[3]]
exec(compile(src,'dns_feed','exec'),{'__name__':'__main__'})
"""
DNS_BOOT = """
import os,sys
uid=int(sys.argv[1])
if uid<501 or os.stat('/dev/console').st_uid!=uid: raise PermissionError()
read,write=os.pipe()
# Start the consumer in parallel. The private pipe holds early log lines.
actions=[(os.POSIX_SPAWN_DUP2,read,0),
         (os.POSIX_SPAWN_OPEN,1,'/dev/null',os.O_WRONLY,0),
         (os.POSIX_SPAWN_DUP2,1,2)]
os.chdir('/')
os.posix_spawn('/usr/bin/python3',['/usr/bin/python3','-ISBu','-c',sys.argv[4],*sys.argv[1:4]],
               {'PATH':'/usr/bin:/bin'},file_actions=actions)
os.close(read)
os.dup2(write,1)
os.dup2(write,2)
os.close(write)
os.execv(sys.argv[5],sys.argv[5:])
"""

def launch_args(config,exe,cfg,pid):
    args=[str(exe),'run','-c',str(cfg)]
    if config['log'].get('level')!='debug': return args
    check_listener(pid)
    uid=int(subprocess.check_output(['/bin/ps','-p',pid,'-o','uid='],timeout=3))
    if uid<501 or uid!=os.stat('/dev/console').st_uid: raise PermissionError()
    feed=globals().get('DNS_FEED','')
    if not feed: raise ValueError('Missing DNS reader')
    mode='backup' if config['dns']['final']=='backup' else 'primary'
    return ['/usr/bin/python3','-ISBu','-c',DNS_BOOT,str(uid),feed,mode,DNS_READER]+args

def main():
    if sys.argv[1:]==['suggest']:
        print(' · '.join(tunnel_addresses(False)))
        return
    if os.geteuid()!=0:raise ValueError('Administrator privileges required')
    os.umask(0o077)
    BASE.mkdir(mode=0o700,exist_ok=True)
    if BASE.is_symlink() or BASE.stat().st_uid or BASE.stat().st_mode&0o077:raise RuntimeError('Unsafe directory')
    os.chdir(BASE)
    lock=(BASE/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX)
    if len(sys.argv)<2:raise ValueError('Specify start or stop')
    if sys.argv[1]=='inspect':
        inspect_guard()
        print('PF enabled · session rules match')
        return
    if sys.argv[1] in ('stop','recover'):
        stop(sys.argv[1]=='recover')
        print('TUN stopped · session released')
        return
    if len(sys.argv) not in (9,10):raise ValueError('Invalid argument count')
    _,action,version,source,target,name,other,process,inverse=sys.argv[:9]
    if action not in ('start','full','guard') or version not in TRUST:raise ValueError('Unsupported TUN version')
    if (BASE/'guard.json').exists() or MARKER.exists() or job_active() or any(BASE.glob('session-*')):
        raise RuntimeError('Stop TUN first')
    full=action in ('full','guard')
    config=full_config(target) if full else make_config(target,name,other,process,inverse)
    if full:
        targets=parse_targets(target)
        if len(targets)>1 and action!='guard': raise ValueError('Pair requires guard')
        uplink=route_to(targets[0]).get('interface','')
        token=application_rules(config,other,uplink,action=='guard',name)
        if len(sys.argv)==10:
            if action!='guard' or len(targets)!=2: raise ValueError('Expected guarded pair')
            guarded_udp(config,int(sys.argv[9]))
    dns_ip=None
    if action=='guard' and 'dns' in config:
        # Exactly one owner writes DNS. Interception remains the port 53 rule.
        inbound=config['inbounds'][0]
        dns_ip=inbound.pop('dns_address')[0]
        inbound['dns_mode']='disabled'
    name=config["inbounds"][0]["interface_name"]
    readiness=ProcessReady(config) if full and config['route'].get('find_process') else None
    folder=Path(tempfile.mkdtemp(dir=BASE,prefix='session-'))
    exe=folder/'sing-box'
    cfg=folder/'tun.json'
    try:
        with open(source,'rb') as f:raw=f.read(160000000)
        if hashlib.sha256(raw).hexdigest()!=TRUST[version]:raise ValueError('Core hash mismatch')
        exe.write_bytes(raw)
        exe.chmod(0o700)
        cfg.write_text(json.dumps(config))
        subprocess.run([exe,'check','-c',cfg],check=True,timeout=15)
        job=folder/'job.plist'
        job.write_bytes(plistlib.dumps(dict(Label=LABEL,ProgramArguments=launch_args(config,exe,cfg,process),
            EnvironmentVariables=ask_environment(config) if action=='guard' else {},
            RunAtLoad=True,WorkingDirectory=str(folder),StandardErrorPath=str(folder/'error.log'),
            **(dns_launch_policy() if dns_ip else {}))))
        if full:
            check_listener(process)
            before={ip:route_to(ip) for ip in [*targets,*probes(target)]}
            if not uplink or any(before[ip].get('interface')!=uplink for ip in targets) or any(r.get('interface','').startswith('utun') for r in before.values()):
                raise RuntimeError('Check uplink and other tunnels')
            (folder/'recovery.json').write_text(json.dumps(dict(name=name,before=before)))
        if action=='guard':
            arm_guard(name,target,inverse)
        addresses=config['inbounds'][0]['address']
        if name in interfaces() or tunnel_addresses(len(addresses)>1)!=addresses:
            raise RuntimeError('TUN allocation changed. Retry.')
        result=launch('bootstrap','system',str(job))
        if result.returncode:raise RuntimeError(result.stderr)
        if readiness: readiness.wait()
        else: time.sleep(2)
        if 'state = running' not in launch('print',JOB).stdout:
            raise RuntimeError((folder/'error.log').read_text()[-500:])
        if full:
            check_listener(process)
            if any(route_to(ip)!=before[ip] for ip in targets) or any(route_to(ip).get('interface')!=name for ip in probes(target)):
                raise RuntimeError('Full TUN route check failed')
            if action=='guard':
                inspect_guard()
                if dns_ip:
                    # Never hide process identity from per-app access controls.
                    buffered=not any(not k.startswith('$') for k in json.loads(other))
                    begin_dns(folder,globals().get('DNS_APP_PID'),JOB,name,dns_ip,buffered,config['log'].get('level')=='debug')
                if len(targets)==2:
                    marker=BASE/'pair.tmp'
                    with marker.open('x') as out:
                        out.write(pair_digest(name,target,inverse))
                        os.fchmod(out.fileno(),0o644)
                    marker.replace(MARKER)
                publish_paths(name)
            if token:
                print('ASK '+token)
                return
            if action=='guard':
                print(name+' · '+', '.join(addresses)+' · Full TUN · Kill Switch · PF')
                return
            print(name+' · '+', '.join(addresses)+' · Full TUN · IPv4 + IPv6 → Xray')
            return
        for ip in parse_targets(target):
            route=subprocess.run(['/sbin/route','-n','get',*(['-inet6'] if ':' in ip else []),ip],capture_output=True,text=True,timeout=4)
            match=re.search(r'interface:\s*(\w+)',route.stdout)
            if route.returncode or not match or match[1]!=name or name not in interfaces():raise RuntimeError('Route '+ip+' did not switch to '+name)
        print(name+' · '+', '.join(addresses)+' · '+version+' → '+', '.join(config['inbounds'][0]['route_address'])+' → Xray 127.0.0.1:19081')
    except Exception as original:
        try:stop()
        except Exception as cleanup:
            raise RuntimeError(f'{original}. TUN cleanup failed: {cleanup}') from original
        raise
if __name__=='__main__':
    try:
        if sys.argv[1:]==['paths']: print(read_paths())
        elif sys.argv[1:]==['dns-default']: print(', '.join(default_resolvers()))
        elif sys.argv[1:]==['dns-local']: print(len(local_records(sys.stdin.read(4097))))
        else: main()
    except Exception as e:sys.exit(str(e))
