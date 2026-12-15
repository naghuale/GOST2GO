"""GitHub-hosted macOS only. Dedicated escape sensor, no default route changes."""
import collections, concurrent.futures, json, os, select, socket, struct, subprocess, sys, time
from pathlib import Path
from unittest.mock import patch
if (len(sys.argv)!=6 or sys.argv[2]!='naghuale/GOST2GO' or not sys.argv[3].isdigit()
    or not sys.argv[1].endswith('/_temp/gost-lab') or not __debug__ or os.getuid()!=0):
    sys.exit('Only for disposable network workflow')
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import tun
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab_trace import Trace
from lab_system_dns import Zone
base=Path(sys.argv[1])
cores=base/'Library/Application Support/GOST2GO'
tun.BASE=base
tun.MARKER=base/'pending'
tun.JOB='system/local.gost2go.lab'+sys.argv[3]
ips=('192.0.2.42','2001:db8:1::42')
local='127.0.0.1'
query=bytes.fromhex('020301000001000000000000')+b'\x04test\x07invalid\0\0\x01\0\x01'
children=[]
def cmd(*args):
    return subprocess.check_output(args,text=True,timeout=8).strip()

def wait(test):
    for _ in range(60):
        if test(): return
        time.sleep(.1)
    raise RuntimeError('Expected network state missing: '+str([tun.route_to(i) for i in ips]))

def routes(name):
    return all(tun.route_to(i).get('interface')==name for i in ips)

def sensor():
    s=socket.socket(socket.AF_SYSTEM,socket.SOCK_DGRAM,socket.SYSPROTO_CONTROL)
    s.connect('com.apple.net.utun_control')
    name=s.getsockopt(socket.SYSPROTO_CONTROL,2,32).split(b'\0')[0].decode()
    cmd('/sbin/ifconfig',name,'inet','192.0.2.1','192.0.2.2','up')
    cmd('/sbin/ifconfig',name,'inet6','2001:db8:1::1','prefixlen','64','alias')
    cmd('/sbin/route','-n','add','-net','192.0.2.0/24','-interface',name)
    return s

def observe():
    seen=set()
    end=time.monotonic()+.5
    while select.select([sink],[],[],max(0,end-time.monotonic()))[0]:
        p=sink.recv(65535)[4:]
        if p[0]>>4==4:
            dest=socket.inet_ntop(socket.AF_INET,p[16:20])
            proto,off=p[9],(p[0]&15)*4
        else:
            dest=socket.inet_ntop(socket.AF_INET6,p[24:40])
            proto,off=p[6],40
        if dest in ips:
            seen.add((dest,proto,int.from_bytes(p[off+2:off+4],'big')))
    return seen

def probe(stage,name,blocked):
    assert routes(name)
    for ip in ips:
        for port,datagram in ((53,True),(443,True),(443,False)):
            with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,
                               socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM) as s:
                s.settimeout(.18)
                try:
                    if datagram: s.sendto(query if port==53 else b'G2U-control',(ip,port))
                    else: s.connect((ip,port))
                except OSError as e:
                    if not blocked and not isinstance(e,socket.timeout): raise
    got=observe()
    print(stage,'escape sensor',got)
    assert got==(set() if blocked else {(ip,p,n) for ip in ips for p,n in [(17,53),(17,443),(6,443)]})

def start(binary,config):
    path=base/(binary.name+'.json')
    path.write_text(json.dumps(config))
    proc=subprocess.Popen([binary,'run','-c',path],cwd=base,env={'HOME':str(base)})
    children.append(proc)
    time.sleep(.7)
    assert proc.poll() is None
    return proc

def kill(p):
    if p.poll() is None: p.kill()
    p.wait(timeout=4)

received=set()
sent=set()
returned=set()
ports=set()
def exchange(n):
    ip=ips[n%2]
    data=struct.pack("!H",n)+query[2:] if n%4<2 else os.urandom(256)
    with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,
                       socket.SOCK_DGRAM if n%4<2 else socket.SOCK_STREAM) as s:
        s.settimeout(4)
        s.connect((ip,53 if n%4<2 else 443))
        key=(ip,s.getsockname()[1])
        reused=key in ports
        if n%4<2: ports.add(key)
        s.sendall(data)
        expected=data[:2]+b'\x81\x80'+data[4:] if n%4<2 else data
        try:
            assert s.recv(1024)==expected
            if n%4<2: returned.add(n)
        except socket.timeout:
            print("timeout",n,"port reused",reused,"at responder",n in received)
            raise

def echo_udp(n):
    ip=ips[n%2]
    with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.connect((ip,443))
        data=b'G2U'+struct.pack('!H',n)+os.urandom(96)
        s.send(data)
        assert s.recv(1024)==b'G2R'+data[3:]

def established(victim,route,activate=None):
    from contextlib import ExitStack
    with ExitStack() as stack:
        sockets=[]
        for i in range(6):
            ip=ips[i%2]
            dns=i<2
            s=stack.enter_context(socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,
                                                socket.SOCK_DGRAM if dns or i>=4 else socket.SOCK_STREAM))
            s.settimeout(3)
            s.connect((ip,53 if dns else 443))
            data=struct.pack('!H',500+i)+query[2:] if dns else (b'G2U-live' if i>=4 else b'live')
            s.sendall(data)
            assert s.recv(1024)==(data[:2]+bytes.fromhex('8180')+data[4:] if dns else (b'G2R-live' if i>=4 else data))
            sockets.append(s)
        assert not observe()
        if activate:
            activate()
        else:
            kill(victim)
        for attempt in range(2):
            if attempt: wait(lambda:routes(route))
            for i,s in enumerate(sockets):
                s.settimeout(.12)
                try:
                    s.sendall(struct.pack('!H',600+i)+query[2:] if i<2 else (b'G2U-after' if i>=4 else b'after'))
                    if s.recv(1024): raise AssertionError('unexpected delivery')
                except OSError: pass
            assert not observe(), 'existing connection escaped'
        assert not received.intersection({600,601}) and not escaped
        print('PASS established','before PF' if activate else Path(victim.args[0]).name,'TCP and UDP both families')

escaped=[]
seen_echo=set()
def experiment():
    import socketserver,threading
    zone=Zone()
    fault_load=sys.argv[4:]==['true','true']
    if fault_load:
        import lab_encrypted_dns, lab_split_failure
        lab_split_failure.verify(cores/"xray/26.11.9/xray")
        server_tls,client_tls=lab_encrypted_dns.contexts()
    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(12)
            try:
                if fault_load and self.request.recv(1,socket.MSG_PEEK)==bytes([22]):
                    lab_encrypted_dns.respond(self.request,server_tls,zone)
                    return
                while True:
                    data=self.request.recv(1024)
                    if not data: return
                    self.request.sendall(data)
            except OSError: return
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data,s=self.request
            if data.startswith(b'G2U'):
                seen_echo.add(data[3:11])
                if data==b'G2U-after': escaped.append(True)
                s.sendto(b'G2R'+data[3:],self.client_address)
                return
            response=zone.reply(data)
            if response:
                if zone.drop: return
                s.sendto(response,self.client_address)
                return
            received.add(int.from_bytes(data[:2],"big"))
            size=s.sendto(data[:2]+b'\x81\x80'+data[4:],self.client_address)
            assert size==len(data)
            sent.add(int.from_bytes(data[:2],"big"))
    tcp=socketserver.ThreadingTCPServer((local,0),TCP)
    udp=socketserver.UDPServer((local,tcp.server_address[1]),UDP)
    spare=socketserver.ThreadingTCPServer((local,0),TCP)
    spare_udp=socketserver.UDPServer((local,spare.server_address[1]),UDP)
    for server in (tcp,udp,spare,spare_udp):
        threading.Thread(target=server.serve_forever,daemon=True).start()
    wait(lambda:routes(fallback))
    probe('baseline',fallback,False)
    before={i:tun.route_to(i) for i in ips}
    import ipaddress
    pair='1.1.1.1,9.9.9.9'
    config=tun.full_config(pair)
    routeset=list(map(ipaddress.ip_network,config['inbounds'][0]['route_address']))
    assert all(not any(ipaddress.ip_address(ip) in net for net in routeset) for ip in pair.split(','))
    tun.pf('-nf','-',rules=tun.guard_rules(config['inbounds'][0]['interface_name'],pair,'443,8443'))
    print('PASS two endpoint exclusions and PF syntax')
    inbound=config['inbounds'][0]
    name=inbound['interface_name']
    inbound['route_address']=[ips[0]+'/32',ips[1]+'/128']
    folder=base/'session-test'
    folder.mkdir()
    (folder/'recovery.json').write_text(json.dumps(dict(name=name,before=before)))
    xc=dict(log=dict(loglevel='warning'),inbounds=[dict(listen=local,port=19081,protocol='socks',
        settings=dict(udp=True,ip=local))],outbounds=[dict(protocol='freedom',sendThrough=local,
        settings=dict(redirect=local+':'+str(tcp.server_address[1])))])

    def arm(allowed):
        rule=tun.guard_rules(allowed,'1.1.1.1','443').splitlines()[1]
        assert rule.endswith('to ! <g2g>')
        scoped=rule.replace('to ! <g2g>','to { '+', '.join(ips)+' }')+'\n'
        with patch.object(tun,'guard_rules',return_value=scoped):
            tun.arm_guard(allowed,'1.1.1.1','443')

    if sys.argv[5]=='integrated':
        tun.guarded_udp(config,29082)
        arm(name)
        probe('armed',fallback,True)
        sb=start(cores/'sing-box/1.14.9/sing-box',config)
        wait(lambda:routes(name))
        tun.inspect_guard()
        tunnel=Trace(name,'udp and (port 53 or port 443)',None)
        relay=Trace('lo0','udp and host 127.0.0.1 and (udp[8:4]=0x00000001 or udp[8:4]=0x00000004)',None)
        echo=Trace('lo0','udp and host 127.0.0.1 and (udp[8:2]!=0 or udp[8:4]=0x47325544)',None)
        time.sleep(.6)
        with (base/'guard-ready').open('x') as out:
            out.write(str(sb.pid))
            os.fchmod(out.fileno(),0o644)
        marker=base/'pair-marker'
        samples=0
        deadline=time.monotonic()+790
        while not (base/'finish').exists():
            assert time.monotonic()<deadline and sb.poll() is None
            assert not observe(), 'escape detected'
            assert routes(name)
            tun.inspect_guard()
            samples+=1
            if (base/'ports').exists() and not marker.exists():
                ports=(base/'ports').read_text()
                a,b=map(int,ports.split(','))
                assert 1024<=a<=65535 and 1024<=b<=65535 and a!=b
                with marker.open('x') as out:
                    out.write(tun.pair_digest(name,'127.0.0.1,127.0.0.1',ports))
                    os.fchmod(out.fileno(),0o644)
        for tr in (tunnel,relay,echo): tr.stop()
        paths=collections.Counter()
        for ident,events in tunnel.events.items():
            paths[''.join(events),''.join(relay.events[ident]),''.join(echo.events[ident])]+=1
        print('TRACE TUN SOCKS endpoint',paths.most_common(15))
        wrong=[]
        slow=[]
        for ident in tunnel.events:
            if (ident,False) in tunnel.tuples and (ident,True) in tunnel.tuples:
                if tunnel.tuples[ident,False]!=tunnel.tuples[ident,True]:
                    wrong.append(ident)
            if (ident,False) in tunnel.times and (ident,True) in tunnel.times:
                delay=tunnel.times[ident,True]-tunnel.times[ident,False]
                if delay>=.75: slow.append((ident,round(delay,3)))
        print('TUN mismatched replies',len(wrong),wrong[:10],'late replies',len(slow),slow[:10])
        if tunnel.events: assert paths['QR','QQRR','QR']>100
        print('PF and route checks',samples)
        kill(sb)
        wait(lambda:routes(fallback))
        probe('after TUN loss',fallback,True)
        tun.stop(True)
        probe('recovery',fallback,False)
        assert samples>10 and not wrong
        return {}
    x=start(cores/'xray/26.11.9/xray',xc)
    if fault_load:
        # Run separate from trace collection. Keep the same clients alive across faults.
        arm(name)
        probe('armed',fallback,True)
        sb=start(cores/'sing-box/1.14.9/sing-box',config)
        wait(lambda:routes(name))
        zone.verify(ips[0],wait,failover=True)
        assert not observe()
        # Reproduce port reuse without relying on Darwin's ephemeral allocator.
        for ip in ips:
            family=socket.AF_INET6 if ':' in ip else socket.AF_INET
            with socket.socket(family,socket.SOCK_DGRAM) as shared:
                shared.settimeout(2)
                for port in (53,443,53,443):
                    data=query if port==53 else b'G2U-reuse'
                    shared.sendto(data,(ip,port))
                    payload,peer=shared.recvfrom(1024)
                    assert peer[:2]==(ip,port),(ip,port,peer[:2])
                    assert payload==(query[:2]+b'\x81\x80'+query[4:] if port==53 else b'G2R-reuse')
        print('PASS same UDP socket DNS and UDP/443 both families')
        def tracing():
            return [Trace(name,'udp and (port 53 or port 443)',query[12:-4]),
                    Trace('lo0','udp and host 127.0.0.1 and (udp[8:4]=0x00000001 or udp[8:4]=0x00000004)',query[12:-4]),
                    Trace('lo0',f'udp port {tcp.server_address[1]}',query[12:-4])]
        spans=[]
        missing=[]
        stop=threading.Event()
        counts=collections.Counter()
        misses=collections.Counter()
        source_ports=set()
        late=[]
        def delayed(sock,expected,kind,started):
            # Preserve the 750 ms threshold and offered load. No retries.
            with sock:
                sock.settimeout(3.25)
                try:
                    data=sock.recv(1024)
                    outcome='late' if data==expected else 'corrupt'
                except OSError:
                    outcome='missing'
                with lock: counts['late',kind,outcome]+=1
                print('UDP followup',kind,outcome,round(time.monotonic()-started,3))
        lock=threading.Lock()
        phase='warm'
        def worker(index):
            n=0
            ip=ips[index%2]
            if index>=6:
                while not stop.wait(.5):
                    stage=phase
                    try:
                        lab_encrypted_dns.request(ip,443 if index<8 else 853,client_tls,zone)
                        status='ok'
                    except (OSError, EOFError):
                        status='unanswered'
                    except Exception:
                        status='corrupt'
                    with lock: counts[stage,index,status]+=1
                return
            kind=['A','AAAA','TCP','TCP','UDP','UDP'][index]
            while not stop.wait(.15):
                stage=phase
                n+=1
                token=None
                reused=False
                try:
                    with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,
                                       socket.SOCK_STREAM if kind=='TCP' else socket.SOCK_DGRAM) as sock:
                        sock.settimeout(.75)
                        sock.connect((ip,53 if index<2 else 443))
                        if index<2:
                            token=1000+index*10000+n
                            data=struct.pack('!H',token)+query[2:-4]+struct.pack('!HH',1 if index==0 else 28,1)
                            expected=data[:2]+bytes.fromhex('8180')+data[4:]
                        elif kind=='TCP':
                            data=expected=b'T'+os.urandom(127)
                        else:
                            data=b'G2U'+struct.pack('!H',index*10000+n)+os.urandom(126)
                            token=data[3:11]
                            expected=b'G2R'+data[3:]
                        portkey=(index,sock.getsockname()[1])
                        reused=portkey in source_ports
                        source_ports.add(portkey)
                        started=time.monotonic()
                        sock.sendall(data)
                        try:
                            reply=sock.recv(1024)
                        except socket.timeout:
                            if kind!='TCP' and stage in ('baseline','Xray-restored','both-restored'):
                                listener=threading.Thread(target=delayed,args=(sock.dup(),expected,kind,started),daemon=True)
                                late.append(listener)
                                listener.start()
                            raise
                        status='ok' if reply==expected else 'closed' if not reply else 'corrupt'
                except OSError:
                    status='unanswered'
                with lock:
                    counts[stage,index,status]+=1
                    if status!='ok' and kind!='TCP' and stage in ('baseline','Xray-restored','both-restored'):
                        misses[kind,reused,token in (sent if index<2 else seen_echo)]+=1
                        if token is not None:
                            missing.append((index,token if index<2 else int.from_bytes(token[:2],'big')))
        threads=[threading.Thread(target=worker,args=(i,),daemon=True) for i in range(10)]
        for t in threads: t.start()
        def window(label,route,duration,up):
            nonlocal phase
            phase=label
            end=time.monotonic()+duration
            while time.monotonic()<end:
                tun.inspect_guard()
                assert routes(route)
                leaked=observe()
                assert not leaked,(label,leaked)
            phase='transition'
            with lock:
                replies=[counts[label,i,'ok'] for i in range(10)]
                attempts=[sum(v for (stage,j,k),v in counts.items() if stage==label and j==i) for i in range(10)]
            print(f'WINDOW {label} A AAAA TCP4 TCP6 UDP4 UDP6 DoH4 DoH6 DoT4 DoT6 {attempts} replies {replies}')
            assert min(attempts)>=3
            if up: assert min(replies)>30
            else: assert not any(replies)
        try:
            spans.append(tracing())
            time.sleep(1)
            window('baseline',name,60,True)
            kill(x)
            window('Xray-down',name,8,False)
            x=start(cores/'xray/26.11.9/xray',xc)
            window('Xray-restored',name,60,True)
            for tr in spans[-1]: tr.stop()
            kill(sb)
            wait(lambda:routes(fallback))
            window('TUN-down',fallback,8,False)
            kill(x)
            window('both-down',fallback,8,False)
            x=start(cores/'xray/26.11.9/xray',xc)
            sb=start(cores/'sing-box/1.14.9/sing-box',config)
            wait(lambda:routes(name))
            spans.append(tracing())
            time.sleep(1)
            window('both-restored',name,60,True)
        finally:
            stop.set()
            for t in threads: t.join(3)
        for t in late: t.join(5)
        assert not any(t.is_alive() for t in late)
        for tr in spans[-1]: tr.stop()
        paths=collections.Counter()
        tuples={}
        for segment in spans: tuples.update(segment[0].tuples)
        wrong={ident for ident,rev in tuples if rev and (ident,False) in tuples and tuples[ident,True]!=tuples[ident,False]}
        for ident in sorted(wrong)[:10]:
            src,dst=tuples[ident,False]
            ret,remote=tuples[ident,True]
            print('UDP mismatch',ident,'same client',src==ret,'same remote address',dst[0]==remote[0],
                  'remote ports',int.from_bytes(dst[1],'big'),int.from_bytes(remote[1],'big'),
                  'prior flow',any(not rev and k!=ident and pair==(src,remote) for (k,rev),pair in tuples.items()))
        print('TUN endpoint pairs',len(tuples),'mismatches',len(wrong))
        for i,ident in missing:
            hops=[]
            for j in (0,1,2,2,1,0):
                hops.append(int(any(ident in (segment[j].ids if i<2 else segment[j].echo)[int(len(hops)>=3)] for segment in spans)))
            paths[''.join(map(str,hops)),ident in wrong]+=1
        print('UDP trace paths TUN SOCKS upstream and back',dict(paths))
        print('UDP followup totals',{k:v for k,v in counts.items() if k[0]=='late'})
        print('UDP misses kind reused at-responder',dict(misses))
        assert not any(t.is_alive() for t in threads)
        assert not any(k=='corrupt' for (_,_,k) in counts)
        assert not observe()
        kill(sb)
        kill(x)
        wait(lambda:routes(fallback))
        probe('post-load locked',fallback,True)
        tun.stop(True)
        probe('recovery',fallback,False)
        assert tuples and not wrong, 'UDP endpoint mismatch or empty trace'
        print('PASS continuous crash load')
        return {}
    if sys.argv[5]=='true':
        # The old uplink is itself a disposable echo TUN, not the runner NIC.
        old=start(cores/'sing-box/1.14.9/sing-box',config)
        wait(lambda:routes(name))
        new=tun.full_config('1.1.1.1')['inbounds'][0]['interface_name']
        assert new!=name
        print('preexisting uplink',name,'protected interface',new)
        established(old,name,lambda:arm(new))
        tun.inspect_guard()
        kill(old)
        wait(lambda:routes(fallback))
        name=new
        inbound['interface_name']=name
        (folder/'recovery.json').write_text(json.dumps(dict(name=name,before=before)))
        for i in range(5):
            probe('between tunnels',fallback,True)
            sb=start(cores/'sing-box/1.14.9/sing-box',config)
            wait(lambda:routes(name))
            for n in range(4): exchange(100+i*4+n)
            kill(x)
            probe('core offline',name,True)
            for server in (spare,tcp):
                xc['outbounds'][0]['settings']['redirect']=local+':'+str(server.server_address[1])
                x=start(cores/'xray/26.11.9/xray',xc)
                tun.inspect_guard()
                assert routes(name) and sb.poll() is None
                for n in range(4): exchange((200 if server is tcp else 300)+i*4+n)
                if server is spare:
                    kill(x)
                    probe('backup offline',name,True)
            print('PASS backup and primary under scoped guard')
            kill(sb)
            wait(lambda:routes(fallback))
            tun.inspect_guard()
            print('PASS restart cycle',i+1)
        kill(x)
        tun.stop(True)
        probe('recovery',fallback,False)
        return {}
    arm(name)
    probe('armed',fallback,True)
    sb=start(cores/'sing-box/1.14.9/sing-box',config)
    wait(lambda:routes(name))
    print('dual stack',name)
    tun.inspect_guard()
    for i in range(4): exchange(i)
    zone.verify(ips[0],wait)
    assert not observe()
    port=tcp.server_address[1]
    traces=[
        Trace(name,'udp and (port 53 or port 443)',query[12:]),
        Trace('lo0','udp and host 127.0.0.1 and (udp[8:4]=0x00000001 or udp[8:4]=0x00000004)',query[12:]),
        Trace('lo0',f'udp port {port}',query[12:])]
    time.sleep(1)
    for i in range(64): echo_udp(i)
    def sample(i):
        time.sleep(.025 if i<800 else .2)
        try:
            exchange(i+1000)
        except (OSError,AssertionError) as e:
            return (ips[i%2],'DNS' if i%4<2 else 'TCP',type(e).__name__)
    errors=collections.Counter()
    t=time.monotonic()
    def metrics(phase):
        fds=[sum(row[1:].isdigit() for row in cmd('/usr/sbin/lsof','-nP','-p',str(p.pid),'-Ff').splitlines() if row.startswith('f')) for p in (x,sb)]
        print('fds',fds,'phase',phase,'RSS KiB',*[cmd('/bin/ps','-o','rss=','-p',str(p.pid)) for p in (x,sb)])
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        batches=64 if sys.argv[4]=="true" else 4
        for j in range(batches):
            errors.update(e for e in pool.map(sample,range(j*200,(j+1)*200)) if e)
            metrics((j+1)*200)
    print('DNS unique at responder',len([i for i in received if i>=1000]))
    print('seconds',round(time.monotonic()-t,2),'errors',errors)
    time.sleep(1)
    for tr in traces: tr.stop()
    stages=[tr.ids[0] for tr in traces]+[received,sent]+[tr.ids[1] for tr in reversed(traces)]+[returned]
    expected={1000+i for i in range(batches*200) if i%4<2}
    for label,seen in zip('tun socks upstream received sent upstreamBack socksBack tunBack client'.split(),stages):
        print('TRACE',label,len(expected & seen),'missing',sorted(expected-seen)[:12])
    for tr in traces:
        assert tr.echo==[set(range(64)),set(range(64))], 'UDP trace missing'
    print('PASS 64 UDP 443 IDs each direction at all three boundaries')
    if any(expected-seen for seen in stages): errors['incomplete trace']+=1
    assert not observe()
    if batches>4:
        for tick in range(1,7):
            time.sleep(10)
            metrics('idle-'+str(10*tick))
    established(x,name)
    probe('Xray down',name,True)
    x=start(cores/'xray/26.11.9/xray',xc)
    for i in range(4): exchange(i)
    established(sb,fallback)
    wait(lambda:routes(fallback))
    probe('sing-box down',fallback,True)
    kill(x)
    probe('both down',fallback,True)
    tun.stop(True)
    probe('recovery',fallback,False)
    print('PASS emergency recovery')
    return errors

initial=[tun.route_to(i) for i in ips]
with sensor() as sink:
    fallback=sink.getsockopt(socket.SYSPROTO_CONTROL,2,32).split(b'\0')[0].decode()
    try:
        failures=experiment()
    finally:
        for p in children: kill(p)
        tun.release_guard()
wait(lambda:[tun.route_to(i) for i in ips]==initial)
print('PASS original routes')
assert not failures, failures
