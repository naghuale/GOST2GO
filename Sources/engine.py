"""GOST2GO local engine store. All downloads are unprivileged."""
import hashlib,io,json,os,plistlib,re,shutil,subprocess,sys,tarfile,tempfile,time,urllib.request,zipfile,fcntl
from pathlib import Path
os.umask(0o077)
ROOT=Path.home()/'Library/Application Support/GOST2GO'
SB='sing-box'
XR='xray'
REPOS={SB:'SagerNet/sing-box',XR:'XTLS/Xray-core'}
def check(ok,message):
    if not ok: raise ValueError(message)
def call(*args,timeout=20):
    r=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if r.returncode:raise ValueError((r.stderr or r.stdout or 'Launch failed')[:350])
    return r.stdout
def save(p,obj):
    tmp=p.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj,indent=2))
    os.replace(tmp,p)
def fetch(url,limit):
    r=subprocess.run(['/usr/bin/curl','-q','-fsSL','--proto','=https','--proto-redir','=https','--max-time','100','--max-filesize',str(limit),url],capture_output=True,timeout=110)
    check(not r.returncode,r.stderr.decode(errors='replace')[:240])
    check(len(r.stdout)<=limit,'Size limit exceeded')
    return r.stdout
def asset(k,v):
    return 'sing-box-'+v+'-darwin-arm64.tar.gz' if k==SB else 'Xray-macos-arm64-v8a.zip'
def install(k,v):
    repo=REPOS[k]
    check(not v or re.fullmatch(r'\d+\.\d+\.\d+',v),'Use version format X.Y.Z')
    meta=json.loads(fetch('https://api.github.com/repos/'+repo+'/releases/'+('tags/v'+v if v else 'latest'),12000000))
    tag=meta['tag_name']
    check(re.fullmatch(r'v\d+\.\d+\.\d+',tag) and not meta['prerelease'] and (not v or tag=='v'+v),'A stable release is required')
    v=tag[1:]
    dest=ROOT/k/v
    if dest.exists():
        verified(k,v)
        return v
    name=asset(k,v)
    info=next(a for a in meta['assets'] if a['name']==name)
    blob=fetch('https://github.com/'+repo+'/releases/download/'+tag+'/'+name,130000000)
    check(info.get('digest')=='sha256:'+hashlib.sha256(blob).hexdigest(),'Archive SHA-256 verification failed')
    with tempfile.TemporaryDirectory(dir=ROOT/k) as tmp:
        stage=Path(tmp)/'new'
        stage.mkdir()
        if k==SB:
            with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as ar:
                member=next(m for m in ar if m.isfile() and Path(m.name).name==k)
                check(member.size<200000000,'Core exceeds size limit')
                (stage/k).write_bytes(ar.extractfile(member).read())
        else:
            with zipfile.ZipFile(io.BytesIO(blob)) as ar:
                for n in [XR,'geoip.dat','geosite.dat']:
                    if n in ar.namelist():
                        check(ar.getinfo(n).file_size<200000000,'File exceeds size limit')
                        (stage/n).write_bytes(ar.read(n))
        (stage/k).chmod(0o700)
        check(v in call(stage/k,'version').splitlines()[0],'Version mismatch')
        save(stage/'hash.json',{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir()})
        stage.rename(dest)
    return v
def verified(k,v):
    check(re.fullmatch(r'\d+\.\d+\.\d+',v or ''),'Select a version first')
    d=ROOT/k/v
    manifest=json.loads((d/'hash.json').read_text())
    check(k in manifest and set(manifest)<={k,'geoip.dat','geosite.dat'},'Invalid manifest')
    for n,h in manifest.items():
        digest=hashlib.sha256()
        with (d/n).open('rb') as binary:
            while chunk:=binary.read(131072): digest.update(chunk)
        check(digest.hexdigest()==h,'File changed: '+n)
    return d/k
def needs_mtls(cfg):
    for ob in cfg.get('outbounds', []):
        stream=ob.get('streamSettings') or {}
        tls=stream.get('tlsSettings') or {}
        if (stream.get('security')=='tls' and stream.get('network','tcp') in ('tcp','raw')
                and any(c.get('key') for c in tls.get('certificates',[]))):
            return True
    return False

def session_exe(exe,cfg=None):
    if cfg is None:
        session=ROOT/'session.json'
        if not session.is_file():return exe
        cfg=json.loads(session.read_bytes())
    if not needs_mtls(cfg):return exe
    check(exe.parent.name=='26.11.9','TCP mTLS requires Xray 26.11.9')
    return exe.with_name('xray-mtls')

def runtime_exe(exe,cfg):
    # Keep the pinned core untouched. A sibling keeps GeoIP/GeoSite lookup intact.
    dest=session_exe(exe,cfg)
    if dest==exe:return exe
    resources=Path(__file__).resolve().parent
    expected=(resources/'mtls.sha256').read_text().strip()
    def valid(p):
        return not p.is_symlink() and p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==expected
    if not valid(dest):
        source=resources.parent/'MacOS'/'xray-mtls'
        check(valid(source),'Invalid mTLS core')
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            candidate=Path(tmp)/dest.name
            shutil.copyfile(source,candidate)
            candidate.chmod(0o700)
            check(valid(candidate),'Invalid mTLS copy')
            candidate.replace(dest)
    return dest

def configuration(k):
    p=ROOT/(k+'.json')
    if not p.exists():
        if k==XR:
            obj={'inbounds':[{'listen':'127.0.0.1','port':19081,'protocol':'socks','settings':{'udp':True}}],'outbounds':[{'protocol':'blackhole'}]}
        else:
            obj={'inbounds':[{'type':'mixed','listen':'127.0.0.1','listen_port':19080}],'outbounds':[{'type':'socks','server':'127.0.0.1','server_port':19081,'version':'5'}]}
        save(p,obj)
    return p
def validate(k,v):
    exe=verified(k,v)
    p=configuration(k)
    if k==SB:call(exe,'check','-c',p)
    else:call(exe,'run','-test','-config',p)
    return exe
def process(k):
    f=ROOT/k/'process.json'
    if not f.exists():return None
    d=json.loads(f.read_text())
    if not isinstance(d['pid'],int) or d['pid']<2:return None
    if not d['identity'].startswith(str(ROOT/k)+'/') or identity(d['pid'])!=d['identity']:return None
    return d['pid']
def identity(pid):
    import ctypes
    path=ctypes.create_string_buffer(4096)
    lib=ctypes.CDLL('/usr/lib/libproc.dylib')
    if lib.proc_pidpath(pid,path,len(path))<=0:return ''
    return os.fsdecode(path.value)
def running(k):
    if process(k):return True,True
    r=subprocess.run(['/bin/launchctl','print',domain+'/'+label(k)],capture_output=True,text=True)
    return r.returncode==0,'state = running' in r.stdout
def label(k):return 'local.gost2go.'+k
def stop(k):
    import signal
    pid=process(k)
    if pid:
        os.kill(pid,signal.SIGTERM)
        deadline=time.monotonic()+4
        delay=.002
        while process(k) and time.monotonic()<deadline:
            time.sleep(delay)
            delay=min(.1,delay*2)
        check(not process(k),'Process did not stop')
        (ROOT/k/'process.json').unlink(missing_ok=True)
    elif running(k)[0]:call('/bin/launchctl','bootout',domain+'/'+label(k))
    if k==XR:
        (ROOT/'session.json').unlink(missing_ok=True)
        (ROOT/'access.log').unlink(missing_ok=True)
def start_direct(k,args,exe):
    child=subprocess.Popen(args,cwd=exe.parent,start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        check(child.poll() is None,'Core failed to start')
        path=identity(child.pid)
        check(path==str(exe),'Could not verify process path')
        save(ROOT/k/'process.json',dict(pid=child.pid,identity=path))
        check(process(k)==child.pid,'Could not verify PID')
    except Exception:
        if child.poll() is None:child.terminate()
        raise
def bind_local_socks(outbound):
    # Keep both ends of a local SOCKS relay in the same IPv4 bind namespace.
    if outbound.get('protocol') != 'socks' or 'proxySettings' in outbound:
        return
    servers=outbound.get('settings',{}).get('servers',[])
    if len(servers)==1 and servers[0].get('address')=='127.0.0.1':
        outbound.setdefault('sendThrough','127.0.0.1')

def finish_session(cfg,v):
    if 'gostMulti' in cfg:
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        import multi
        try: multi.require_bridge(cfg)
        except Exception: raise ValueError('Start the saved bridge in Profiles → Multi') from None
    log=ROOT/'access.log'
    policy=ROOT/'session-policy.json'
    # Label the default route in the runtime copy only.
    outputs = cfg.get('outbounds', [])
    if len(outputs) == 1 and 'routing' not in cfg and outputs[0].get('protocol') in ('http','socks','vless','trojan','vmess','shadowsocks'):
        outputs[0].setdefault('tag', 'proxy')
        bind_local_socks(outputs[0])
    if policy.exists():
        rule=json.loads(policy.read_text())
        check(len(cfg['outbounds'])==1 and 'routing' not in cfg,'Requires an imported profile')
        cfg['outbounds'].append(dict(protocol='blackhole',tag='gost2go-block'))
        cfg['routing']={'rules':[rule]}
    cfg.setdefault('log',{}).update(access=str(log),loglevel='warning')
    cfg['log'].pop('dnsLog',None)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from telemetry import enable
    enable(cfg,v)

def core_stamp(exe):
    # Reuse preflight only while the pinned files are unchanged.
    def stamp(path):
        st=path.stat()
        return st.st_dev,st.st_ino,st.st_size,st.st_ctime_ns,st.st_mtime_ns
    return tuple(stamp(exe.parent/name) for name in ('hash.json',XR,'geoip.dat','geosite.dat')
                 if (exe.parent/name).exists())

def start(k,v,validated=None,prepared=None):
    if prepared is not None:
        raw,session,binary,stamp=prepared
        check(k==XR and configuration(k).read_bytes()==raw and core_stamp(binary)==stamp
              and not any(os.path.lexists(ROOT/name) for name in ('routing.conf','session-policy.json','chain.json')),
              'Prepared session changed')
        log=ROOT/'access.log'
        log.write_bytes(b'')
        log.chmod(0o600)
        save(ROOT/'session.json',session)
        return launch(k,binary)
    exe=validated or validate(k,v)
    if k==XR:
        log=ROOT/'access.log'
        log.write_bytes(b'')
        log.chmod(0o600)
        cfg=json.loads(configuration(k).read_text())
        chain=ROOT/'chain.json'
        if os.path.lexists(chain):
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            from proxy_chain import compose
            route=json.loads(chain.read_bytes())
            cfg=compose(ROOT,cfg,route['entry'],v,route.get('exit'))
        policy=ROOT/'session-policy.json'
        rules_file=ROOT/'routing.conf'
        if rules_file.exists():
            check(not policy.exists(),'Remove temporary session policy before using routing.conf')
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from sessionconfig import routed_session
            text=rules_file.read_text(encoding='utf-8-sig')
            cfg=routed_session(cfg,text)
            if any(r['outboundTag'].startswith('g2gs.') for r in cfg['routing']['rules']):
                from geosite import SiteDB
                SiteDB(exe.parent).require(cfg['routing'])
            if any(ip.startswith('geoip:') for rule in cfg['routing']['rules'] for ip in rule.get('ip',[])):
                from geodb import GeoDB
                GeoDB(exe.parent).require(cfg['routing'])
        finish_session(cfg,v)
        exe=runtime_exe(exe,cfg)
        save(ROOT/'session.json',cfg)
        call(exe,'run','-test','-config',ROOT/'session.json')
    launch(k,exe)

def wait_ready(k,exe,config):
    # Only negotiate SOCKS on our own unauthenticated loopback listener.
    # A custom listener can have a different protocol or require credentials.
    import socket
    port=19081 if k==XR else 19080
    inbound=next((i for i in config.get('inbounds',[]) if i.get('listen')=='127.0.0.1' and (
        (k==XR and i.get('port')==port and i.get('protocol')=='socks'
         and (i.get('settings') or {}).get('auth','noauth')=='noauth') or
        (k==SB and i.get('listen_port')==port and i.get('type')=='mixed' and not i.get('users')))),None)
    if inbound is None:
        time.sleep(1.5)
        check(running(k)[1],'Core stopped after launch')
        return
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from telemetry import owner
    deadline=time.monotonic()+4
    delay=.025
    while time.monotonic()<deadline:
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.25) as sock:
                pid=owner('127.0.0.1:'+str(port),exe)
                direct=process(k)
                if direct is None:
                    job=call('/bin/launchctl','print',domain+'/'+label(k),timeout=1)
                    check(re.search(rf'(?m)^\s*pid = {pid}\s*$',job),'Core PID changed')
                else:
                    check(direct==pid,'Core PID changed')
                sock.sendall(bytes([5,1,0]))
                reply=sock.recv(2)
                if len(reply)==1:reply+=sock.recv(1)
                check(reply==bytes([5,0]),'SOCKS negotiation failed')
                check(identity(pid)==str(exe),'Core process changed')
                return
        except (OSError,subprocess.SubprocessError,ValueError):
            time.sleep(delay)
            delay=min(.2,delay*2)
    raise ValueError('Core listener did not become ready')

def launch(k,exe):
    args=[str(exe),'run','-c' if k==SB else '-config',str(ROOT/'session.json' if k==XR else configuration(k))]
    p=ROOT/(k+'.plist')
    p.write_bytes(plistlib.dumps(dict(Label=label(k),ProgramArguments=args,RunAtLoad=True,WorkingDirectory=str(exe.parent))))
    try:call('/bin/launchctl','bootstrap',domain,p)
    except ValueError:
        if running(k)[0]:raise
        start_direct(k,args,exe)
    try:
        wait_ready(k,exe,json.loads(Path(args[-1]).read_bytes()))
    except Exception:
        stop(k)
        raise
def core_status(k,data):
    chain=ROOT/'chain.json'
    versions=sorted([p.name for p in (ROOT/k).iterdir() if (p/'hash.json').is_file()],key=lambda x:tuple(map(int,x.split('.'))),reverse=True)
    entry=chainExit=None
    if k==XR and os.path.lexists(chain):
        try:
            route=json.loads(chain.read_bytes())
            entry,chainExit=route['entry'],route.get('exit')
        except Exception:entry='Invalid chain'
    return dict(versions=versions,pin=data.get('pin',''),previous=data.get('previous',''),
                active=running(k)[1],entry=entry,chainExit=chainExit)

def overview_snapshot():
    # Keep both core states and the selected profile under the same manager lock.
    import socket
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from profile_store import active_name
    states={}
    for k in REPOS:
        state=ROOT/k/'state.json'
        states[k]=core_status(k,json.loads(state.read_bytes()) if state.exists() else {})
    try:
        active=active_name(ROOT,json.loads((ROOT/'xray.json').read_bytes()))
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        active=''
    interfaces=[f'{name}:{index}' for index,name in socket.if_nameindex() if name.startswith('utun')]
    return dict(cores=states,host=active,interfaces=interfaces)

def manage(k,action,v):
    guarded_switch=action=='guard-switch'
    if guarded_switch:
        action='switch-profile'
        check(k==XR,'Xray only')
    state=ROOT/k/'state.json'
    data=json.loads(state.read_text()) if state.exists() else {}
    old=data.get('pin','')
    chain=ROOT/'chain.json'
    if k==XR and os.path.lexists(chain) and action in ('choose','profile','replace-profile','switch-profile','deny','allow'):
        raise ValueError('Disable Proxy Chain in Overview first')
    if action in ('deny','allow'):
        check(k==XR and running(k)[1],'Start Xray first')
        check(not (ROOT/'routing.conf').exists(),'Edit routing.conf instead of temporary session rules')
        import ipaddress
        policy=ROOT/'session-policy.json'
        prior=json.loads(policy.read_text()) if policy.exists() else None
        if action=='deny':
            host,net,port=v.split('|')
            check(re.fullmatch(r'[A-Za-z0-9._:-]{1,253}',host) and net in ['tcp','udp'] and 0<=int(port)<=65535,'Invalid destination')
            obj=dict(type='field',network=net,outboundTag='gost2go-block')
            try:obj['ip']=[str(ipaddress.ip_address(host))]
            except ValueError:obj['domain']=['full:'+host]
            if int(port):obj['port']=int(port)
            save(policy,obj)
        else:policy.unlink(missing_ok=True)
        try:
            stop(k)
            start(k,old)
        except Exception:
            if prior:save(policy,prior)
            else:policy.unlink(missing_ok=True)
            stop(k)
            start(k,old)
            raise
        print('Rule updated')
        return
    if k==XR and action in ('chain','choose','switch-profile','profile','replace-profile','create-profile','copy-import','edit-profile','bind-identity','duplicate-profile','archive-profile','restore-profile'):
        if action!='switch-profile':
            check(not running(XR)[0], 'Stop Xray first')
        tun=subprocess.run(['/bin/launchctl','print','system/local.gost2go.utun'],capture_output=True,timeout=3)
        check((tun.returncode==0 and b'state = running' in tun.stdout) if guarded_switch else tun.returncode==113, 'Stop TUN or verify service state first')
    if action=='chain':
        check(k==XR,'Xray only')
        if not v:
            chain.unlink(missing_ok=True)
            print('Single profile selected')
            return
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        from proxy_chain import compose
        from profile_switch import atomic_bytes
        route = dict(entry=v)
        if v.startswith('['):
            first,last=json.loads(v)
            check(isinstance(first,str) and isinstance(last,str) and first and last,'Select both profiles')
            route=dict(entry=first,exit=last)
        config=compose(ROOT,json.loads(configuration(XR).read_bytes()),route['entry'],old,route.get('exit'))
        result=subprocess.run([verified(XR,old),'run','-test','-format','json','-config','stdin:'],
                              input=json.dumps(config).encode(),capture_output=True,timeout=15)
        check(result.returncode==0,'Xray rejected the chain')
        atomic_bytes(chain,json.dumps(route).encode())
        print('Chain configured for next start')
        return
    if action in ('check-profile','edit-profile','bind-identity','duplicate-profile','archive-profile','restore-profile'):
        import runpy
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import profile_store
        check(k==XR,'Xray only')
        try:
            def validate_profile(path):
                call(verified(XR,old),'run','-test','-config',path)
            change={}
            if action=='bind-identity':
                from client_identity import attach
                request=json.load(sys.stdin)
                path=profile_store.directory(ROOT/'profiles')/(profile_store.valid(v)+'.json')
                profile_store.unprotected(ROOT,v)
                raw,profile=profile_store.read(path,v)
                outbound=json.dumps(profile['outbounds'][0],ensure_ascii=False)
                if 'currentID' in request:
                    tls=profile['outbounds'][0]['streamSettings']['tlsSettings']
                    entry,=tls['certificates']
                    check(hashlib.sha256(''.join(entry['certificate']).encode()).hexdigest()==request['currentID'], 'Identity changed')
                if request.get('detach'):
                    check('currentID' in request, 'Missing identity')
                    del tls['certificates']
                    change['outbound']=profile['outbounds'][0]
                else:
                    change['outbound']=json.loads(attach(outbound,request.get('files',[]),request.get('password',''),
                                                         request.get('digest'),stored=request.get('stored')))
                change['expected']=raw
            elif action=='edit-profile':
                data=sys.stdin.read(16385).strip()
                check(len(data)<=16384, 'Invalid input')
                if data.isdecimal():
                    change['port']=int(data)
                else:
                    change['outbound']=runpy.run_path(str(Path(__file__).with_name('profile.py')))['outbound'](data)
            print(profile_store.perform(ROOT,action,v,change,validate_profile))
        except Exception:
            if action=='bind-identity':
                raise ValueError('Cannot bind certificate. Check files, passphrase, profile consistency and pinned Xray.') from None
            raise ValueError('Profile operation failed. Check host, port, archive conflicts and pinned Xray.') from None
        return
    if action=='switch-profile':
        check(k==XR, 'Xray only')
        check(not (ROOT/'routing.conf').exists() and not (ROOT/'session-policy.json').exists(),
              'Remove custom routing before live switching')
        live=running(XR)[1]
        check(live, 'Xray must be running')
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from profile_switch import switch as switch_profile, SwitchError
        exe=verified(XR,old)
        def validate_profile(raw):
            if guarded_switch:
                from full_tun import verify_pair
                verify_pair(raw)
            subprocess.run([exe,'run','-test','-format','json','-config','stdin:'],
                           input=raw,capture_output=True,timeout=20,check=True)
        prepared=None
        def start_selected():
            nonlocal prepared
            # One use only. Rollback must build the previous session from disk.
            candidate,prepared=prepared,None
            start(XR,old,prepared=candidate)
        def probe_profile(raw):
            from profile_probe import measure
            nonlocal prepared
            result=measure(raw,exe,lambda: False)
            if guarded_switch and not needs_mtls(json.loads(raw)):
                # Hash and validate the final telemetry configuration while the
                # current SOCKS listener is still serving requests.
                stamp=core_stamp(exe)
                check(verified(XR,old)==exe,'Core changed')
                session=json.loads(raw)
                finish_session(session,old)
                subprocess.run([exe,'run','-test','-format','json','-config','stdin:'],
                               input=json.dumps(session).encode(),capture_output=True,timeout=20,check=True)
                check(core_stamp(exe)==stamp,'Core changed')
                prepared=(raw,session,exe,stamp)
            state=subprocess.run(['/bin/launchctl','print','system/local.gost2go.utun'],
                                 capture_output=True,timeout=3)
            if guarded_switch:
                from full_tun import verify_pair
                verify_pair(raw)
                check(state.returncode==0 and b'state = running' in state.stdout and running(XR)[1], 'Guard service changed')
            else:
                check(state.returncode==113 and running(XR)[1], 'Service state changed')
            return result
        gate=intent=None
        def stop_selected():
            nonlocal gate,intent
            if guarded_switch and gate is None:
                intent=(ROOT/'handoff-intent.lock').open('a')
                fcntl.flock(intent,fcntl.LOCK_EX|fcntl.LOCK_NB)
                gate=(ROOT/'udp-handoff.lock').open('a')
                deadline=time.monotonic()+2
                while True:
                    try:
                        fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        check(time.monotonic()<deadline,'UDP handoff busy')
                        time.sleep(.003)
            stop(XR)
        try:
            try:
                result=switch_profile(ROOT,v,live,validate_profile,probe_profile,
                                      stop_selected,start_selected)
            finally:
                if gate: gate.close()
                if intent: intent.close()
            print('Switched · '+result['host']+' · '+str(result['ms'])+' ms · '+result['ip'])
        except SwitchError as error:
            raise ValueError(str(error)) from None
        return
    if action=='choose':
        check(k==XR, 'Xray only')
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import profile_store
        profile_store.unprotected(ROOT,v)
        cfg=configuration(XR)
        selected=ROOT/'profiles'/(v+'.json')
        _,selected_obj=profile_store.read(selected,v)
        try:call(verified(XR,old),'run','-test','-config',selected)
        except Exception:raise ValueError('Xray rejected profile') from None
        shutil.copyfile(cfg,ROOT/'xray.previous.json')
        save(cfg,selected_obj)
        save(ROOT/"active-profile.json",v)
        (ROOT/'access.log').write_bytes(b'')
        (ROOT/'session-policy.json').unlink(missing_ok=True)
        return
    if action in ('profile','replace-profile','create-profile','copy-import'):
        import runpy
        check(k==XR, 'Xray only')
        exe=verified(k,old)
        try:
            uri=sys.stdin.read(65537)
            check(len(uri)<=65536, 'Invalid input')
            ob,_=runpy.run_path(str(Path(__file__).with_name('profile.py')))['parse_profile'](uri)
            cfg=configuration(XR)
            obj=json.loads(cfg.read_text())
            check(len(obj['outbounds'])==1,'Custom config')
            obj_is_proxy=obj['outbounds'][0]['protocol']!='blackhole'
            obj['outbounds']=[ob]
            with tempfile.TemporaryDirectory(dir=ROOT) as folder:
                candidate=Path(folder)/'profile.json'
                save(candidate,obj)
                call(exe,'run','-test','-config',candidate)
                sys.path.insert(0, str(Path(__file__).resolve().parent))
                from profile_store import snapshot_existing, server, unprotected
                host=server(obj)['address']
                if action=='copy-import':
                    from profile_store import directory, duplicate
                    print(duplicate(directory(ROOT/'profiles'),host,candidate.read_bytes()))
                    return
                unprotected(ROOT,host)
                if action=='create-profile':
                    from profile_store import directory
                    target=directory(ROOT/'profiles')/(host+'.json')
                    if obj_is_proxy:check(server(json.loads(cfg.read_text()))['address'].lower()!=host, 'Active host')
                    os.link(candidate,target)
                    print('Profile created · inactive')
                    return
                if action=='profile':
                    from profile_store import directory
                    if obj_is_proxy:check(server(json.loads(cfg.read_text()))['address'].lower()!=host, 'Active host')
                    # Fail closed if a file appeared after the user reviewed a new host.
                    target=directory(ROOT/'profiles')/(host+'.json')
                    check(not target.exists(), 'Profile exists')
                else:
                    snapshot_existing(ROOT,host)
                shutil.copyfile(cfg,ROOT/'xray.previous.json')
                if action=='profile':
                    stored=Path(folder)/'stored.json'
                    save(stored,obj)
                    os.link(stored,target)
                else:
                    save(ROOT/'profiles'/(host+'.json'),obj)
                os.replace(candidate,cfg)
                save(ROOT/"active-profile.json",host)
                (ROOT/'access.log').write_bytes(b'')
                (ROOT/'session-policy.json').unlink(missing_ok=True)
        except Exception:raise ValueError('Import failed. Check the profile and archive.')
        print('Installed profile '+ob['protocol']+(' with TLS' if ob.get('streamSettings',{}).get('security')=='tls' else ' without TLS'))
        return
    if action=='recover':
        check(k==XR and old and old==v, 'Xray version changed')
        service=subprocess.run(['/bin/launchctl','print','system/local.gost2go.utun'],
                               capture_output=True,timeout=3)
        check(service.returncode==113, 'TUN status prevents recovery')
        loaded,live=running(k)
        if live:return
        session=ROOT/'session.json'
        check(session.is_file() and not session.is_symlink(), 'Session unavailable')
        exe=runtime_exe(verified(k,old),json.loads(session.read_bytes()))
        call(exe,'run','-test','-config',session)
        if loaded:
            call('/bin/launchctl','bootout',domain+'/'+label(k))
        launch(k,exe)
        return
    if action=='download':print('Installed alongside: '+install(k,v));return
    if action=='restart':
        check(k==XR and running(k)[1], 'Proxy is not running')
        validated=validate(k,old)
        stop(k)
        start(k,old,validated)
        return
    if action=='stop':
        stop(k)
        if k==XR:(ROOT/'session-policy.json').unlink(missing_ok=True)
        return
    if action=='status':
        print(json.dumps(core_status(k,data)))
        return
    check(action in ['pin','rollback','start'],'Unknown operation')
    if action=='rollback':v=data.get('previous','')
    if action=='start':v=old
    validated=validate(k,v)
    loaded,live=running(k)
    if live and old==v:return
    if loaded:stop(k)
    try:
        if live or action=='start':start(k,v,validated)
        if old!=v:save(state,dict(pin=v,previous=old))
    except Exception:
        stop(k)
        if live and old:start(k,old)
        raise
if __name__=='__main__':
    try:
        check(os.getuid()!=0,'Run the manager without sudo')
        domain='gui/'+str(os.getuid())
        for key in REPOS:
            (ROOT/key).mkdir(parents=True,exist_ok=True)
            configuration(key)
        with (ROOT/'lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            k,action,v=sys.argv[1:]
            check(k in REPOS,'Invalid core')
            if action=='snapshot':
                print(json.dumps(overview_snapshot()))
            else:
                manage(k,action,v)
    except Exception as e:print(str(e) or type(e).__name__);sys.exit(1)
