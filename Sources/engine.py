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
    if r.returncode:raise ValueError((r.stderr or r.stdout or 'Ошибка запуска')[:350])
    return r.stdout
def save(p,obj):
    tmp=p.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj,indent=2))
    os.replace(tmp,p)
def fetch(url,limit):
    r=subprocess.run(['/usr/bin/curl','-q','-fsSL','--proto','=https','--proto-redir','=https','--max-time','100','--max-filesize',str(limit),url],capture_output=True,timeout=110)
    check(not r.returncode,r.stderr.decode(errors='replace')[:240])
    check(len(r.stdout)<=limit,'Размер превышен')
    return r.stdout
def asset(k,v):
    return 'sing-box-'+v+'-darwin-arm64.tar.gz' if k==SB else 'Xray-macos-arm64-v8a.zip'
def install(k,v):
    repo=REPOS[k]
    check(not v or re.fullmatch(r'\d+\.\d+\.\d+',v),'Формат версии X.Y.Z')
    meta=json.loads(fetch('https://api.github.com/repos/'+repo+'/releases/'+('tags/v'+v if v else 'latest'),12000000))
    tag=meta['tag_name']
    check(re.fullmatch(r'v\d+\.\d+\.\d+',tag) and not meta['prerelease'] and (not v or tag=='v'+v),'Нужен стабильный релиз')
    v=tag[1:]
    dest=ROOT/k/v
    if dest.exists():
        verified(k,v)
        return v
    name=asset(k,v)
    info=next(a for a in meta['assets'] if a['name']==name)
    blob=fetch('https://github.com/'+repo+'/releases/download/'+tag+'/'+name,130000000)
    check(info.get('digest')=='sha256:'+hashlib.sha256(blob).hexdigest(),'SHA-256 архива не подтверждён')
    with tempfile.TemporaryDirectory(dir=ROOT/k) as tmp:
        stage=Path(tmp)/'new'
        stage.mkdir()
        if k==SB:
            with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as ar:
                member=next(m for m in ar if m.isfile() and Path(m.name).name==k)
                check(member.size<200000000,'Размер ядра')
                (stage/k).write_bytes(ar.extractfile(member).read())
        else:
            with zipfile.ZipFile(io.BytesIO(blob)) as ar:
                for n in [XR,'geoip.dat','geosite.dat']:
                    if n in ar.namelist():
                        check(ar.getinfo(n).file_size<200000000,'Размер файла')
                        (stage/n).write_bytes(ar.read(n))
        (stage/k).chmod(0o700)
        check(v in call(stage/k,'version').splitlines()[0],'Версия не совпала')
        save(stage/'hash.json',{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir()})
        stage.rename(dest)
    return v
def verified(k,v):
    check(re.fullmatch(r'\d+\.\d+\.\d+',v or ''),'Сначала выберите версию')
    d=ROOT/k/v
    manifest=json.loads((d/'hash.json').read_text())
    check(k in manifest and set(manifest)<={k,'geoip.dat','geosite.dat'},'Повреждён манифест')
    for n,h in manifest.items():
        check(hashlib.sha256((d/n).read_bytes()).hexdigest()==h,'Файл изменён: '+n)
    return d/k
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
        for _ in range(40):
            if not process(k):break
            time.sleep(.1)
        check(not process(k),'Процесс не остановился')
        (ROOT/k/'process.json').unlink(missing_ok=True)
    elif running(k)[0]:call('/bin/launchctl','bootout',domain+'/'+label(k))
    if k==XR:
        (ROOT/'session.json').unlink(missing_ok=True)
        (ROOT/'access.log').unlink(missing_ok=True)
def start_direct(k,args,exe):
    child=subprocess.Popen(args,cwd=exe.parent,start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(.4)
        check(child.poll() is None,'Ядро не запустилось')
        path=identity(child.pid)
        check(path==str(exe),'Не удалось проверить путь процесса')
        save(ROOT/k/'process.json',dict(pid=child.pid,identity=path))
        check(process(k)==child.pid,'Не удалось подтвердить PID')
    except Exception:
        if child.poll() is None:child.terminate()
        raise
def start(k,v):
    exe=validate(k,v)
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
        # Label the default route in the runtime copy only.
        outputs = cfg.get('outbounds', [])
        if len(outputs) == 1 and 'routing' not in cfg and outputs[0].get('protocol') in ('http','socks','vless','trojan','vmess','shadowsocks'):
            outputs[0].setdefault('tag', 'proxy')
        if policy.exists():
            rule=json.loads(policy.read_text())
            check(len(cfg['outbounds'])==1 and 'routing' not in cfg,'Доступно для импортированного профиля')
            cfg['outbounds'].append(dict(protocol='blackhole',tag='gost2go-block'))
            cfg['routing']={'rules':[rule]}
        cfg.setdefault('log',{}).update(access=str(log),loglevel='warning')
        cfg['log'].pop('dnsLog',None)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from telemetry import enable
        enable(cfg,v)
        save(ROOT/'session.json',cfg)
        call(exe,'run','-test','-config',ROOT/'session.json')
    launch(k,exe)

def launch(k,exe):
    args=[str(exe),'run','-c' if k==SB else '-config',str(ROOT/'session.json' if k==XR else configuration(k))]
    p=ROOT/(k+'.plist')
    p.write_bytes(plistlib.dumps(dict(Label=label(k),ProgramArguments=args,RunAtLoad=True,WorkingDirectory=str(exe.parent))))
    try:call('/bin/launchctl','bootstrap',domain,p)
    except ValueError:
        if running(k)[0]:raise
        start_direct(k,args,exe)
    time.sleep(1.5)
    check(running(k)[1],'Ядро остановилось после запуска')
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
        check(k==XR and running(k)[1],'Нужен работающий Xray')
        check(not (ROOT/'routing.conf').exists(),'Edit routing.conf instead of temporary session rules')
        import ipaddress
        policy=ROOT/'session-policy.json'
        prior=json.loads(policy.read_text()) if policy.exists() else None
        if action=='deny':
            host,net,port=v.split('|')
            check(re.fullmatch(r'[A-Za-z0-9._:-]{1,253}',host) and net in ['tcp','udp'] and 0<=int(port)<=65535,'Неверная цель')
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
        print('Правило обновлено')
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
        def probe_profile(raw):
            from profile_probe import measure
            result=measure(raw,exe,lambda: False)
            state=subprocess.run(['/bin/launchctl','print','system/local.gost2go.utun'],
                                 capture_output=True,timeout=3)
            if guarded_switch:
                from full_tun import verify_pair
                verify_pair(raw)
                check(state.returncode==0 and b'state = running' in state.stdout and running(XR)[1], 'Guard service changed')
            else:
                check(state.returncode==113 and running(XR)[1], 'Service state changed')
            return result
        try:
            result=switch_profile(ROOT,v,live,validate_profile,probe_profile,
                                  lambda: stop(XR),lambda: start(XR,old))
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
        except Exception:raise ValueError('Не удалось завершить импорт. Проверьте профиль и архив.')
        print('Установлен профиль '+ob['protocol']+(' с TLS' if ob.get('streamSettings',{}).get('security')=='tls' else ' без TLS'))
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
        exe=verified(k,old)
        call(exe,'run','-test','-config',session)
        if loaded:
            call('/bin/launchctl','bootout',domain+'/'+label(k))
        launch(k,exe)
        return
    if action=='download':print('Установлено рядом: '+install(k,v));return
    if action=='restart':
        check(k==XR and running(k)[1], 'Proxy is not running')
        validate(k,old)
        stop(k)
        start(k,old)
        return
    if action=='stop':
        stop(k)
        if k==XR:(ROOT/'session-policy.json').unlink(missing_ok=True)
        return
    if action=='status':
        versions=sorted([p.name for p in (ROOT/k).iterdir() if (p/'hash.json').is_file()],key=lambda x:tuple(map(int,x.split('.'))),reverse=True)
        entry=chainExit=None
        if k==XR and os.path.lexists(chain):
            try:
                route=json.loads(chain.read_bytes())
                entry,chainExit=route['entry'],route.get('exit')
            except Exception:entry='Invalid chain'
        print(json.dumps(dict(versions=versions,pin=old,previous=data.get('previous',''),active=running(k)[1],entry=entry,chainExit=chainExit)));return
    check(action in ['pin','rollback','start'],'Неизвестная операция')
    if action=='rollback':v=data.get('previous','')
    if action=='start':v=old
    validate(k,v)
    loaded,live=running(k)
    if live and old==v:return
    if loaded:stop(k)
    try:
        if live or action=='start':start(k,v)
        if old!=v:save(state,dict(pin=v,previous=old))
    except Exception:
        stop(k)
        if live and old:start(k,old)
        raise
if __name__=='__main__':
    try:
        check(os.getuid()!=0,'Запускайте менеджер без sudo')
        domain='gui/'+str(os.getuid())
        for key in REPOS:
            (ROOT/key).mkdir(parents=True,exist_ok=True)
            configuration(key)
        with (ROOT/'lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            k,action,v=sys.argv[1:]
            check(k in REPOS,'Некорректное ядро')
            manage(k,action,v)
    except Exception as e:print(str(e) or type(e).__name__);sys.exit(1)
