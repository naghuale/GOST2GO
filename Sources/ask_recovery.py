"""Per-guard ASK supervisor. No PF edits, profile selection or persisted TLS keys."""
import asyncio, fcntl, hashlib, json, os, socket, stat, sys
import engine, proxycheck, transparent_ask, tun

def marker():
    info=tun.MARKER.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022:
        raise ValueError('Invalid guard marker')
    return info.st_dev,info.st_ino,info.st_mtime_ns

def digest(path):
    if path.is_symlink(): raise ValueError('Unexpected link')
    return hashlib.sha256(path.read_bytes()).digest()

class Session:
    def __init__(self):
        engine.domain='gui/'+str(os.getuid())
        self.guard=marker()
        self.path=engine.ROOT/'session.json'
        self.config=digest(self.path)
        self.pid=proxycheck.managed_pid('xray',19081)
        pin=json.loads((engine.ROOT/'xray/state.json').read_bytes())['pin']
        self.exe=engine.session_exe(engine.verified('xray',pin))
        if engine.identity(self.pid)!=str(self.exe): raise ValueError('Core changed')
        self.binary=digest(self.exe)
        self.direct=engine.process('xray')==self.pid
        self.record=engine.ROOT/('xray/process.json' if self.direct else 'xray.plist')
        self.stamp=digest(self.record)
        self.attempts=0

    def check(self):
        if marker()!=self.guard or digest(self.path)!=self.config or digest(self.record)!=self.stamp:
            raise ValueError('Protected session changed')

    def recover(self):
        with (engine.ROOT/'lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.check()
            if engine.identity(self.pid) or digest(self.exe)!=self.binary or self.attempts>=3:
                raise ValueError('Cannot restart core')
            self.attempts+=1
            if self.direct:
                engine.start_direct('xray',[str(self.exe),'run','-config',str(self.path)],self.exe)
                self.stamp=digest(self.record)
            else:
                engine.call('/bin/launchctl','kickstart',f'gui/{os.getuid()}/'+engine.label('xray'),timeout=5)
            engine.wait_ready('xray',self.exe,json.loads(self.path.read_bytes()))
            self.pid=proxycheck.managed_pid('xray',19081)
            self.check()

    async def monitor(self,emit):
        while True:
            await asyncio.sleep(.2)
            if engine.identity(self.pid)==str(self.exe): continue
            try: await asyncio.to_thread(self.recover)
            except BlockingIOError: continue
            emit(dict(event='coreReady',pid=self.pid))

async def supervise(reader,emit,restart):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        files,pin=await asyncio.to_thread(transparent_ask.material)
        monitor=None
        controller=None
        denies=[]
        resumes=0
        try:
            for index in range(4):
                if index: session.check()
                proc=await asyncio.create_subprocess_exec(sys.executable,'-IBu',sys.argv[0],
                    *sys.argv[1:],'--watcher',str(listener.fileno()),pass_fds=(listener.fileno(),),
                    stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
                try:
                    proc.stdin.write(json.dumps([files,pin]).encode()+b'\n')
                    ready=json.loads(await asyncio.wait_for(proc.stdout.readline(),6))
                    if ready!=dict(event='ready',port=listener.getsockname()[1],pin=pin):
                        raise ValueError('Listener mismatch')
                    if not index:
                        # Accept and discard pre-authorization traffic before advertising the port.
                        emit(ready)
                        auth=await reader.readline()
                        if not auth or json.loads(auth).get('stop'):
                            proc.stdin.close()
                            await proc.wait()
                            return
                        session=await asyncio.to_thread(Session)
                        monitor=asyncio.create_task(session.monitor(emit))
                    proc.stdin.write(auth)
                except BaseException:
                    if proc.returncode is None: proc.kill()
                    await proc.wait()
                    raise
                resumed=False
                command=asyncio.create_task(reader.readline())
                event=asyncio.create_task(proc.stdout.readline())
                try:
                    while True:
                        done,_=await asyncio.wait((monitor,command,event),return_when=asyncio.FIRST_COMPLETED)
                        if monitor in done: monitor.result()
                        if command in done:
                            line=command.result()
                            if not line:
                                if not restart or resumes>=3: return
                                resumed=True
                                resumes+=1
                                proc.stdin.close()
                                await asyncio.wait_for(proc.wait(),5)
                                controller=await asyncio.create_subprocess_exec(*restart,
                                    stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
                                reader=controller.stdout
                                def emit(value):
                                    controller.stdin.write(json.dumps(value).encode()+b'\n')
                                emit(dict(event='recover',denies=denies))
                                if await asyncio.wait_for(reader.readline(),15)!=b'resume\n': return
                                break
                            reply=json.loads(line)
                            if reply.get('stop'): return
                            if 'denies' in reply: denies=reply['denies']
                            proc.stdin.write(line)
                            command=asyncio.create_task(reader.readline())
                        if event in done:
                            raw=event.result()
                            if not raw: break
                            msg=json.loads(raw)
                            if msg['event']=='armed': msg['watcher']=proc.pid
                            if msg['event']!='ready': emit(msg)
                            event=asyncio.create_task(proc.stdout.readline())
                finally:
                    command.cancel()
                    event.cancel()
                    await asyncio.gather(command,event,return_exceptions=True)
                    proc.stdin.close()
                    try: await asyncio.wait_for(proc.wait(),2)
                    except asyncio.TimeoutError:
                        proc.kill()
                        await proc.wait()
                if not resumed and proc.returncode>=0: return
                emit(dict(event='offline'))
                if index: await asyncio.sleep(.1*index)
        finally:
            if controller: controller.stdin.close()
            if monitor:
                monitor.cancel()
                await asyncio.gather(monitor,return_exceptions=True)
