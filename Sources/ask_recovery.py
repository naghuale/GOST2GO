"""Per-guard ASK supervisor. No PF edits, profile selection or persisted TLS keys."""
import asyncio, fcntl, hashlib, json, os, stat, sys
from pathlib import Path
import engine, proxycheck, tun
import secrets, threading, time, subprocess

async def report(gate):
    # Only private exits bypass the main StatsService. No flow identifiers.
    path=engine.ROOT/'ask-stats.json'
    epoch=secrets.token_hex(16)
    while True:
        if gate.route:
            sample=dict(gate.totals,epoch=epoch,pid=os.getpid(),core=gate.session.pid,guard=gate.session.guard,stamp=time.time())
            try: await asyncio.to_thread(engine.save,path,sample)
            except OSError: pass
        await asyncio.sleep(.5)


def marker():
    info=tun.MARKER.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022:
        raise ValueError('Invalid guard marker')
    return info.st_dev,info.st_ino,info.st_mtime_ns

def digest(path):
    if path.is_symlink(): raise ValueError('Unexpected link')
    h=hashlib.sha256()
    with path.open('rb') as stream:
        while chunk:=stream.read(131072): h.update(chunk)
    return h.digest()

class Session:
    def __init__(self):
        engine.domain=getattr(engine,'domain','gui/'+str(os.getuid()))
        self.guard=marker()
        self.path=engine.ROOT/'session.json'
        self.config=digest(self.path)
        self.profile=digest(engine.ROOT/'xray.json')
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

    def recover(self,stopping):
        with (engine.ROOT/'lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if stopping.is_set() or not self.path.exists() or not tun.MARKER.exists():
                return False
            if marker()!=self.guard: raise ValueError('Guard changed')
            # Smart already started its own replacement under this same lock.
            if digest(self.path)!=self.config:
                import full_tun
                previous=engine.ROOT/'xray.previous.json'
                if digest(previous)!=self.profile: raise ValueError('Previous profile changed')
                full_tun.verify_pair(previous.read_bytes())
                candidate=Session()
                if candidate.guard!=self.guard or candidate.pid==self.pid:
                    raise ValueError('Unverified handoff')
                candidate.attempts=self.attempts
                self.__dict__.update(vars(candidate))
                return
            self.check()
            if engine.identity(self.pid) or digest(self.exe)!=self.binary or self.attempts>=3:
                raise ValueError('Cannot restart core')
            if stopping.is_set(): return False
            self.attempts+=1
            if self.direct:
                engine.start_direct('xray',[str(self.exe),'run','-config',str(self.path)],self.exe)
                self.stamp=digest(self.record)
            else:
                job=engine.domain+'/'+engine.label('xray')
                # A bootout under the manager lock is intentional, never reload it.
                state=subprocess.run(['/bin/launchctl','print',job],capture_output=True,timeout=3)
                if state.returncode==113 or stopping.is_set(): return False
                state.check_returncode()
                engine.call('/bin/launchctl','kickstart',job,timeout=5)
            engine.wait_ready('xray',self.exe,json.loads(self.path.read_bytes()))
            self.pid=proxycheck.managed_pid('xray',19081)
            self.check()

    async def monitor(self,gate):
        failures=0
        while True:
            proc=await asyncio.create_subprocess_exec(sys.executable,'-ISBu',
                str(Path(__file__).with_name('ask_sentinel.py')),str(self.pid),
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
            try:
                line=await asyncio.wait_for(proc.stdout.readline(),3)
                if line==b'ready\n':
                    self.check()
                    gate.watcher=proc.pid
                    gate.watching.set()
                    gate.emit(dict(event='watcherReady',watcher=proc.pid))
                    line=await proc.stdout.readline()
            finally:
                gate.watching.clear()
                proc.stdin.close()
                if proc.returncode is None:
                    try: proc.kill()
                    except ProcessLookupError: pass
                await proc.wait()
            if line!=b'exit\n' and engine.identity(self.pid)==str(self.exe):
                failures+=1
                if failures>3: raise RuntimeError('Watcher budget exhausted')
                continue
            previous=self.changed
            original=self.config
            for _ in range(250):
                try:
                    if await asyncio.to_thread(self.recover,gate.stopping) is False: return
                    break
                except BlockingIOError: await asyncio.sleep(.04)
            else: raise TimeoutError('Manager busy')
            if original!=self.config or not gate.route:
                import ask_exit
                await ask_exit.publish(gate)
                self.changed=asyncio.Event()
                previous.set()
            gate.emit(dict(event='coreReady',pid=self.pid))

async def supervise(reader,gate,restart,server,pin):
    import ask_watch
    gate.watching=asyncio.Event()
    gate.monitor=gate.report=None
    gate.stopping=threading.Event()
    gate.totals=dict(rx=0,tx=0)
    try:
        await ask_watch.run(reader,gate,restart,server,pin)
    finally:
        gate.stopping.set()
        if gate.report:
            gate.report.cancel()
            await asyncio.gather(gate.report,return_exceptions=True)
        if getattr(gate,'route',None): gate.route.proc.stdin.close()
        if gate.monitor:
            gate.monitor.cancel()
            await asyncio.gather(gate.monitor,return_exceptions=True)
