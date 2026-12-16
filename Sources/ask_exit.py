"""One private exit per guarded route. Only admitted flows hold references."""
import asyncio, json, os, socket, subprocess, sys
from pathlib import Path

def keeper(exe):
    # EOF on the supervisor's private pipe also covers SIGKILL.
    cfg=sys.stdin.buffer.readline()
    if not cfg: return
    opts={}
    if os.getuid()==0:
        uid=Path(exe).stat().st_uid
        if not uid: raise ValueError()
        import pwd
        opts.update(user=uid,group=pwd.getpwuid(uid).pw_gid,extra_groups=[])
    with subprocess.Popen([exe,'run','-format','json','-config','stdin:'],
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            cwd=Path(exe).parent,env={'NO_PROXY':'*','GOMAXPROCS':'2'},**opts) as child:
        try:
            child.stdin.write(cfg)
            child.stdin.close()
            del cfg
            print(child.pid,flush=True)
            sys.stdin.buffer.read(1)
        finally:
            child.terminate()
            try: child.wait(timeout=1)
            except subprocess.TimeoutExpired: child.kill()

if __name__=='__main__':
    keeper(sys.argv[1])
    sys.exit()

import handoff, telemetry, engine

def config(session):
    import full_tun
    session.check()
    cfg=json.loads(session.path.read_bytes())
    session.check()
    try: full_tun.endpoint(cfg)
    except (ValueError,KeyError,TypeError):
        return None  # Preserve the normal policy path for complex profiles.
    return cfg

class Exit(handoff.Exit):
    retired=False

    async def open(self,session,cfg):
        with socket.socket() as reserve:
            reserve.bind((handoff.HOST,0))
            self.port=reserve.getsockname()[1]
        cfg.pop('api',None)
        cfg['inbounds'][0].update(port=self.port,settings=dict(auth='password',
            accounts=[{'user':'gate','pass':self.password}],udp=True,ip=handoff.HOST))
        self.proc=await asyncio.create_subprocess_exec(sys.executable,'-ISBu',__file__,str(session.exe),
            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        try:
            self.proc.stdin.write(json.dumps(cfg).encode()+b'\n')
            await self.proc.stdin.drain()
            self.pid=int(await asyncio.wait_for(self.proc.stdout.readline(),3))
            for _ in range(50):
                await asyncio.sleep(.035)
                try:
                    owner=await asyncio.to_thread(telemetry.owner,f'{handoff.HOST}:{self.port}',session.exe)
                except subprocess.CalledProcessError: continue
                if owner!=self.pid: raise ConnectionError()
                session.check()
                return
            raise TimeoutError()
        except BaseException:
            self.proc.stdin.close()
            raise

    async def stream(self):
        self.users+=1
        writers=[]
        try:
            return await asyncio.wait_for(self.connect(writers),3)
        except BaseException:
            for writer in writers: writer.close()
            self.release()
            raise

    def release(self):
        self.users-=1
        if self.retired and not self.users: self.proc.stdin.close()

async def publish(gate):
    cfg=await asyncio.to_thread(config,gate.session)
    candidate=None
    if cfg is not None:
        candidate=Exit()
        await candidate.open(gate.session,cfg)
    old=getattr(gate,'route',None)
    gate.route=candidate
    if old:
        old.retired=True
        if not old.users: old.proc.stdin.close()
    if candidate:
        gate.emit(dict(event='routeReady',exitPID=candidate.pid,keeper=candidate.proc.pid))
