"""Guarded TCP. The replaceable controller never owns established sockets."""
from collections import deque
import asyncio, hashlib, json, os, resource, secrets, socket, subprocess, sys, time
from pathlib import Path
if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import engine, telemetry

HOST='127.0.0.1'
ROOT=engine.ROOT
STATS=ROOT/'handoff-stats.json'

def controller():
    import proxycheck
    checked=None
    for line in sys.stdin.buffer:
        if line!=b'route\n': return
        try:
            raw=(ROOT/'session.json').read_bytes()
            digest=hashlib.sha256(raw).hexdigest()
            if checked is None or checked[0]!=digest:
                cfg=json.loads(raw)
                outbound,=cfg['outbounds']
                if ('routing' in cfg or outbound['protocol'] not in
                    ('vless','vmess','trojan','shadowsocks','socks')): raise ValueError()
                pid=proxycheck.managed_pid('xray',19081)
                checked=(digest,pid,engine.identity(pid),outbound)
            _,pid,identity,outbound=checked
            if not identity or engine.identity(pid)!=identity: raise ValueError()
            print(json.dumps([digest,outbound]),flush=True)
        except Exception:
            checked=None
            print('null',flush=True)

async def stop(proc):
    if proc and proc.returncode is None:
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(),1)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            await proc.wait()

class Exit:
    def __init__(self):
        self.proc=None
        self.users=0
        self.password=secrets.token_hex(24)
        self.idle=time.monotonic()

    async def start(self,outbound):
        pin=json.loads((ROOT/'xray/state.json').read_bytes())['pin']
        exe=await asyncio.get_running_loop().run_in_executor(None,engine.verified,'xray',pin)
        with socket.socket() as reserve:
            reserve.bind((HOST,0))
            self.port=reserve.getsockname()[1]
        auth=dict(auth='password',accounts=[{'user':'gate','pass':self.password}],udp=False)
        cfg=dict(log=dict(loglevel='warning',access=str(ROOT/'access.log')),
                 inbounds=[dict(listen=HOST,port=self.port,protocol='socks',settings=auth)],
                 outbounds=[outbound])
        self.proc=await asyncio.create_subprocess_exec(str(exe),'run','-format','json','-config','stdin:',
            cwd=exe.parent,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            env={'NO_PROXY':'*'})
        self.proc.stdin.write(json.dumps(cfg).encode())
        await self.proc.stdin.drain()
        self.proc.stdin.close()
        for _ in range(50):
            await asyncio.sleep(.025)
            if self.proc.returncode is not None: raise ConnectionError()
            try:
                owner=await asyncio.get_running_loop().run_in_executor(None,telemetry.owner,
                    f'{HOST}:{self.port}',exe)
            except subprocess.CalledProcessError:
                continue
            if owner!=self.proc.pid: raise ConnectionError()
            return
        raise ConnectionError()

    async def connect(self,ends):
        reader,writer=await asyncio.open_connection(HOST,self.port)
        ends.append(writer)
        if self.proc.returncode is not None: raise ConnectionError()
        writer.write(b'\x05\x01\x02')
        if await reader.readexactly(2)!=b'\x05\x02': raise ConnectionError()
        writer.write(b'\x01\x04gate'+bytes([len(self.password)])+self.password.encode())
        if await reader.readexactly(2)!=b'\x01\x00': raise ConnectionError()
        return reader,writer

class Handoff:
    def __init__(self):
        self.lock=asyncio.Lock()
        self.worker=None
        self.exits={}
        self.leases={}
        self.bytes=dict(rx=0,tx=0)
        self.epoch=secrets.token_hex(16)
        self.closed=deque(maxlen=12)
        self.burst=0.0
        self.max_late=0.0
        self.monitor=asyncio.create_task(self.watch())

    def remote_close(self):
        # A burst is only a reason to check health, never a routing decision.
        now=time.monotonic()
        self.closed.append(now)
        if len(self.closed)==self.closed.maxlen and now-self.closed[0]<=1:
            self.burst=time.time()
            self.closed.clear()

    async def watch(self):
        delay=.05
        while True:
            if not self.worker or self.worker.returncode is not None:
                try:
                    self.worker=await asyncio.create_subprocess_exec(sys.executable,'-IBu',__file__,
                        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                except OSError:
                    pass
                await asyncio.sleep(delay)
                delay=min(2,delay*2)
                continue
            delay=.05
            try:
                engine.save(STATS,dict(self.bytes,epoch=self.epoch,pid=os.getpid(),stamp=time.time(),burst=self.burst,maxLate=self.max_late))
            except OSError:
                pass
            for key,exit in list(self.exits.items()):
                if not exit.users and time.monotonic()-exit.idle>30:
                    del self.exits[key]
                    await stop(exit.proc)
            due=time.monotonic()+.2
            await asyncio.sleep(.2)
            self.max_late=max(self.max_late,time.monotonic()-due)

    async def dial(self,ends):
        async with self.lock:
            while not self.worker or self.worker.returncode is not None:
                await asyncio.sleep(.02)
            worker=self.worker
            try:
                worker.stdin.write(b'route\n')
                response=json.loads(await worker.stdout.readline())
            except BaseException:
                # A cancelled request must never leave a stale route in the pipe.
                await stop(worker)
                raise
            if not response: raise ConnectionError()
            digest,outbound=response
            if digest!=hashlib.sha256((ROOT/'session.json').read_bytes()).hexdigest():
                raise ConnectionError()
            key=hashlib.sha256(json.dumps(outbound,sort_keys=True).encode()).digest()
            exit=self.exits.get(key)
            if not exit or exit.proc.returncode is not None:
                if key not in self.exits and len(self.exits)>=2: raise ConnectionError()
                exit=Exit()
                try:
                    await exit.start(outbound)
                except BaseException:
                    await stop(exit.proc)
                    raise
                self.exits[key]=exit
            exit.users+=1
            self.leases[ends[0]]=exit
        return await exit.connect(ends)

    def release(self,writer):
        exit=self.leases.pop(writer,None)
        if exit:
            exit.users-=1
            exit.idle=time.monotonic()

    async def close(self):
        self.monitor.cancel()
        await asyncio.gather(self.monitor,return_exceptions=True)
        await asyncio.gather(stop(self.worker),*(stop(e.proc) for e in self.exits.values()))
        STATS.unlink(missing_ok=True)

if __name__=='__main__' and os.getuid()!=0:
    controller()
