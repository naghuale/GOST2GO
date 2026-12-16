"""Full TUN transport stays alive while its isolated admission worker restarts."""
import asyncio, json, secrets, sys
from pathlib import Path
import ask_datagram, transparent_ask

def write(pipe,msg):
    pipe.write(json.dumps(msg).encode()+b'\n')

class Admission:
    def __init__(self):
        self.ready=asyncio.Event()
        self.pending={}
        self.pipe=None

    def attach(self,pipe):
        self.pipe=pipe
        self.ready.set()

    def detach(self,replay):
        self.ready.clear()
        self.pipe=None
        for future in self.pending.values():
            if not future.done(): future.set_result(None if replay else False)

    async def authorize(self,path,host,port,network):
        while True:
            await self.ready.wait()
            pipe=self.pipe
            if pipe is None: continue
            key=secrets.token_hex(16)
            result=asyncio.get_running_loop().create_future()
            self.pending[key]=result
            try:
                write(pipe,dict(check=key,path=path,host=host,port=port,network=network))
                answer=await result
                if answer is not None: return answer
            finally:
                self.pending.pop(key,None)
                if self.pipe is pipe: write(pipe,dict(cancel=key))

    def resolve(self,msg):
        item=self.pending.get(msg['result'])
        if item and not item.done(): item.set_result(msg.get('allow') is True)

async def handler(reader,gate,owner):
    """Only the handler can request a user decision and validate its process."""
    jobs={}
    slots=asyncio.Semaphore(12)
    batches={}
    async def lookup(args):
        # Share only requests queued BEFORE the lookup starts. Rechecks use a fresh batch.
        future=batches.get(args)
        if future is None:
            future=asyncio.get_running_loop().create_future()
            batches[args]=future
            async def scan():
                batches.pop(args)
                try: future.set_result(await asyncio.to_thread(owner,*args))
                except Exception: future.set_result(0)
            asyncio.create_task(scan())
        return await asyncio.shield(future)
    async def check(msg):
        key=msg['check']
        args=tuple(msg[k] for k in ('path','host','port','network'))
        allow=False
        try:
            async with slots:
                pid=await lookup(args)
                approved=await gate.decide((args[0],args[1],args[2],pid,args[3],key),pid)
                if approved and (not pid or await lookup(args)==pid):
                    allow=True
        except Exception:
            pass
        finally:
            jobs.pop(key,None)
            gate.emit(dict(result=key,allow=allow))
    gate.emit(dict(event='armed'))
    while line:=await reader.readline():
        msg=json.loads(line)
        if 'check' in msg:
            jobs[msg['check']]=asyncio.create_task(check(msg))
        elif 'cancel' in msg:
            job=jobs.get(msg['cancel'])
            if job: job.cancel()
        else: gate.answer(msg)
    for job in list(jobs.values()): job.cancel()

async def close_flows(gate):
    gate.online=False
    for writer in tuple(gate.clients): writer.transport.abort()
    tasks=list(gate.handlers)
    for task in tasks: task.cancel()
    await asyncio.gather(*tasks,return_exceptions=True)

async def run(commands,gate,restart,server,pin):
    emit=gate.emit
    broker=gate.admission=Admission()
    denies=[]
    controller=None
    retries=relaunches=0
    gate.online=False
    emit(dict(event='ready',port=server.sockets[0].getsockname()[1],pin=pin))
    line=await commands.readline()
    if not line: return
    auth=json.loads(line)
    if auth.get('stop'): return
    gate.auth=transparent_ask.credentials(auth['paths'],auth['token'])
    gate.datagrams=ask_datagram.credentials(auth['paths'],auth['token'])
    guarded=hasattr(gate,'watching')
    if guarded:
        import ask_recovery
        gate.session=await asyncio.to_thread(ask_recovery.Session)
        gate.session.changed=asyncio.Event()
        import ask_exit
        await ask_exit.publish(gate)
        gate.report=asyncio.create_task(ask_recovery.report(gate))
        gate.monitor=asyncio.create_task(gate.session.monitor(gate))
    while True:
        proc=await asyncio.create_subprocess_exec(sys.executable,'-IBu',str(Path(sys.argv[0]).resolve()),
            *sys.argv[1:],'--handler',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        lost=False
        incoming=asyncio.create_task(commands.readline())
        outgoing=asyncio.create_task(proc.stdout.readline())
        try:
            while True:
                tasks=[incoming,outgoing]
                if guarded: tasks.append(gate.monitor)
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                if guarded and gate.monitor in done:
                    gate.monitor.result()
                    return
                if incoming in done:
                    line=incoming.result()
                    if not line:
                        lost=True
                        break
                    msg=json.loads(line)
                    if msg.get('stop'):
                        if guarded: gate.stopping.set()
                        return
                    if 'denies' in msg: denies=msg['denies']
                    if 'id' in msg: write(proc.stdin,dict(id=msg['id'],allow=msg.get('allow') is True))
                    incoming=asyncio.create_task(commands.readline())
                if outgoing in done:
                    line=outgoing.result()
                    if not line: break
                    event=json.loads(line)
                    if 'result' in event:
                        broker.resolve(event)
                    else:
                        if event.get('event')=='armed':
                            if guarded:
                                await asyncio.wait_for(gate.watching.wait(),5)
                                event['watcher']=gate.watcher
                            broker.attach(proc.stdin)
                            gate.online=True
                            event['handler']=proc.pid
                        emit(event)
                    outgoing=asyncio.create_task(proc.stdout.readline())
        finally:
            if lost: gate.online=False
            broker.detach(not lost)
            incoming.cancel()
            outgoing.cancel()
            await asyncio.gather(incoming,outgoing,return_exceptions=True)
            if proc.returncode is None:
                try: proc.kill()
                except ProcessLookupError: pass
            await proc.wait()
        if lost:
            print('ASK controller lost, closing streams',file=sys.stderr)
            await close_flows(gate)
            print('ASK streams closed',file=sys.stderr)
            if not restart or relaunches>=3: return
            if controller and controller.returncode is None:
                try: await asyncio.wait_for(controller.wait(),2)
                except asyncio.TimeoutError: return
            await asyncio.sleep(2**relaunches)
            relaunches+=1
            controller=await asyncio.create_subprocess_exec(*restart,stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
            print('ASK controller relaunched',file=sys.stderr)
            commands=controller.stdout
            def emit(msg):
                write(controller.stdin,msg)
            gate.emit=emit
            emit(dict(event='recover',denies=denies))
            if await asyncio.wait_for(commands.readline(),15)!=b'resume\n': return
            print('ASK controller resumed',file=sys.stderr)
        else:
            emit(dict(event='offline'))
            if retries>=3: return
            if retries: await asyncio.sleep(.1*2**(retries-1))
            retries+=1
