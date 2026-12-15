"""Full TUN session owner. Secrets live in memory and travel only by private pipe."""
import asyncio, json, os, sys
from pathlib import Path
import transparent_ask

async def run(commands,emit,restart):
    material,pin=await asyncio.get_running_loop().run_in_executor(None,transparent_ask.material)
    port=0
    auth=None
    denies=[]
    controller=None
    retries=relaunches=0
    while True:
        proc=await asyncio.create_subprocess_exec(sys.executable,'-IBu',str(Path(sys.argv[0]).resolve()),
            *sys.argv[1:],'--handler',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        def send(obj):
            proc.stdin.write(json.dumps(obj).encode()+b'\n')
        pending=set()
        lost=False
        try:
            send(dict(material=material,port=port))
            hello=await asyncio.wait_for(proc.stdout.readline(),8)
            if not hello: return
            newport=json.loads(hello)['port']
            if port and port!=newport: return
            port=newport
            if auth: send(auth)
            else: emit(dict(event='ready',port=port,pin=pin))
            incoming=asyncio.create_task(commands.readline())
            outgoing=asyncio.create_task(proc.stdout.readline())
            while True:
                pending={incoming,outgoing}
                done,_=await asyncio.wait(pending,return_when=asyncio.FIRST_COMPLETED)
                if incoming in done:
                    line=incoming.result()
                    if not line:
                        lost=True
                        break
                    msg=json.loads(line)
                    if msg.get('stop'): return
                    if 'paths' in msg and not auth: auth=msg
                    if 'denies' in msg: denies=msg['denies']
                    send(msg)
                    incoming=asyncio.create_task(commands.readline())
                if outgoing in done:
                    line=outgoing.result()
                    if not line:
                        pending.add(incoming)
                        break
                    event=json.loads(line)
                    if event.get('event')=='armed': event['handler']=proc.pid
                    emit(event)
                    outgoing=asyncio.create_task(proc.stdout.readline())
        finally:
            for task in pending: task.cancel()
            await asyncio.gather(*pending,return_exceptions=True)
            if proc.returncode is None:
                try: proc.kill()
                except ProcessLookupError: pass
            await proc.wait()
        if not auth: return
        if lost:
            if not restart or relaunches>=3: return
            if controller and controller.returncode is None:
                try: await asyncio.wait_for(controller.wait(),2)
                except asyncio.TimeoutError: return
            await asyncio.sleep(2**relaunches)
            relaunches+=1
            controller=await asyncio.create_subprocess_exec(*restart,stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
            commands=controller.stdout
            def emit(msg):
                controller.stdin.write(json.dumps(msg).encode()+b'\n')
            emit(dict(event='recover',denies=denies))
            if await asyncio.wait_for(commands.readline(),15)!=b'resume\n': return
        else:
            emit(dict(event='offline'))
            if retries>=3: return
            await asyncio.sleep(.25*2**retries)
            retries+=1
