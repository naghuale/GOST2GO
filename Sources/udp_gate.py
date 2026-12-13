"""Guarded SOCKS handoff. Relay TCP once, leave UDP payloads in sing-box."""
import asyncio, fcntl, os, sys, signal, resource
from pathlib import Path

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from handoff import Handoff

HOST='127.0.0.1'
ROOT=Path.home()/'Library/Application Support/GOST2GO'
MARKER=Path('/private/var/run/local.gost2go.guard')

# Shared leases overlap. Only a pending switch waits for this drain budget.
DRAIN_SECONDS=.2

async def copy_stream(source,destination,backend,direction):
    while True:
        chunk=await source.read(65536)
        if not chunk:
            destination.write_eof()
            return
        if backend: backend.bytes[direction]+=len(chunk)
        destination.write(chunk)
        await destination.drain()

async def relay(reader,writer,core,out,backend):
    tasks=[asyncio.create_task(copy_stream(reader,out,backend,'tx')),asyncio.create_task(copy_stream(core,writer,backend,'rx'))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)

async def negotiate(reader,writer,ends,backend=None):
    if await reader.readexactly(3)!=b'\x05\x01\x00': return
    writer.write(b'\x05\x00')
    header=await reader.readexactly(4)
    if header[0]!=5 or header[1] not in (1,3) or header[2]!=0: return
    size={1:4,4:16}.get(header[3])
    if header[3]==3 and header[1]==1:
        field=await reader.readexactly(1)
        header+=field
        size=field[0]
    if not size: return
    request=header+await reader.readexactly(size+2)
    with (ROOT/'udp-handoff.lock').open('a') as lock:
        while True:
            try:
                # A switch waiting for existing flows must not starve under load.
                with (ROOT/'handoff-intent.lock').open('a') as intent:
                    fcntl.flock(intent,fcntl.LOCK_SH|fcntl.LOCK_NB)
                    fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                await asyncio.sleep(.005)
        if header[1]==1 and backend:
            core,out=await backend.dial(ends)
        else:
            core,out=await asyncio.open_connection(HOST,19081)
            ends.append(out)
            out.write(b'\x05\x01\x00')
            if await core.readexactly(2)!=b'\x05\x00': return
        out.write(request)
        if header[1]==1:
            # Relay the unmodified SOCKS reply and TCP bytes. Drain short
            # transactions before switching, without pinning a long stream.
            task=asyncio.create_task(relay(reader,writer,core,out,backend))
            try:
                await asyncio.wait([task],timeout=DRAIN_SECONDS)
                return task
            except BaseException:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
                raise
        reply=await core.readexactly(10)
        if reply[:4]!=b'\x05\x00\x00\x01' or reply[4:8] not in (bytes(4),b'\x7f\0\0\1'): return
        writer.write(reply)
        await writer.drain()
        # Leave time for the first local packet to enter the new association.
        await asyncio.sleep(DRAIN_SECONDS)
    return core

async def serve(port=0):
    soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft<4096: resource.setrlimit(resource.RLIMIT_NOFILE,(4096,hard))
    backend=Handoff()
    active=0
    async def accept(reader,writer):
        nonlocal active
        ends=[writer]
        tasks=[]
        active+=1
        try:
            if active>1024: return
            core=await asyncio.wait_for(negotiate(reader,writer,ends,backend),1.9)
            if isinstance(core,asyncio.Task):
                await core
            elif core:
                tasks=[asyncio.create_task(r.read(1)) for r in (reader,core)]
                await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        except (OSError,ValueError,asyncio.IncompleteReadError,asyncio.TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
                if task.done() and not task.cancelled(): task.exception()
            for end in ends: end.close()
            backend.release(writer)
            active-=1
    server=await asyncio.start_server(accept,HOST,port,limit=512,backlog=256)
    server.backend=backend
    return server

async def main():
    if os.getuid()==0 or MARKER.exists(): raise SystemExit(1)
    task=asyncio.current_task()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM,task.cancel)
    server=await serve()
    try:
        print(server.sockets[0].getsockname()[1],flush=True)
        parent=os.getppid()
        while not MARKER.exists():
            if os.getppid()!=parent or parent==1: return
            await asyncio.sleep(.25)
        stamp=MARKER.stat().st_ino
        while MARKER.exists() and MARKER.stat().st_ino==stamp:
            await asyncio.sleep(1)

    finally:
        server.close()
        await server.backend.close()

if __name__=='__main__': asyncio.run(main())
