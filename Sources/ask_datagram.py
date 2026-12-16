"""One destination per authenticated Trojan UDP stream. SOCKS5 only upstream."""
import asyncio, hashlib, ipaddress, secrets, socket

def password(path,token,network):
    return hashlib.sha256((token+':'+network+':'+path).encode()).hexdigest()

def credentials(paths,token):
    return {hashlib.sha224(password(p,token,n).encode()).hexdigest().encode():(p,n)
            for p in paths for n in ('UDP','QUIC')}

async def address(r,normalize):
    kind=await r.readexactly(1)
    if kind==b'\x03':
        host=normalize(await r.readexactly((await r.readexactly(1))[0]))
        addr=bytes([len(host)])+host.encode()
    elif kind in (b'\x01',b'\x04'):
        addr=await r.readexactly(4 if kind==b'\x01' else 16)
        host=str(ipaddress.ip_address(addr))
    else:
        raise ValueError()
    raw=await r.readexactly(2)
    if raw==b'\0\0': raise ValueError()
    return host,int.from_bytes(raw,'big'),kind+addr+raw

async def frame(r,dest,normalize):
    # Destination was normalized in handshake. Require the exact wire address.
    if dest[0]==3:
        if (await address(r,normalize))[2]!=dest: raise ValueError()
        size=int.from_bytes(await r.readexactly(2),'big')
    else:
        header=await r.readexactly(len(dest)+2)
        if header[:-2]!=dest: raise ValueError()
        size=int.from_bytes(header[-2:],'big')
    if size+len(dest)+3>65507 or await r.readexactly(2)!=b'\r\n': raise ValueError()
    return await r.readexactly(size)

async def handshake(r,first,auth,normalize):
    key=first+await r.readexactly(55)
    owner=next((v for k,v in auth.items() if secrets.compare_digest(k,key)),None)
    if not owner or await r.readexactly(3)!=b'\r\n\x03': raise ValueError()
    host,port,dest=await address(r,normalize)
    if await r.readexactly(2)!=b'\r\n': raise ValueError()
    data=await frame(r,dest,normalize)
    return (*owner,host,port,dest,data)

async def associate(remote,control,normalize,authenticated=False):
    if not authenticated:
        control.write(b'\x05\x01\x00')
        if await remote.readexactly(2)!=b'\x05\x00': raise ValueError()
    control.write(b'\x05\x03\x00\x01'+bytes(6))
    if await remote.readexactly(3)!=b'\x05\x00\x00': raise ValueError()
    ip,port,_=await address(remote,normalize)
    if ip not in ('127.0.0.1','0.0.0.0'): raise ValueError()
    return ('127.0.0.1',port)

async def relay(gate,r,w,dest,data,normalize,quic=False):
    # Keep one frame read alive across SOCKS restarts. Never replay a sent datagram.
    session=getattr(gate,'session',None) if quic else None
    loop=asyncio.get_running_loop()
    pending=None
    prefix=bytes(3)+dest
    try:
        while True:
            if session:
                await asyncio.wait_for(gate.watching.wait(),5)
                changed=session.changed
            route=getattr(gate,'route',None) if session else None
            if route:
                remote,control=await route.stream()
            else:
                expected=await asyncio.to_thread(gate.verify)
                if not expected or (session and expected!=session.pid): raise ValueError()
                remote,control=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',gate.upstream),3)
            tasks=[]
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            try:
                peer=await asyncio.wait_for(associate(remote,control,normalize,bool(route)),3)
                if not route and await asyncio.to_thread(gate.verify)!=expected: raise ValueError()
                sock.setblocking(False)
                sock.connect(peer)
                async def send():
                    nonlocal pending,data
                    while True:
                        if data is None:
                            if pending is None:
                                pending=asyncio.create_task(frame(r,dest,normalize))
                            data=await asyncio.wait_for(asyncio.shield(pending),90)
                            pending=None
                        payload,data=data,None
                        await loop.sock_sendall(sock,prefix+payload)
                async def receive():
                    while True:
                        raw=await loop.sock_recv(sock,65535)
                        if not raw.startswith(prefix): continue
                        payload=raw[len(prefix):]
                        w.write(dest+len(payload).to_bytes(2,'big')+b'\r\n'+payload)
                        await w.drain()
                tasks=[asyncio.create_task(c) for c in (send(),receive(),remote.read(1))]
                if route: tasks.append(asyncio.create_task(changed.wait()))
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                if not session or w.is_closing() or r.at_eof(): return
                if tasks[0] in done and not isinstance(tasks[0].exception(),OSError): return
            finally:
                for task in tasks: task.cancel()
                sock.close()
                control.close()
                if route: route.release()
                await asyncio.gather(*tasks,return_exceptions=True)
            await asyncio.wait_for(changed.wait(),12)
    finally:
        if pending:
            pending.cancel()
            await asyncio.gather(pending,return_exceptions=True)
