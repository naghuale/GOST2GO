"""Opt-in loopback SOCKS5 CONNECT gate. Full TUN also supports gated datagrams."""
import asyncio, ipaddress, json, os, re, secrets, subprocess, sys
from pathlib import Path
if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import engine, proxycheck, socket_stats, transparent_ask, ask_datagram

HOST='127.0.0.1'
PORT=19082
UPSTREAM=19081
TIMEOUT=25
DENIED=bytes([5,2,0,1])+bytes(6)

def owner(listener,port):
    data=subprocess.check_output(['/usr/sbin/lsof','-nP','-a','-u',str(os.getuid()),
         f'-iTCP:{listener}','-sTCP:ESTABLISHED','-Fpn'],stderr=subprocess.DEVNULL,text=True,timeout=2)
    pid=socket_stats.client_pids(data,listener,os.getpid()).get(str(port))
    if not pid:
        raise ValueError()
    path=engine.identity(pid)
    if not path.startswith('/') or not path.isprintable() or Path(path).name in ('xray','xray-mtls','sing-box'):
        raise ValueError()
    return pid,path

def matching_processes(data,path,ip,port):
    matches=set()
    pid=None
    for line in data.splitlines():
        if line.startswith('p'):
            pid=int(line[1:]) if line[1:].isdigit() else None
        elif pid and line.startswith('n') and '->' in line:
            host,_,number=line.split('->',1)[1].rpartition(':')
            if number!=str(port): continue
            try:
                if ipaddress.ip_address(host.strip('[]'))!=ip: continue
            except ValueError:
                continue
            if engine.identity(pid)==path: matches.add(pid)
    return matches

def tun_owner(path,host,port,net="TCP"):
    # CONNECT has no source port. A collision must never select an arbitrary PID.
    try:
        ip=ipaddress.ip_address(host)
        data=subprocess.check_output(['/usr/sbin/lsof','-nP','-a','-u',str(os.getuid()),
            *( [f'-iTCP:{port}','-sTCP:ESTABLISHED,SYN_SENT'] if net=='TCP' else [f'-iUDP:{port}'] ),'-Fpn'],stderr=subprocess.DEVNULL,
            text=True,timeout=2)
        candidates=matching_processes(data,path,ip,port)
        if len(candidates)==1: return candidates.pop()
    except (ValueError,OSError,subprocess.SubprocessError):
        pass
    return 0

def normalize(raw):
    name=raw.decode('ascii').lower().removesuffix('.')
    if len(name)>253 or not all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
                                for part in name.split('.')):
        raise ValueError()
    return name

async def request(reader,writer):
    version,count=await reader.readexactly(2)
    if version!=5 or not count or 0 not in await reader.readexactly(count):
        raise ValueError()
    writer.write(bytes([5,0]))
    version,cmd,res,kind=await reader.readexactly(4)
    if (version,cmd,res)!=(5,1,0):
        raise ValueError()
    if kind==3:
        name=normalize(await reader.readexactly((await reader.readexactly(1))[0]))
        addr=bytes([len(name)])+name.encode()
    elif kind in (1,4):
        addr=await reader.readexactly(4 if kind==1 else 16)
        name=str(ipaddress.ip_address(addr))
    else:
        raise ValueError()
    raw=await reader.readexactly(2)
    port=int.from_bytes(raw,'big')
    if not port or port in (PORT,UPSTREAM) and name in ('localhost','127.0.0.1','::1'):
        raise ValueError()
    return name,port,bytes([5,1,0,kind])+addr+raw

async def pump(reader,writer,totals=None,key=None):
    while True:
        chunk=await reader.read(65536)
        if not chunk:
            if writer.can_write_eof():
                writer.write_eof()
            else:
                writer.close()
            return
        writer.write(chunk)
        if totals is not None: totals[key]+=len(chunk)
        if writer.transport.get_write_buffer_size() or writer.is_closing():
            await writer.drain()

class Gate:
    def __init__(self,emit,upstream=UPSTREAM,verify=None):
        self.emit=emit
        self.upstream=upstream
        self.verify=verify or (lambda:proxycheck.managed_pid('xray',UPSTREAM))
        self.waiting={}
        self.clients=set()
        self.pending={}
        self.auth={}
        self.datagrams={}
        self.handlers=set()
        self.online=True

    def answer(self,msg):
        item=self.waiting.get(msg.get('id'))
        if item and not item.done():
            item.set_result(msg.get('allow') is True)

    async def decide(self,key,pid):
        token=secrets.token_hex(16)
        result=asyncio.get_running_loop().create_future()
        self.waiting[token]=result
        path,host,port,_,network,*_=key
        try:
            self.emit(dict(event='ask',id=token,network=network,path=path,pid=pid,host=host,port=port))
            return await asyncio.wait_for(result,TIMEOUT)
        finally:
            self.waiting.pop(token,None)
            self.pending.pop(key,None)
            self.emit(dict(event='closed',id=token))

    async def handle(self,reader,writer,transparent=False):
        if not self.online or len(self.clients)>=(640 if transparent else 64):
            writer.close()
            return
        self.clients.add(writer)
        self.handlers.add(asyncio.current_task())
        network="TCP"
        upstream=None
        lease=None
        streams=[]
        started=False
        try:
            loop=asyncio.get_running_loop()
            if transparent:
                first=await asyncio.wait_for(reader.readexactly(1),5)
                if first==b'C':
                    path,host,port,packet=await asyncio.wait_for(transparent_ask.connect(reader,self.auth,normalize,first),5)
                else:
                    network='UDP'
                    path,network,host,port,dest,data=await asyncio.wait_for(
                        ask_datagram.handshake(reader,first,self.datagrams,normalize),5)
                if hasattr(self,'watching'): await asyncio.wait_for(self.watching.wait(),3)
                if not await asyncio.wait_for(self.admission.authorize(path,host,port,network),TIMEOUT):
                    return
            else:
                host,port,packet=await asyncio.wait_for(request(reader,writer),5)
                listener=writer.get_extra_info('sockname')[1]
                peer=writer.get_extra_info('peername')[1]
                pid,path=await loop.run_in_executor(None,owner,listener,peer)
                key=path,host,port,pid,network,None
                if key not in self.pending:
                    if len(self.pending)>=12:
                        self.emit(dict(event='blocked',path=path,host=host,port=port,pid=pid,network=network,id=secrets.token_hex(16)))
                        return
                    self.pending[key]=asyncio.create_task(self.decide(key,pid))
                if not await asyncio.shield(self.pending[key]): return
                if await loop.run_in_executor(None,owner,listener,peer)!=(pid,path): return
            if reader.at_eof() or not self.online: return
            if network!='TCP':
                await ask_datagram.relay(self,reader,writer,dest,data,normalize,network=='QUIC')
                return
            route=getattr(self,'route',None)
            if route:
                if not self.watching.is_set(): return
                remote,upstream=await route.stream()
                lease=route
            else:
                expected=await loop.run_in_executor(None,self.verify)
                if not expected:
                    return
                remote,upstream=await asyncio.wait_for(asyncio.open_connection(HOST,self.upstream),3)
                upstream.write(bytes([5,1,0]))
                if await asyncio.wait_for(remote.readexactly(2),3)!=bytes([5,0]):
                    return
                if await loop.run_in_executor(None,self.verify)!=expected:
                    return
            upstream.write(packet)
            if transparent:
                await asyncio.wait_for(transparent_ask.accepted(remote),8)
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            started=True
            totals=self.totals if lease else None
            streams=[asyncio.create_task(pump(reader,upstream,totals,'tx')),
                     asyncio.create_task(pump(remote,writer,totals,'rx'))]
            await asyncio.gather(*streams)
        except Exception:
            pass
        finally:
            for task in streams:
                task.cancel()
            if upstream:
                upstream.close()
            if lease: lease.release()
            if network=="TCP" and not started and not writer.is_closing():
                writer.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n' if transparent else DENIED)
            writer.close()
            self.clients.discard(writer)
            self.handlers.discard(asyncio.current_task())

async def main(restart=None):
    def emit(msg):
        try: print(json.dumps(msg),flush=True)
        except BrokenPipeError: pass
    reader=asyncio.StreamReader(limit=1024*1024)
    await asyncio.get_running_loop().connect_read_pipe(lambda:asyncio.StreamReaderProtocol(reader),sys.stdin)
    gate=Gate(emit)
    if '--transparent' in sys.argv:
        import ask_watch, resource
        if '--handler' in sys.argv:
            return await ask_watch.handler(reader,gate,tun_owner)
        soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft<4096 and (hard==resource.RLIM_INFINITY or hard>=4096):
            resource.setrlimit(resource.RLIMIT_NOFILE,(4096,hard))
        context,pin=await asyncio.to_thread(transparent_ask.identity)
        server=await asyncio.start_server(lambda r,w:gate.handle(r,w,True),HOST,0,
                                         ssl=context,ssl_handshake_timeout=4,limit=16384,backlog=128)
        async with server:
            try:
                if '--guarded' in sys.argv:
                    import ask_recovery
                    await ask_recovery.supervise(reader,gate,restart,server,pin)
                else: await ask_watch.run(reader,gate,restart,server,pin)
            finally: await ask_watch.close_flows(gate)
        return
    server=await asyncio.start_server(gate.handle,HOST,PORT)
    emit(dict(event='ready'))
    async with server:
        while line:=await reader.readline():
            msg=json.loads(line)
            if msg.get('stop'): break
            gate.answer(msg)
        gate.online=False
        tasks=list(gate.handlers)+list(gate.pending.values())
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)

if __name__=='__main__':
    app=Path(__file__).resolve().parents[1]/'MacOS'/'GOST2GO'
    restart=None
    if '--transparent' in sys.argv and os.getuid()!=0 and engine.identity(os.getppid())==str(app):
        restart=[str(app),'--resume-ask']
    asyncio.run(main(restart))
