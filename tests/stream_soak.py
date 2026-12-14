"""Private test clients and tagged destinations. No host configuration changes."""
import sys, asyncio, collections, os, resource, ssl, time
from pathlib import Path
import websockets
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, StreamEnded, ResponseReceived, ConnectionTerminated, StreamReset

HOST='127.0.0.1'
IPS=('192.0.2.42','2001:db8:1::42')
KINDS=('TCP','WSS','H2')
N=int(sys.argv[1])
assert N in (216,500)
SIZE=1024
live={}
half=N//2
opened=collections.Counter()
latency=[]
late=[]
phase_name=''
worst=(0,'')

stats=collections.defaultdict(collections.Counter)
longest=collections.Counter()
gaps=collections.Counter()
fatal=[]

async def read_h2(conn,reader,writer,client):
    body=bytearray()
    success=False
    while True:
        data=await reader.read(65536)
        if not data: raise EOFError
        end=None
        for event in conn.receive_data(data):
            if isinstance(event,(ConnectionTerminated,StreamReset)): raise EOFError
            if isinstance(event,ResponseReceived):
                success=(b':status',b'200') in event.headers
            if isinstance(event,DataReceived):
                conn.acknowledge_received_data(event.flow_controlled_length,event.stream_id)
                body.extend(event.data)
            if isinstance(event,StreamEnded): end=event.stream_id
        writer.write(conn.data_to_send())
        await writer.drain()
        if end is not None:
            assert not client or success
            return end,bytes(body)

def h2_peer(writer,client):
    assert writer.get_extra_info('ssl_object').selected_alpn_protocol()=='h2'
    conn=H2Connection(config=H2Configuration(client_side=client))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    return conn

async def respond(reader,writer,tag,h2):
    try:
        if h2: conn=h2_peer(writer,False)
        while True:
            if h2:
                sid,data=await read_h2(conn,reader,writer,False)
                conn.send_headers(sid,[(b':status',b'200')])
                conn.send_data(sid,tag+data,end_stream=True)
                writer.write(conn.data_to_send())
            else:
                writer.write(tag+await reader.readexactly(SIZE))
            await writer.drain()
    except (OSError,EOFError):
        pass
    finally:
        writer.close()

async def ws_echo(ws,tag):
    try:
        async for message in ws: await ws.send(tag+message)
    except websockets.ConnectionClosed: pass

async def exchange(reader,writer,ws,h2,data):
    if ws is not None:
        await ws.send(data)
        return await ws.recv()
    if h2 is not None:
        sid=h2.get_next_available_stream_id()
        h2.send_headers(sid,[(b':method',b'POST'),(b':scheme',b'https'),
                             (b':authority',b'server.test'),(b':path',b'/echo')])
        h2.send_data(sid,data,end_stream=True)
        writer.write(h2.data_to_send())
        await writer.drain()
        reply_id,body=await read_h2(h2,reader,writer,True)
        assert reply_id==sid
        return body
    writer.write(data)
    await writer.drain()
    return await reader.readexactly(SIZE+1)

async def worker(i,tls):
    kind=i%3
    ip=IPS[(i//3)%2]
    port=18440+kind
    group=KINDS[kind]
    counts=stats[group]
    last=None
    sequence=0
    global worst
    if i>=half: await second.wait()
    await asyncio.sleep((i%half)*.025)
    attempts=0
    while not stopping.is_set():
        reader=writer=ws=h2=first=None
        try:
            if kind==1:
                ws=await websockets.connect('wss://server.test:%d/'%port,host=ip,port=port,
                    ssl=tls[1],server_hostname='server.test',open_timeout=4,close_timeout=.2,ping_interval=None)
            else:
                kw=dict(ssl=tls[2],server_hostname='server.test') if kind==2 else {}
                reader,writer=await asyncio.wait_for(asyncio.open_connection(ip,port,**kw),4)
                if kind==2: h2=h2_peer(writer,True)
            tag=None
            while not stopping.is_set():
                sequence+=1
                packet=i.to_bytes(4,'big')+sequence.to_bytes(4,'big')+os.urandom(SIZE-8)
                sent=time.monotonic()
                reply=await asyncio.wait_for(exchange(reader,writer,ws,h2,packet),4)
                assert reply[1:]==packet and reply[:1] in (b'A',b'B')
                now=time.monotonic()
                if len(phase_name)<5:
                    latency.append(now-sent)
                    if last is not None:
                        late.append(sent-last-.8)
                        worst=max(worst,(now-last,phase_name))
                if first is None:
                    opened[i]+=1
                    attempts=0
                    first=now
                    tag=reply[:1]
                    counts['sessions']+=1
                    if last is not None:
                        counts['reconnected']+=1
                        gaps[group]=max(gaps[group],now-last)
                assert reply[:1]==tag
                if last is not None: gaps[group]=max(gaps[group],now-last)
                live[i]=(tag,now)
                last=now
                longest[group]=max(longest[group],now-first)
                counts['echo']+=1
                await asyncio.sleep(.8)
        except (OSError,EOFError,asyncio.TimeoutError,websockets.ConnectionClosed) as err:
            if not stopping.is_set():
                counts['breaks' if first is not None else 'open_failed']+=1
                counts[type(err).__name__]+=1
        except Exception as err:
            fatal.append((i,type(err).__name__))
            return
        finally:
            live.pop(i,None)
            if writer: writer.close()
            if ws is not None: await ws.close()
        attempts+=1
        await asyncio.sleep(min(2,.15*2**min(4,attempts-1))+i%36*.022)

async def endpoints():
    servers=[]
    for kind in range(3):
        ctx=None
        if kind:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain('server.crt','server.key')
            if kind==2:
                ctx.set_alpn_protocols(['h2'])
        for j,tag in enumerate((b'A',b'B')):
            port=29500+kind*2+j
            if kind==1:
                server=await websockets.serve(lambda ws,t=tag:ws_echo(ws,t),HOST,port,ssl=ctx,ping_interval=None)
            else:
                async def handle(r,w,t=tag,h=kind==2): await respond(r,w,t,h)
                server=await asyncio.start_server(handle,HOST,port,ssl=ctx,backlog=256)
            servers.append(server)
    Path('endpoints-ready').touch()
    while not Path('endpoints-stop').exists():
        await asyncio.sleep(.2)
    for server in servers: server.close()

async def main():
    global phase_name, second, stopping
    second=asyncio.Event()
    stopping=asyncio.Event()
    assert __debug__ and os.getuid()!=0 and os.getenv('GITHUB_ACTIONS')=='true'
    assert os.getenv('GITHUB_REPOSITORY')=='naghuale/GOST2GO'
    assert Path.home()==Path(os.environ['RUNNER_TEMP'])/'gost-lab'
    soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft<2048: resource.setrlimit(resource.RLIMIT_NOFILE,(2048,hard))
    if sys.argv[2]=='server':
        await endpoints()
        return
    tls=[None,ssl.create_default_context(cafile='ca.crt'),ssl.create_default_context(cafile='ca.crt')]
    tls[2].set_alpn_protocols(['h2'])
    tasks=[asyncio.create_task(worker(i,tls)) for i in range(N)]
    path=''
    checkpoint=None
    start=time.monotonic()
    while not Path('streams-stop').exists():
        assert not fatal,fatal[:4]
        assert all(not t.done() for t in tasks)
        now=time.monotonic()
        phase='ABABABB'[:len(path)+1]
        if phase!=path and Path('check-'+phase).exists():
            if phase=='AB': second.set()
            if checkpoint is None: checkpoint=now
            n=half if phase=='A' else N
            def valid(i):
                tag,stamp=live[i]
                expected=b'A' if i<half and len(phase)<=5 else b'B'
                sessions=1+int(i<half and len(phase)>5)+int(len(phase)>6)
                return tag==expected and opened[i]==sessions and stamp>=checkpoint and now-stamp<3
            if len(live)==n and all(valid(i) for i in range(n)):
                path=phase
                phase_name=phase
                checkpoint=None
                print('STREAM verified',path,collections.Counter(tag for tag,_ in live.values()),
                      'elapsed',round(now-start,2),flush=True)
                if len(path)==5:
                    for name,values in [('echo',latency),('wake delay',late)]:
                        values.sort()
                        print('STREAM baseline ms',name,'p50 p95 p99 max',
                              [round(values[int(p*(len(values)-1))]*1000,2) for p in (.5,.95,.99,1)])
                    print('STREAM baseline worst interval',worst,'exchanges',len(latency),flush=True)
                    assert all(not stats[g]['breaks'] and not stats[g]['open_failed'] for g in KINDS)
                if len(path)>=6:
                    print('STREAM cumulative breaks',sum(stats[g]['breaks'] for g in KINDS),flush=True)
                Path('streams-'+path).touch()
        await asyncio.sleep(.1)
    assert len(live)==N
    stopping.set()
    await asyncio.gather(*tasks)

    for group in KINDS:
        print('STREAM report',group,dict(stats[group]),'longest',round(longest[group],2),
              'max echo interval',round(gaps[group],3),flush=True)
    assert not fatal and path=='ABABABB', (fatal[:4],path)
    assert sum(stats[g]['sessions'] for g in KINDS)==2*N+half
    assert sum(stats[g]['breaks'] for g in KINDS)==N+half
    assert all(longest[g]>580 and stats[g]['echo']>10000 for g in KINDS)

asyncio.run(main())
