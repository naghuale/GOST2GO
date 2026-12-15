"""GitHub macOS only. All clients and both ends of the SOCKS relay are on lo0."""
import asyncio, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import first_request as ask

async def run():
    hits=[]
    async def upstream(r,w):
        try:
            assert await r.readexactly(3)==bytes([5,1,0])
            w.write(bytes([5,0]))
            assert await r.readexactly(4)==bytes([5,1,0,3])
            assert await r.readexactly((await r.readexactly(1))[0])==b'fixture.test'
            assert await r.readexactly(2)==bytes([1,187])
            hits.append('connect')
            w.write(bytes([5,0,0,1])+bytes(6))
            data=await r.readuntil(b'\r\n\r\n')
            assert data.startswith(b'GET /check ')
            hits.append('http')
            w.write(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPASS')
            await w.drain()
        finally:
            w.close()

    events=asyncio.Queue()
    relay=await asyncio.start_server(upstream,ask.HOST,0)
    gate=ask.Gate(lambda msg:events.put_nowait(msg) if msg['event']=='ask' else None,
                  relay.sockets[0].getsockname()[1],lambda:os.getpid())
    listener=await asyncio.start_server(gate.handle,ask.HOST,0)
    proxy='127.0.0.1:'+str(listener.sockets[0].getsockname()[1])
    async with relay,listener:
        for mode,expected in [('exact','allow'),('deny','deny'),('host','allow'),
                              ('silent','allow'),('silent-deny','deny'),('silent-temp','deny'),('mismatch','ask'),('legacy','ask'),('changed','ask'),('timeout','ask')]:
            hits.clear()
            ask.TIMEOUT=3 if mode=='timeout' else 25
            client=await asyncio.create_subprocess_exec('/bin/zsh','-f','-c',
                '/usr/bin/curl -q -fs --max-time 12 --noproxy "" --socks5-hostname "$1" http://fixture.test:443/check; statuscode=$?; exit $statuscode',
                'client',proxy,stdout=asyncio.subprocess.PIPE,env={'PATH':'/usr/bin:/bin'})
            event=await asyncio.wait_for(events.get(),6)
            assert event['path']=='/usr/bin/curl' and event['host']=='fixture.test' and event['port']==443
            check=await asyncio.create_subprocess_exec(sys.argv[1],str(event['pid']),event['path'],event['host'],
                str(event['port']),str(client.pid),mode,stdout=asyncio.subprocess.PIPE)
            verdict=(await check.communicate())[0].decode().strip()
            assert check.returncode==0 and verdict==expected,(mode,verdict)
            assert not hits
            if mode!='timeout':
                gate.answer({'id':event['id'],'allow':verdict=='allow'})
            data=(await asyncio.wait_for(client.communicate(),13))[0]
            if expected=='allow':
                assert client.returncode==0 and data==b'PASS' and hits==['connect','http']
            else:
                assert client.returncode!=0 and not data and not hits
            assert not gate.waiting and not gate.pending
            print(mode,verdict,'HTTP',hits.count('http'),flush=True)

asyncio.run(run())
