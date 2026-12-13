"""One real QUIC connection and one bidirectional stream per test IP, no redial."""
import asyncio, os, time
from pathlib import Path
from aioquic.asyncio import connect, serve
from aioquic.quic.configuration import QuicConfiguration

HOST='127.0.0.1'
IPS=('192.0.2.42','2001:db8:1::42')
ALPN=['g2g-soak']
stop=Path('quic-stop')
streams=[]

class Leg(asyncio.DatagramProtocol):
    """Fixed loopback paths make each server-visible port identify one exit."""
    def __init__(self,tag,server):
        self.tag,self.server=tag,server
        self.client=None
        self.rx=self.tx=0
    def connection_made(self,transport):
        self.transport=transport
    def datagram_received(self,data,peer):
        if peer==self.server:
            if self.client:
                self.transport.sendto(data,self.client)
                self.rx+=1
        elif peer[0]==HOST:
            self.client=peer
            self.transport.sendto(data,self.server)
            self.tx+=1

async def echo(reader,writer):
    try:
        while True:
            data=await reader.readexactly(1024)
            writer.write(data)
            await writer.drain()
    except asyncio.IncompleteReadError:
        writer.close()

def accepted(reader,writer):
    streams.append(asyncio.create_task(echo(reader,writer)))

async def exercise(ip,legs):
    cfg=QuicConfiguration(is_client=True,alpn_protocols=ALPN,server_name='server.test',idle_timeout=20)
    cfg.load_verify_locations('ca.crt')
    async with connect(ip,8443,configuration=cfg) as client:
        reader,writer=await client.create_stream()
        started=time.monotonic()
        count=0
        longest=0
        path=''
        while not stop.exists():
            packet=count.to_bytes(8,'big')+os.urandom(1016)
            before=[leg.rx for leg in legs]
            sent=time.monotonic()
            writer.write(packet)
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(len(packet)),12)==packet
            longest=max(longest,time.monotonic()-sent)
            count+=1
            changed=[leg.tag for leg,n in zip(legs,before) if leg.rx>n]
            if len(changed)==1 and not path.endswith(changed[0]):
                path+=changed[0]
                print('QUIC path',ip,path,count,flush=True)
            await asyncio.sleep(.2)
        elapsed=time.monotonic()-started
        print('QUIC result',ip,path,count,'seconds',round(elapsed,2),'max echo ms',round(1000*longest,1),flush=True)
        writer.close()
        assert path=='ABABA' and elapsed>=590 and count>1500

async def main():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getuid()!=0 and __debug__
    assert Path.home()==Path(os.environ['RUNNER_TEMP'])/'gost-lab'
    cfg=QuicConfiguration(is_client=False,alpn_protocols=ALPN,idle_timeout=20)
    cfg.load_cert_chain('server.crt','server.key')
    server=await serve(HOST,29440,configuration=cfg,stream_handler=accepted)
    pairs=[]
    for i in range(2):
        legs=[]
        for j,tag in enumerate('AB'):
            leg=Leg(tag,(HOST,29440))
            await asyncio.get_running_loop().create_datagram_endpoint(lambda:leg,local_addr=(HOST,29441+2*i+j))
            legs.append(leg)
        pairs.append(legs)
    try:
        Path('quic-ready').touch()
        while not (Path.home()/'pair-marker').exists(): await asyncio.sleep(.05)
        await asyncio.gather(*(exercise(ip,legs) for ip,legs in zip(IPS,pairs)))
        assert len(streams)==2
        print('PASS QUIC two streams without reconnect')
    finally:
        server.close()
        for legs in pairs:
            for leg in legs: leg.transport.close()

asyncio.run(main())
