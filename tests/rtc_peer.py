"""One real, unordered WebRTC data channel. Independent control and cold-start processes."""
import asyncio, os, sys, time
from unittest.mock import patch
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription

clock=time.monotonic
local='127.0.0.1'
peer_ip='192.0.2.42'

def signal(desc,host,port):
    lines=[]
    for line in desc.sdp.splitlines():
        if line.startswith('a=candidate:'):
            fields=line.split()
            fields[4:6]=[host,str(port)]
            line=' '.join(fields)
        lines.append(line)
    assert sum(x.startswith('a=candidate:') for x in lines)==1
    return RTCSessionDescription('\r\n'.join(lines)+'\r\n',desc.type)

async def main():
    assert os.getuid()!=0 and os.uname().machine=='arm64'
    mode=sys.argv[1]
    assert mode in ('control','cold','restored') and len(sys.argv)==4
    loop=asyncio.get_running_loop()
    client,server=[RTCPeerConnection(RTCConfiguration(iceServers=[])) for _ in range(2)]
    dc=client.createDataChannel('privacy',ordered=False,maxRetransmits=0)
    opened=asyncio.Event()
    dc.on('open',opened.set)
    channels=[]
    @server.on('datachannel')
    def incoming(ch):
        channels.append(ch)
        ch.on('message',ch.send)

    sent,received={},{}
    @dc.on('message')
    def got(data):
        received.setdefault(int(data),clock())

    # Pin a single ICE socket on each side. Neither peer learns a direct candidate.
    with patch('aioice.ice.get_host_addresses',return_value=[local]):
        await client.setLocalDescription(await client.createOffer())
    bridge, _=await loop.create_datagram_endpoint(Return,local_addr=(local,0))
    relay_port=bridge.get_extra_info('sockname')[1]
    await server.setRemoteDescription(signal(client.localDescription,local,relay_port))
    with patch('aioice.ice.get_host_addresses',return_value=[local]):
        await server.setLocalDescription(await server.createAnswer())
    dest=server.sctp.transport.transport.iceGatherer.getLocalCandidates()[0]
    assert dest.ip==local
    exits=[]
    for port in sys.argv[2:]:
        transport,handler=await loop.create_datagram_endpoint(lambda:Exit(bridge,dest.port),local_addr=(local,int(port)))
        exits.append(handler)
    # A stable loopback candidate on each side, joined only through the TUN.
    source=client.sctp.transport.transport.iceGatherer.getLocalCandidates()[0]
    assert source.ip==local
    front,tx=await loop.create_datagram_endpoint(Front,local_addr=(local,0))
    uplink,rx=await loop.create_datagram_endpoint(Uplink,local_addr=('0.0.0.0',0))
    tx.client=(local,source.port)
    tx.uplink=uplink
    tx.target=(local,int(sys.argv[2])) if mode=='control' else (peer_ip,3478)
    rx.front=front
    rx.client=tx.client
    rx.checked=asyncio.Event()
    for _ in range(10):
        uplink.sendto(b'rtc-control',tx.target)
        await asyncio.sleep(.15)
        if rx.checked.is_set(): break
    print('CONTROL',rx.checked.is_set(),[e.count for e in exits],file=sys.stderr)
    started=clock()
    await client.setRemoteDescription(signal(server.localDescription,local,front.get_extra_info('sockname')[1]))
    try:
        await asyncio.wait_for(opened.wait(),15)
    finally:
        print('ICE/DTLS',[(p.iceConnectionState,p.sctp.transport.state) for p in (client,server)],
              'tx/exits/return/rx',tx.count,[e.count for e in exits],Return.count,rx.count,file=sys.stderr)
    assert rx.checked.is_set()
    dc.send('-1')
    for _ in range(60):
        await asyncio.sleep(.035)
        if -1 in received: break
    assert -1 in received
    expected=1 if mode=='restored' else 0
    assert exits[expected].count and not exits[1-expected].count
    assert len(channels)==1 and all(p.sctp.transport.state=='connected' for p in (client,server))
    print('PASS handshake',mode,'through exit',expected,'first echo ms',
          round(1000*(received[-1]-started)),file=sys.stderr)
    if mode!='cold':
        await client.close()
        await server.close()
        return
    received.clear()
    print('OPEN')
    phase='baseline'
    start=clock()
    marks=[(phase,start)]
    async def stream():
        i=0
        while True:
            if dc.readyState=='open':
                sent[i]=(phase,clock())
                dc.send(str(i))
                i+=1
            await asyncio.sleep(.025)
    task=asyncio.create_task(stream())
    while True:
        line=(await loop.run_in_executor(None,sys.stdin.readline)).strip()
        if not line or line=='end': break
        phase=line
        if phase=='smart':
            assert exits[0].count and not exits[1].count
        else:
            assert exits[1].count
        marks.append((phase,clock()))
        print('MARK',phase)
        print('EXIT_COUNTS',phase,[e.count for e in exits],file=sys.stderr)
    task.cancel()
    await asyncio.sleep(2)
    print('CHANNEL opens',len(channels),'state',dc.readyState,'exit_packets',[e.count for e in exits])
    for name,begin in marks:
        ids=[i for i in sent if sent[i][0]==name]
        replies=sorted(received[i] for i in ids if i in received)
        prior=max((t for t in received.values() if t<begin),default=begin)
        gaps=[b-a for a,b in zip([prior]+replies,replies)]
        rtt=sorted(received[i]-sent[i][1] for i in ids if i in received)
        print('RESULT',name,'sent',len(ids),'echo',len(replies),'loss',len(ids)-len(replies),
              'max_gap_ms',round(1000*max(gaps)) if gaps else 'no_echo',
              'p95_rtt_ms',round(1000*rtt[int(.95*(len(rtt)-1))]) if rtt else 'no_echo',
              'last_seq',max((i for i in ids if i in received),default=-1))
    print('CONTINUITY',len(channels)==1 and dc.readyState=='open' and all(e.count for e in exits)
          and all(any(i in received and label==name for i,(label,_) in sent.items()) for name,_ in marks))
    await client.close()
    await server.close()

class Front(asyncio.DatagramProtocol):
    count=0
    def datagram_received(self,data,addr):
        if addr==self.client and self.target is not None:
            self.count+=1
            self.uplink.sendto(data,self.target)

class Uplink(asyncio.DatagramProtocol):
    count=0
    def datagram_received(self,data,addr):
        if data==b'rtc-control':
            self.checked.set()
            return
        self.count+=1
        self.front.sendto(data,self.client)

class Return(asyncio.DatagramProtocol):
    count=0
    path=None
    def datagram_received(self,data,addr):
        if Return.path and addr==Return.path[2]:
            Return.count+=1
            transport,peer,_=Return.path
            transport.sendto(data,peer)

class Exit(asyncio.DatagramProtocol):
    def __init__(self,bridge,port):
        self.bridge,self.dest,self.count=bridge,(local,port),0
    def connection_made(self,transport): self.transport=transport
    def datagram_received(self,data,addr):
        if data==b'privacy-sentinel': return
        if data==b'rtc-control':
            self.transport.sendto(data,addr)
            return
        self.count+=1
        Return.path=self.transport,addr,self.dest
        self.bridge.sendto(data,self.dest)

if __name__=='__main__': asyncio.run(main())
