"""Count only lab IDs. Parse classic pcap in memory, never publish payloads."""
import collections, signal, struct, subprocess, threading

class Trace:
    def __init__(self, iface, expression, marker):
        self.events=collections.defaultdict(list)
        self.tuples={}
        self.times={}
        self.ids=[set(),set()]
        self.echo=[set(),set()]
        self.error=None
        self.marker=marker
        self.proc=subprocess.Popen(['/usr/sbin/tcpdump','-p','-n','-i',iface,'-s','512',
            '-U','-w','-',expression],stdout=subprocess.PIPE)
        self.thread=threading.Thread(target=self.read,daemon=True)
        self.thread.start()

    def read(self):
        try:
            stream=self.proc.stdout
            header=stream.read(24)
            assert header[:4] in (bytes.fromhex('d4c3b2a1'),bytes.fromhex('4d3cb2a1')),header[:4]
            while True:
                rec=stream.read(16)
                if not rec: break
                size=struct.unpack('<IIII',rec)[2]
                assert size<=65535
                packet=stream.read(size)
                if self.marker is None:
                    # Only unique synthetic IDs, no payloads or client addresses retained.
                    pos=packet.find(b'\x04leak\x04test\x03g2g\0')
                    if pos>=12:
                        ident=int.from_bytes(packet[pos-12:pos-10],'big')
                        reply=packet[pos-10]==129
                    else:
                        pos=packet.find(b'G2UDP202')
                        if pos<0: continue
                        ident=int.from_bytes(packet[pos+8:pos+10],'big')
                        reply=packet[pos+10:pos+11] in (b'A',b'B')
                    # Track only synthetic IDs. Compare the reverse four-tuple
                    # on the TUN, without publishing addresses or raw packets.
                    if header[20:24]==bytes(4) and len(packet)>=32:
                        ip=packet[4:]
                        version=ip[0]>>4
                        if version in (4,6):
                            start,width,off=(12,4,4*(ip[0]&15)) if version==4 else (8,16,40)
                            src=(ip[start:start+width],ip[off:off+2])
                            dst=(ip[start+width:start+2*width],ip[off+2:off+4])
                            self.tuples[ident,reply]=(dst,src) if reply else (src,dst)
                    sec,frac=struct.unpack('<II',rec[:8])
                    divisor=1e9 if header[:4]==bytes.fromhex('4d3cb2a1') else 1e6
                    self.times.setdefault((ident,reply),sec+frac/divisor)
                    events=self.events[ident]
                    if len(events)<8: events.append('R' if reply else 'Q')
                    elif len(events)==8: events.append('+')
                    continue
                if len(packet)>44 and header[20:24]==bytes(4):
                    ip=packet[4:]
                    v=ip[0]>>4
                    if v in (4,6):
                        start,width,off=(12,4,20) if v==4 else (8,16,40)
                        src=ip[start:start+width]
                        dst=ip[start+width:start+2*width]
                        body=ip[off+8:]
                        if len(body)>=12:
                            echo=body[:3] in (b'G2U',b'G2R')
                            reverse=body[:3]==b'G2R' if echo else body[2]==129
                            ident=int.from_bytes(body[3:5] if echo else body[:2],'big')
                            endpoints=((src,ip[off:off+2]),(dst,ip[off+2:off+4]))
                            self.tuples[ident,reverse]=endpoints[::-1] if reverse else endpoints
                if packet[-131:-128] in (b'G2U',b'G2R'):
                    self.echo[packet[-129]==ord('R')].add(int.from_bytes(packet[-128:-126],'big'))
                    continue
                if packet[-101:-98] in (b'G2U',b'G2R'):
                    self.echo[packet[-99]==ord('R')].add(int.from_bytes(packet[-98:-96],'big'))
                    continue
                pos=packet.rfind(self.marker)
                if pos<12: continue
                q=packet[pos-12:pos]
                if q[2:4] in (b'\x01\0',b'\x81\x80'):
                    self.ids[q[2]>>7].add(int.from_bytes(q[:2],'big'))
        except Exception as e:
            self.error=e

    def stop(self):
        self.proc.send_signal(signal.SIGINT)
        self.thread.join(5)
        assert not self.thread.is_alive()
        if self.error: raise self.error
        assert self.proc.wait(timeout=3)==0
