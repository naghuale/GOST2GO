"""Count only lab IDs. Parse classic pcap in memory, never publish payloads."""
import signal, struct, subprocess, threading

class Trace:
    def __init__(self, iface, expression, marker):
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
