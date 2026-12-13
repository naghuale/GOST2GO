"""Orchestrate the disposable stream test, never select a process by name."""
import json, select, concurrent.futures, fcntl, os, socket, subprocess, time
from pathlib import Path
from lab_load import Load, targets

def probe(ip,dns):
    family=socket.AF_INET6 if ':' in ip else socket.AF_INET
    with socket.socket(family,socket.SOCK_DGRAM if dns else socket.SOCK_STREAM) as s:
        s.settimeout(.75)
        try:
            s.connect((ip,53 if dns else 18440))
            if dns:
                token=os.urandom(2)
                query=token+bytes.fromhex('01000001000000000000')+b'\x04leak\x04test\0\0'+bytes([28 if ':' in ip else 1])+b'\0\1'
                s.send(query)
                reply=s.recv(512)
                assert reply[:2]==token and reply[12:len(query)]==query[12:]
                return reply[-1:]
            packet=os.urandom(1024)
            s.sendall(packet)
            data=s.makefile('rb').read(1025)
            if not data: return None
            assert data[1:]==packet
            return data[:1]
        except OSError:
            return None

def verify(tag):
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results=list(pool.map(lambda p:probe(*p),[(ip,dns) for ip in targets for dns in (False,True)]))
    print('STREAM probes TCP DNS v4 v6',results,flush=True)
    assert results==[tag]*4

class StreamLoad(Load):
    def __init__(self,python):
        super().__init__()
        self.python=python
        self.client=None
        self.path=''

    def rules(self,port):
        j=len(self.servers)
        rules=super().rules(port)
        return [dict(ip_cidr=[targets[0]+'/32',targets[1]+'/128'],network='tcp',port=18440+k,
                     action='route',outbound='echo',override_address='127.0.0.1',
                     override_port=29500+2*k+j) for k in range(3)]+rules

    def start(self):
        self.publish_ports()
        event=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
        n=500 if event['inputs'].get('fallback')=='true' else 216
        print('STREAM cohort',n,flush=True)
        self.client=subprocess.Popen([self.python,'-IBu',Path(__file__).with_name('stream_soak.py'),str(n)])

    def phase(self,tag):
        self.path+=tag.decode()
        Path('check-'+self.path).touch()
        deadline=time.monotonic()+45
        while not Path('streams-'+self.path).exists():
            assert self.client.poll() is None and time.monotonic()<deadline,self.path
            time.sleep(.2)
        verify(tag)

    def crash(self,gate,root,watcher):
        # The exclusive handoff lock is held only inside an actual guarded switch.
        deadline=time.monotonic()+200
        with (root/'udp-handoff.lock').open('a') as lock:
            while time.monotonic()<deadline:
                assert watcher.poll() is None and gate.poll() is None and self.client.poll() is None
                try: fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
                except BlockingIOError:
                    gate.stdin.write(b'crash\n')
                    gate.stdin.flush()
                    assert select.select([gate.stdout],[],[],4)[0]
                    assert gate.stdout.readline()==b'recovered\n'
                    print('STREAM SIGKILL controller, automatic restart',flush=True)
                    break
                fcntl.flock(lock,fcntl.LOCK_UN)
                time.sleep(.01)
            else: raise AssertionError('no handoff observed')

    def finish(self):
        Path('streams-stop').touch()
        assert self.client.wait(timeout=16)==0
        assert self.path=='ABABA'
        assert all(self.uploads[tag]==4 and self.stun[tag]>=40 for tag in (b'A',b'B'))

    def close(self):
        if self.client and self.client.poll() is None:
            self.client.terminate()
            self.client.wait(timeout=5)
        for server in self.servers+self.auxiliary:
            server.shutdown()
            server.server_close()
