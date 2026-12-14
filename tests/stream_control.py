"""Orchestrate the disposable stream test, never select a process by name."""
import json, select, concurrent.futures, os, socket, subprocess, time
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
        self.client=self.endpoints=None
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
        cmd=[self.python,'-IBu',Path(__file__).with_name('stream_soak.py'),str(n)]
        self.endpoints=subprocess.Popen(cmd+['server'])
        deadline=time.monotonic()+8
        while not Path('endpoints-ready').exists():
            assert self.endpoints.poll() is None and time.monotonic()<deadline
            time.sleep(.05)
        self.client=subprocess.Popen(cmd+['client'])

    def phase(self,tag):
        self.path+=tag.decode()
        Path('check-'+self.path).touch()
        deadline=time.monotonic()+45
        while not Path('streams-'+self.path).exists():
            assert self.client.poll() is None and time.monotonic()<deadline,self.path
            time.sleep(.2)
        verify(tag)

    def failure(self,gate,primary,watcher):
        from engine import ROOT
        stats=json.loads((ROOT/'handoff-stats.json').read_bytes())
        print('STREAM relay worst scheduler delay ms',round(stats['maxLate']*1000,2),flush=True)
        start=time.monotonic()
        primary.kill()
        assert primary.wait(timeout=4)==-9
        print('STREAM active server A down',flush=True)
        assert watcher.wait(timeout=95)==0
        print('STREAM native failover seconds',round(time.monotonic()-start,3),flush=True)
        self.phase(b'B')
        print('STREAM server recovery seconds',round(time.monotonic()-start,3),flush=True)
        start=time.monotonic()
        gate.stdin.write(b'crash\n')
        gate.stdin.flush()
        assert select.select([gate.stdout],[],[],8)[0]
        msg=gate.stdout.readline().split()
        assert msg[0]==b'recovered'
        print('STREAM relay SIGKILL restart seconds',float(msg[1]),flush=True)
        self.phase(b'B')
        print('STREAM relay recovery seconds',round(time.monotonic()-start,3),flush=True)

    def finish(self):
        Path('streams-stop').touch()
        assert self.client.wait(timeout=16)==0
        Path("endpoints-stop").touch()
        assert self.endpoints.wait(timeout=5)==0
        assert self.path=='ABABABB'
        assert all(self.uploads[tag]==8 and self.stun[tag]>=80 for tag in (b'A',b'B'))

    def close(self):
        for proc in (self.client,self.endpoints):
            if proc and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        for server in self.servers+self.auxiliary:
            server.shutdown()
            server.server_close()
