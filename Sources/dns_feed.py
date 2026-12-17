"""Unprivileged reader for the private sing-box pipe. Keep only DNS summaries in RAM."""
import ctypes,collections,ipaddress,json,os,re,socket,stat,sys,threading,time
from pathlib import Path

def endpoint():
    return Path('/private/tmp')/('gost2go-dns-'+str(os.getuid()))/'events'

def snapshot(clear=False):
    path=endpoint()
    st=path.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
        raise PermissionError()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(1)
        s.connect(str(path))
        s.sendall(b'C' if clear else b'R')
        return s.makefile('rb').read(262144)

class Journal:
    def __init__(self,backup):
        self.backup=backup
        self.lock=threading.Lock()
        self.apps=collections.OrderedDict()
        self.families=collections.OrderedDict()
        self.sources=collections.OrderedDict()
        self.relays=collections.OrderedDict()
        self.reset()

    def reset(self):
        self.rows=collections.deque(maxlen=200)
        self.pending={}
        self.total=self.failed=self.retries=0

    def data(self,clear=False):
        with self.lock:
            if clear: self.reset()
            return json.dumps(dict(total=self.total,failed=self.failed,retries=self.retries,
                                   rows=list(self.rows)),ensure_ascii=False).encode()

    def relay_port(self,port):
        with self.lock:
            self.relays[port]=time.monotonic()
            self.relays.move_to_end(port)
            if len(self.relays)>1024: self.relays.popitem(last=False)

    def correlate(self,key,domain):
        # A later TLS client is evidence of use, not proof it made the lookup.
        app,process=self.apps.get(key,('',''))
        if not app or process in ('mDNSResponder','mDNSResponderHelper','dnsproxy'): return
        now=time.time()
        with self.lock:
            for row in self.rows:
                if not 0<=now-row['stamp']<=3: continue
                if row['host']!=domain or row['status']!='NOERROR': continue
                # UDP owners of either family can be missing after a TUN restart. Keep the DNS
                # owner empty. The later TLS client is only a display hint.
                if row['process'] not in ('mDNSResponder','mDNSResponderHelper','dnsproxy'):
                    if row['process'] or row['family'] not in (4,6): continue
                if row.get('candidate',app)!=app:
                    row['candidate']=''
                else:
                    row['candidate']=app

    def parse(self,line):
        if 'sniffed protocol: tls, domain: ' not in line and 'dns: ' not in line and 'found process path:' not in line and 'inbound' not in line: return
        text=re.sub(r'\x1b\[[0-9;]*m','',line).strip()
        match=re.match(r'(INFO|DEBUG|ERROR)\[\d+\] \[(\d+) [^]]+\] (.*)',text)
        if not match: return
        level,key,msg=match.groups()
        if msg.startswith('inbound'):
            # UDP fast path logs only the sender. A new packet context must
            # never inherit a process from an earlier use of the same ID.
            source=re.search(r'inbound (?:DNS )?(?:packet )?(?:connection )?from (\S+):\d+$',msg)
            dest=re.search(r'connection to (\S+):53$',msg)
            if source:
                self.sources[key]=int(msg.rsplit(':',1)[1])
                self.sources.move_to_end(key)
                if len(self.sources)>2048: self.sources.popitem(last=False)
                self.apps.pop(key,None)
                self.families.pop(key,None)
            if dest or (source and 'DNS ' in msg):
                address=(dest or source)[1].strip('[]').split('%')[0]
                try: self.families[key]=ipaddress.ip_address(address).version
                except ValueError: self.families.pop(key,None)
                if len(self.families)>2048: self.families.popitem(last=False)
            return
        if msg.startswith('router: found process path: '):
            path=msg.split('path: ',1)[1].split(', user')[0]
            # A helper such as Python.app can live inside Xcode.app. Preserve the
            # executable separately and never send a full process path to the UI.
            self.apps[key]=(Path(path.rsplit('.app/',1)[0]).name[:64],Path(path).name[:64])
            if len(self.apps)>2048: self.apps.popitem(last=False)
            return
        tls=re.fullmatch(r'router: sniffed protocol: tls, domain: ([a-zA-Z0-9_.-]{1,253})(?:, client: .*)?',msg)
        if tls:
            self.correlate(key,tls[1].rstrip('.').lower())
            return
        if not msg.startswith('dns: ') or level=='INFO': return
        msg=msg[5:]
        start=re.fullmatch(r'exchange ([a-zA-Z0-9_.-]{1,253}) IN ([A-Z0-9]+)',msg)
        end=re.match(r'(exchanged|cached|optimistic) (\S+) ([A-Z0-9]+)',msg)
        error=re.match(r'exchange failed for (\S+) IN ([A-Z0-9]+)',msg)
        if not (start or end or error): return
        host=(end[2] if end else (start or error)[1]).rstrip('.').lower()
        ident=(key,host)
        with self.lock:
            if start:
                self.total+=1
                row=dict(id=self.total,family=self.families.get(key),host=host,kind=start[2],app=self.apps.get(key,('',''))[0],process=self.apps.get(key,('',''))[1],stamp=time.time(),
                         status='…',ms=0,backup=False)
                # Match a short-lived source port only for the relay process
                # or a missing UDP owner. This is display evidence only.
                stamp=self.relays.pop(self.sources.pop(key,None),None)
                if stamp is not None and time.monotonic()-stamp<2 and (
                        not row['process'] or row['process'].lower().startswith('python')):
                    row.update(process='dnsproxy',app='dnsproxy',buffered=True)
                if len(self.rows)==200:
                    old=self.rows[-1]
                    self.pending.pop(old['id'],None)
                self.rows.appendleft(row)
                self.pending[row['id']]=(ident,time.monotonic(),row)
                return
            for number,(pair,at,row) in list(self.pending.items()):
                if pair!=ident or (error and row['kind']!=error[2]): continue
                status=end[3] if end else 'ERROR'
                if self.backup and not row['backup'] and status not in ('NOERROR','NXDOMAIN','REFUSED'):
                    row['backup']=True
                    self.retries+=1
                    return
                row.update(status=status,ms=max(0,round((time.monotonic()-at)*1000)))
                if status not in ('NOERROR','NXDOMAIN'): self.failed+=1
                del self.pending[number]
                return

def peer_uid(conn):
    uid,gid=ctypes.c_uint(),ctypes.c_uint()
    if ctypes.CDLL(None).getpeereid(conn.fileno(),ctypes.byref(uid),ctypes.byref(gid)):
        return None
    return uid.value

def serve(journal):
    path=endpoint()
    path.parent.mkdir(mode=0o700,exist_ok=True)
    st=path.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077: return
    if path.is_socket(): path.unlink()
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(path))
        s.listen(64)
        while True:
            conn,_=s.accept()
            with conn:
                try:
                    conn.settimeout(.4)
                    uid=peer_uid(conn)
                    if uid==0:
                        conn.sendall(b'B')
                        port=conn.recv(2,socket.MSG_WAITALL)
                        if len(port)==2: journal.relay_port(int.from_bytes(port,'big'))
                        continue
                    if uid!=os.getuid(): continue
                    command=conn.recv(1)
                    if command in (b'C',b'R'): conn.sendall(journal.data(command==b'C'))
                except OSError: pass

if __name__=='__main__':
    if not os.getuid(): sys.exit(1)
    if sys.argv[1] in ('read','clear'):
        try: sys.stdout.buffer.write(snapshot(sys.argv[1]=='clear'))
        except OSError: sys.exit(1)
    else:
        journal=Journal(sys.argv[1]=='backup')
        threading.Thread(target=serve,args=(journal,),daemon=True).start()
        for line in sys.stdin.buffer:
            try: journal.parse(line[:4096].decode('utf8','replace'))
            except (ValueError,IndexError,KeyError): pass
