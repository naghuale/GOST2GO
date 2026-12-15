"""Private, per-session TLS CONNECT ingress from managed sing-box only."""
import asyncio, base64, hashlib, ipaddress, re, secrets, ssl, subprocess, tempfile
from pathlib import Path

def identity():
    files,pin=material()
    return load(files),pin

def load(files):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    with tempfile.TemporaryDirectory() as tmp:
        cert,key=Path(tmp)/'cert.pem',Path(tmp)/'key.pem'
        cert.write_text(files[0])
        key.write_text(files[1])
        context.load_cert_chain(str(cert),str(key))
    return context

def material():
    with tempfile.TemporaryDirectory() as tmp:
        def run(*args,data=None):
            return subprocess.run(['/usr/bin/openssl',*args],cwd=tmp,input=data,capture_output=True,
                                  timeout=8,check=True,env={'PATH':'/usr/bin:/bin'}).stdout
        run('req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost',
            '-keyout','key.pem','-out','cert.pem')
        public=run('x509','-in','cert.pem','-pubkey','-noout')
        der=run('pkey','-pubin','-outform','DER',data=public)
        files=[(Path(tmp)/name).read_text() for name in ('cert.pem','key.pem')]
    return files,base64.b64encode(hashlib.sha256(der).digest()).decode()

def credentials(paths,token):
    if not re.fullmatch('[a-f0-9]{64}',token) or not 1<=len(paths)<=32:
        raise ValueError()
    return {base64.b64encode((hashlib.sha256(path.encode()).hexdigest()+':'+token).encode()):path
            for path in paths}

async def connect(reader,auth,normalize,first=b""):
    header=first+await reader.readuntil(b'\r\n\r\n')
    lines=header.split(b'\r\n')
    method,authority,version=lines[0].split()
    if method!=b'CONNECT' or version!=b'HTTP/1.1':
        raise ValueError()
    field,=[line.partition(b':')[2].strip() for line in lines[1:] if line.partition(b':')[0].lower()==b'proxy-authorization']
    scheme,key=field.split()
    if scheme.lower()!=b'basic':
        raise ValueError()
    path=next((v for k,v in auth.items() if secrets.compare_digest(k,key)),None)
    if not path:
        raise ValueError()
    raw,sep,number=authority.rpartition(b':')
    if not sep or not number.isdigit() or not 0<int(number)<=65535:
        raise ValueError()
    port=int(number)
    try:
        ip=ipaddress.ip_address(raw.decode('ascii').strip('[]'))
    except ValueError:
        host=normalize(raw)
        addr=bytes([3,len(host)])+host.encode()
    else:
        if getattr(ip,'scope_id',None):
            raise ValueError()
        host=str(ip)
        addr=bytes([1 if ip.version==4 else 4])+ip.packed
    return path,host,port,bytes([5,1,0])+addr+port.to_bytes(2,'big')

async def accepted(remote):
    version,code,_,kind=await remote.readexactly(4)
    if version!=5 or code or kind not in (1,3,4):
        raise ValueError()
    count=(await remote.readexactly(1))[0] if kind==3 else (4 if kind==1 else 16)
    await remote.readexactly(count+2)
