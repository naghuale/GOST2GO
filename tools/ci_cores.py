"""Install only the two loopback fixtures into the disposable runner home."""
import hashlib, os, sys, tarfile, zipfile, subprocess
from pathlib import Path
assert os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
assert Path.home() == Path(os.environ['RUNNER_TEMP'])/'gost-lab'
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import engine

for name,version,digest in (
    ('xray','26.11.9','233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26'),
    ('sing-box','1.14.9','eabde74438348b7e4566515eb76a7b575578fd38578189ecbd98586e50c462b5')):
    filename=engine.asset(name,version)
    if os.uname().machine=='x86_64':
        filename,digest={
            'xray':('Xray-macos-64.zip','488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0'),
            'sing-box':('sing-box-1.14.9-darwin-amd64.tar.gz','fd04b6a862e146e63d0669d2f94d390e128023a6a0290f25a16f243457d1a4c6')
        }[name]
    archive=Path.home()/filename
    url=f'https://github.com/{engine.REPOS[name]}/releases/download/v{version}/{filename}'
    subprocess.run(['/usr/bin/curl','-q','--proto','=https','--proto-redir','=https',
                    '-fsSL','--max-time','100','--retry','2','-o',archive,url],check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=digest:
        raise ValueError('Unexpected SHA-256 for '+filename)
    exe=engine.ROOT/name/version/name
    exe.parent.mkdir(parents=True)
    if name=='xray':
        with zipfile.ZipFile(archive) as z:
            data=z.read(name)
    else:
        with tarfile.open(archive) as t:
            member,=[m for m in t if m.isfile() and Path(m.name).name==name]
            data=t.extractfile(member).read()
    exe.write_bytes(data)
    exe.chmod(0o700)
    print(filename,'SHA-256 verified')
