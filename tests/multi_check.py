"""Offline import, redaction and fail-closed validation."""
import base64, json, os, subprocess, sys, uuid
from pathlib import Path
src=Path(__file__).resolve().parents[1]/'Sources'
sys.path.insert(0,str(src))
import multi

uid=str(uuid.uuid4())
key=base64.b64encode(os.urandom(32)).decode()
pub=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
for kind,raw,bad in [
    ('tuic',f'tuic://{uid}:secret@test.invalid:443?sni=test.invalid','&insecure=1'),
    ('hysteria2','hy2://secret@test.invalid:443?sni=test.invalid','&sni=other'),
    ('vless',f'vless://{uid}@test.invalid:443?security=reality&pbk={pub}&sni=test.invalid','&type=ws'),
    ('wireguard',f'[Interface]\nPrivateKey={key}\nAddress=10.10.0.2/32\n[Peer]\nPublicKey={key}\nEndpoint=127.0.0.1:1234\nAllowedIPs=0.0.0.0/0','\nPostUp=invalid')
]:
    cfg=multi.config(raw)
    assert cfg['route']==dict(final='proxy') and cfg['inbounds'][0]['listen']=='127.0.0.1'
    for suffix in ('',bad):
        result=subprocess.run([sys.executable,'-IB',src/'multi.py','preview'],
                              input=json.dumps(raw+suffix).encode(),capture_output=True,timeout=5)
        assert all(x.encode() not in result.stdout+result.stderr for x in ('secret',uid,key,pub))
        if suffix: assert result.returncode and not result.stdout
        else: assert not result.returncode and json.loads(result.stdout)['kind']==kind
    print('PASS preview, redaction and invalid input',kind)
