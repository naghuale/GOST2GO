"""Offline contract between guarded Xray switch, route exclusions and PF marker."""
import json, tempfile, sys
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import engine, full_tun, tun, profile_probe

def cfg(ip,port):
    return dict(inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',settings=dict(udp=True))],
                outbounds=[dict(protocol='socks',settings=dict(servers=[dict(address=ip,port=port)]))])

a,b='1.1.1.1','9.9.9.9'
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    engine.ROOT=root
    profiles=root/'profiles'
    profiles.mkdir()
    for ip,port in [(a,443),(b,8443)]:
        engine.save(profiles/(ip+'.json'),cfg(ip,port))
    engine.save(root/'xray.json',cfg(a,443))
    marker=Mock()
    marker.stat.return_value.st_uid=0
    marker.read_text.return_value=tun.pair_digest('utun8',a+','+b,'443,8443')
    tun.MARKER=marker
    tun.route_to=lambda ip: {'interface':'en0' if ip in (a,b) else 'utun8'}
    engine.running=lambda k:(True,True)
    engine.verified=lambda *args: 'unused'
    engine.start=Mock()
    engine.stop=Mock()
    profile_probe.measure=Mock(return_value=dict(ip='192.0.2.1',ms=1))
    with patch.object(engine.subprocess,'run',return_value=Mock(returncode=0,stdout=b'state = running')):
        for target in [b,a]:
            engine.manage('xray','guard-switch',target)
            assert full_tun.endpoint(json.loads((root/'xray.json').read_text()))==target
        marker.read_text.return_value='stale'
        try: engine.manage('xray','guard-switch',b)
        except ValueError: pass
        else: raise AssertionError('stale guard accepted')
        assert engine.stop.call_count==engine.start.call_count==profile_probe.measure.call_count==2
        assert full_tun.endpoint(json.loads((root/'xray.json').read_text()))==a
print('PASS bidirectional guarded switch with mocked OS and stale marker rejection')
