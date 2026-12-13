"""Offline contract between guarded Xray switch, route exclusions and PF marker."""
import base64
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
    engine.verified=lambda *args: root/'xray'
    real_start=engine.start
    engine.start=Mock()
    engine.stop=Mock()
    profile_probe.measure=Mock(return_value=dict(ip='192.0.2.1',ms=1))
    payload = [base64.b64encode((profiles/(ip+'.json')).read_bytes()).decode() for ip in (a,b)]
    for i in [0,1]:
        profile_probe.guarded_speed(json.dumps(payload+[i]),root/'xray',lambda:False)
        assert profile_probe.measure.call_args.args[0] == base64.b64decode(payload[i])
    marker.read_text.return_value='stale'
    for pair in [payload,payload[::-1]]:
        try: profile_probe.guarded_speed(json.dumps(pair+[0]),root/'xray',lambda:False)
        except (ValueError,profile_probe.Failure): pass
        else: raise AssertionError('stale guard accepted for speed')
    assert profile_probe.measure.call_count == 2
    profile_probe.measure.reset_mock()
    marker.read_text.return_value=tun.pair_digest('utun8',a+','+b,'443,8443')
    with patch.object(engine.subprocess,'run',return_value=Mock(returncode=0,stdout=b'state = running')):
        for target in [b,a]:
            engine.manage('xray','guard-switch',target)
            raw,session,_,_=engine.start.call_args.kwargs['prepared']
            assert raw==(root/'xray.json').read_bytes() and full_tun.endpoint(session)==target
            assert full_tun.endpoint(json.loads((root/'xray.json').read_text()))==target
        marker.read_text.return_value='stale'
        try: engine.manage('xray','guard-switch',b)
        except ValueError: pass
        else: raise AssertionError('stale guard accepted')
        assert engine.stop.call_count==engine.start.call_count==profile_probe.measure.call_count==2
        assert full_tun.endpoint(json.loads((root/'xray.json').read_text()))==a
        prepared=engine.start.call_args.kwargs['prepared']
        with patch.object(engine,'launch') as launch:
            real_start('xray','26.11.9',prepared=prepared)
            assert full_tun.endpoint(json.loads((root/'session.json').read_bytes()))==a
            for path in (root/'routing.conf',root/'xray'):
                path.write_bytes(b'changed')
                try: real_start('xray','26.11.9',prepared=prepared)
                except ValueError as exc: assert 'Prepared session changed' in str(exc)
                else: raise AssertionError('stale session accepted')
                path.unlink()
            launch.assert_called_once()
        marker.read_text.return_value=tun.pair_digest('utun8',a+','+b,'443,8443')
        engine.start.side_effect=[ValueError('failed candidate'),None]
        try: engine.manage('xray','guard-switch',b)
        except ValueError as exc: assert 'Previous profile restored' in str(exc)
        else: raise AssertionError('failed launch accepted')
        assert engine.start.call_args.kwargs['prepared'] is None
        assert (root/'xray.json').read_bytes()==prepared[0]
        assert json.loads((root/'active-profile.json').read_bytes())==a
print('PASS bidirectional guarded switch with mocked OS and stale marker rejection')
