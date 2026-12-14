"""Offline endpoint checks. No sockets, profile writes or network changes."""
import copy, json, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import full_tun, multi, tun

def fixture(endpoint,port):
    raw=f'hy2://example@{endpoint}:{port}?sni=server.test'
    return dict(gostMulti=dict(raw=raw,**multi.destination(multi.config(raw))),
        inbounds=[dict(listen='127.0.0.1',port=19081,protocol='socks',settings=dict(udp=True))],
        outbounds=[dict(protocol='socks',settings=dict(servers=[dict(address='127.0.0.1',port=51357,
        users=[{'user':'g2g-multi','pass':os.urandom(24).hex()}])]))])

first=fixture('1.1.1.1',443)
second=fixture('9.9.9.9',8443)
ips,ports=full_tun.pair(first,second)
assert (ips,ports)==('1.1.1.1,9.9.9.9','443,8443')
rules=tun.guard_rules('utun8',ips,ports)
assert '51357' not in rules and '1.1.1.1 port != 443' in rules and '9.9.9.9 port != 8443' in rules
bad=copy.deepcopy(second)
bad['gostMulti']['port']=8444
for invalid in [bad,fixture('server.test',443),fixture('127.0.0.1',443),fixture('9.9.9.9',53)]:
    try: full_tun.pair(first,invalid)
    except ValueError: continue
    raise AssertionError('unsafe remote accepted')
print('PASS remote pair, port restrictions, hostname, loopback and tampering')
