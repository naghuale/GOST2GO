"""Offline regression for overlapping Darwin routes. No interface is opened."""
import ipaddress,sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import tun

def snapshot(cmd,**kwargs):
    if cmd[0]=='/sbin/ifconfig':
        return 'inet 10.77.245.1 netmask 0xffffff00\ninet6 fdfe:dcba:9876::a prefixlen 64'
    header='Destination Gateway Flags Netif\n'
    if cmd[-1]=='inet6':return header+'default fe80::1%utun4 UGc utun4\n'
    return header+'''default en0 UG en0
128.0/1 utun4 UGc utun4
198.18/15 utun4 UGc utun4
10.253.254/24 utun1 UGc utun1
172.16/12 en0 UG en0
192.168/16 en0 UG en0
'''
with patch.object(tun.subprocess,'check_output',side_effect=snapshot),patch.object(tun,'interfaces',return_value={'utun'+str(i):i+1 for i in range(9)}):
    assert tun.tunnel_addresses(False,set())==['198.19.255.253/32']
    config=tun.full_config('1.1.1.1')
    net=config['inbounds'][0]
    assert config['outbounds'][0]['inet4_bind_address']=='127.0.0.1'
    import engine
    for host in ('127.0.0.1','192.0.2.42','::1','example.org'):
        ob=dict(protocol='socks',settings=dict(servers=[dict(address=host)]))
        engine.bind_local_socks(ob)
        assert ob.get('sendThrough')==('127.0.0.1' if host=='127.0.0.1' else None)
        ob['sendThrough']='192.0.2.2'
        engine.bind_local_socks(ob)
        assert ob['sendThrough']=='192.0.2.2'
    assert net['udp_mapping']=='address_and_port_dependent'
    assert net['interface_name']=='utun9'
    assert net['address']==['203.0.113.253/32','fd51:2ab3:af09::1/128']
    assert all(ipaddress.ip_interface(a).ip not in ipaddress.ip_network(r) for a in net['address'] for r in net['route_address'])
    used=tun.occupied_networks()
    used.update(map(ipaddress.ip_network,['203.0.113.0/24','198.51.100.0/24','192.0.2.0/24']))
    try:tun.tunnel_addresses(False,used)
    except RuntimeError:pass
    else:raise AssertionError('occupied pool accepted')
print('PASS automatic IPv4/IPv6, existing VPN, route exclusions, exhausted pool')
