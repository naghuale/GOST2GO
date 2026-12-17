"""Offline checks for ambiguous and stale DNS origins."""
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
from dns_feed import Journal

def sample(origin='mDNSResponder'):
    j=Journal(False)
    j.parse(f'INFO[1] [1 0ms] router: found process path: /usr/bin/{origin}')
    j.parse('DEBUG[1] [1 0ms] dns: exchange example.test. IN A')
    j.parse('DEBUG[1] [1 0ms] dns: exchanged example.test. NOERROR')
    return j

def tls(j,app,name='example.test'):
    j.parse(f'INFO[1] [2 0ms] router: found process path: /Applications/{app}.app/Contents/MacOS/{app}')
    j.parse(f'DEBUG[1] [2 0ms] router: sniffed protocol: tls, domain: {name}')

j=sample()
tls(j,'One','other.test')
assert 'candidate' not in j.rows[0]
tls(j,'One','EXAMPLE.test')
assert j.rows[0]['candidate']=='One' and j.rows[0]['app']=='mDNSResponder'
tls(j,'Two')
tls(j,'One')
assert not j.rows[0]['candidate']
j=sample('dig')
tls(j,'One')
assert 'candidate' not in j.rows[0]
j=sample()
with patch('time.time',return_value=j.rows[0]['stamp']+4): tls(j,'One')
assert 'candidate' not in j.rows[0]
print('PASS DNS origin, conflicts, direct clients and expiry')
j=Journal(False)
j.parse('INFO[1] [1 0ms] inbound/tun[test]: inbound packet connection to [2001:db8:1::42]:53')
j.parse('DEBUG[1] [1 0ms] dns: exchange example.test. IN A')
j.parse('DEBUG[1] [1 0ms] dns: exchanged example.test. NOERROR')
tls(j,'One')
assert j.rows[0]['candidate']=='One' and j.rows[0]['process']=='' and j.rows[0]['family']==6
tls(j,'Two')
assert j.rows[0]['candidate']==''
print('PASS IPv6 unknown owner and shared name')

j=sample('dig')
for addr,family in [('[fd00::2]',6),('192.0.2.1',4)]:
    j.parse(f'INFO[1] [1 0ms] inbound/tun[test]: inbound DNS packet from {addr}:12345')
    j.parse('DEBUG[1] [1 0ms] dns: exchange query.test. IN A')
    j.parse('DEBUG[1] [1 0ms] dns: exchanged query.test. NOERROR')
    assert j.rows[0]['family']==family and not j.rows[0]['process']
    tls(j,'One','query.test')
    assert ('candidate' in j.rows[0])==(family==6)
print('PASS UDP DNS sender family and reused context')
