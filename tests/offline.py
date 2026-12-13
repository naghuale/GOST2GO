"""Small offline regression set using only in-memory fixtures."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
from policy_preview import preview
from rulecompile import compile_rules
from flows import events

rules='[Rule]\nDOMAIN-SUFFIX,lab.test,DIRECT\nIP-CIDR6,2001:db8::/32,REJECT,no-resolve\nFINAL,PROXY'
def route(host,net='tcp',**kw):
    return preview(dict(host=host,port=443,network=net,text=rules,**kw))['action']
assert route('one.lab.test')=='DIRECT'
assert route('2001:db8::1')=='REJECT'
assert route('other.test')=='PROXY'
assert route('lab.test','udp',app='/usr/bin/curl',apps={'/usr/bin/curl':'ASK'})=='REJECT'
assert route('lab.test',app='/usr/bin/curl',apps={'/usr/bin/curl':'ASK'})=='ASK'
assert [r['outboundTag'] for r in compile_rules(rules)['rules']]==['direct','reject','proxy']
print('PASS 6 offline checks')
