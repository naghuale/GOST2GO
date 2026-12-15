"""Read-only policy evaluation. No DNS resolution, probes or config writes."""
import ipaddress, json, re, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import configui, tun
from ruleconfig import inspect

def preview(q):
    host=q['host'].strip().lower().rstrip('.')
    port=int(q['port'])
    net=q['network']
    if not 1<=port<=65535 or net not in ('tcp','udp') or '%' in host:
        raise ValueError()
    try:
        ip=ipaddress.ip_address(host)
    except ValueError:
        ip=None
        host=host.encode('idna').decode('ascii')
        if len(host)>253 or re.fullmatch('[0-9.]+',host) or not all(
                re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in host.split('.')):
            raise ValueError()
    if q.get('app'):
        path=q['app']
        rules=q['apps']
        if q.get('guard') and 'DIRECT' in rules.values():
            return dict(action='CONFLICT',rule='Kill Switch × DIRECT')
        if ip and (ip.version==6 and ip not in ipaddress.ip_network('2000::/3') or
                   any(ip in ipaddress.ip_network(cidr) for cidr in tun.EXCLUDED)):
            return dict(action='BYPASS',rule='Full TUN · '+str(ip))
        if Path(path).name in ('sing-box','xray','xray-mtls'):
            return dict(action='REJECT',rule='Full TUN · process_name')
        a=rules.get(path,'PROXY')
        rule='PROCESS-PATH · '+a if path in rules else 'FINAL · Xray'
        if a in ('TCP-ONLY','NO-QUIC'):
            if net=='udp' and (a=='TCP-ONLY' or port==443):
                return dict(action='REJECT',rule=rule+' · UDP')
            if net=='udp':
                return dict(action='UNKNOWN',rule=rule+' · QUIC → REJECT / UDP → PROXY')
            return dict(action='PROXY',rule=rule)
        if a=='ASK' and net=='udp':
            a='REJECT'
            rule+=' · UDP'
        return dict(action=a,rule=rule)
    parsed,db=configui.checked(q['text'])
    result=inspect(parsed,host,port,db,net)
    r=result['rule']
    label='#{}  {}  {}'.format(r['line'],r['kind'],r['value'] or '').strip()
    if 'ruleSet' in r:
        label+=' · RULE-SET {} #{}'.format(r['ruleSet'],r['reference'])
    if result['status']=='matched':
        return dict(action=r['action'],rule=label)
    if result['status']=='needs DNS':
        fallback=configui.no_answer_route(parsed,host,port,net,db)
        return dict(action='DNS',rule=label,fallback='#{} · {}'.format(fallback['line'],fallback['action']))
    return dict(action='UNKNOWN',rule=label)

if __name__=='__main__':
    try:
        from geosite import limit_search
        limit_search()
        result=preview(json.load(sys.stdin))
    except Exception:
        result=dict(action='INVALID',rule='')
    print(json.dumps(result))
