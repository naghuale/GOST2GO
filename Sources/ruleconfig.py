"""Offline ordered rule parser. No network access or implicit DNS resolution."""
import ipaddress
import re
import json
import sys
from pathlib import Path

KINDS = {'DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6','DST-PORT','NETWORK','GEOIP','GEOSITE','RULE-SET','FINAL'}
ACTIONS = {'DIRECT','PROXY','REJECT'}

SET_HEADER = re.compile(r'\[rule-set +([a-z0-9][a-z0-9_-]{0,47})\]', re.I)
MAX_EXPANDED = 10000


def port_range(value):
    if not re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?', value):
        raise ValueError('invalid port or range')
    parts = value.split('-')
    low, high = int(parts[0]), int(parts[-1])
    if not 1 <= low <= high <= 65535:
        raise ValueError('port range must be ascending within 1–65535')
    return low, high


def parse(text):
    rules, warnings, errors = [], [], []
    dns = None
    section = ''
    sets, ordered = {}, []
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(('#',';')): continue
        if s.startswith('[') and s.endswith(']'):
            match = SET_HEADER.fullmatch(s)
            if match:
                section = match[1].lower()
                if section in sets:
                    errors.append(f'{n}: duplicate RULE-SET {section}')
                sets.setdefault(section, [])
                section = 'set:' + section
            else:
                section = s[1:-1].lower()
                if section.startswith(('rule-set','set:')):
                    errors.append(f'{n}: invalid RULE-SET header')
                    section = ''
                elif section == 'dns':
                    if dns is not None:
                        errors.append(f'{n}: duplicate DNS section')
                    dns = {}
                elif section != 'rule':
                    warnings.append(f'{n}: [{section}] not evaluated by inspector')
            continue
        p = [x.strip() for x in s.split(',')]
        if section == 'dns':
            key, sep, value = s.partition('=')
            key = key.strip().lower()
            if not sep or (key not in ('server','family') and not key.startswith('split.')) or key in dns:
                errors.append(f'{n}: unknown or duplicate DNS option')
            else:
                dns[key] = value.strip()
        elif section == 'rule':
            ordered.append((n,p))
        elif section.startswith('set:'):
            kind = p[0].upper()
            cidr = kind in ('IP-CIDR','IP-CIDR6')
            if (kind not in KINDS - {'FINAL','RULE-SET','GEOIP','GEOSITE'} or
                    (cidr and (len(p)!=3 or p[2]!='no-resolve')) or
                    (not cidr and len(p)!=2) or len(p[1]) > 253):
                errors.append(f'{n}: expected local match without action, CIDR needs no-resolve')
                continue
            sets[section[4:]].append((n,p))
    for name, entries in sets.items():
        if not entries:
            errors.append(f'Empty RULE-SET {name}')
        for line, fields in entries:
            try:
                kind, value = fields[0].upper(), fields[1]
                if not value.rstrip('.') or any(c.isspace() for c in value):
                    raise ValueError()
                if kind.startswith('IP-CIDR'):
                    if ipaddress.ip_network(value).version != (6 if kind=='IP-CIDR6' else 4):
                        raise ValueError()
                if kind=='DST-PORT': port_range(value)
                if kind=='NETWORK' and value.lower() not in ('tcp','udp'):
                    raise ValueError()
            except ValueError:
                errors.append(f'{line}: invalid match in RULE-SET {name}')

    expanded = []
    for n,p in ordered:
        if p[0].upper() == 'RULE-SET' and len(p)>1 and '://' not in p[1]:
            name = p[1].lower()
            if len(p)!=3 or name not in sets or p[2].upper() not in ACTIONS:
                errors.append(f'{n}: unknown or invalid local RULE-SET')
                continue
            if len(expanded)+len(sets[name]) > MAX_EXPANDED:
                errors.append(f'{n}: expanded rule limit exceeded')
                break
            for line, fields in sets[name]:
                expanded.append((line, fields[:2]+[p[2]]+fields[2:], name, n))
        else:
            expanded.append((n,p,None,None))
        if sets and len(expanded)>MAX_EXPANDED:
            errors.append(f'{n}: expanded rule limit exceeded')
            break

    seen = {}
    final = False
    for n,p,name,reference in expanded:
        k = p[0].upper()
        try:
            if k not in KINDS: raise ValueError('unsupported rule type')
            if k == 'FINAL':
                if len(p)!=2: raise ValueError('invalid FINAL')
                v, a, flags = '', p[1].upper(), []
            else:
                if len(p) not in (3,4): raise ValueError('invalid field count')
                v,a,flags = p[1],p[2].upper(),p[3:]
                if not v: raise ValueError('empty value')
            if a not in ACTIONS: raise ValueError('unsupported action')
            if flags and (flags != ['no-resolve'] or k not in ('IP-CIDR','IP-CIDR6','GEOIP')): raise ValueError('unsupported modifier')
            if k.startswith('IP-CIDR'):
                net = ipaddress.ip_network(v, strict=True)
                if net.version != (6 if k=='IP-CIDR6' else 4): raise ValueError('wrong address family')
                v=str(net)
            if k=='DST-PORT':
                low,high = port_range(v)
                v = str(low) if low==high else f'{low}-{high}'
            if k=='NETWORK':
                v = v.lower()
                if v not in ('tcp','udp'): raise ValueError('NETWORK requires TCP or UDP')
            if k.startswith('DOMAIN'): v=v.lower().rstrip('.')
            if k=='GEOSITE':
                from geosite import CODE
                v = v.upper()
                if not CODE.fullmatch(v):
                    raise ValueError('invalid GEOSITE category')
            if k=='GEOIP':
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_@-]{0,63}',v):
                    raise ValueError('invalid GEOIP group')
                v=v.upper()
            key=(k,v,tuple(flags))
            if final: warnings.append(f'{n}: unreachable after FINAL')
            if key in seen: warnings.append(f'{n}: shadowed by line {seen[key]}')
            else: seen[key]=n
            rules.append(dict(line=n,kind=k,value=v,action=a,flags=flags))
            if name: rules[-1].update(ruleSet=name, reference=reference)
            final |= k=='FINAL'
        except ValueError as e: errors.append(f'{n}: {e}')
    if not final: errors.append('Missing FINAL')
    result = dict(rules=rules,warnings=warnings,errors=errors)
    if dns is not None:
        result['dns'] = dns
    return result

def inspect(config, host, port=None, geo=None, network=None):
    checked = {}
    if config['errors']: return {'status':'invalid'}
    host=host.lower().rstrip('.')
    try: ip=ipaddress.ip_address(host)
    except ValueError: ip=None
    for r in config['rules']:
        k,v=r['kind'],r['value']
        if k == 'GEOSITE':
            if ip is not None:
                continue
            sites = getattr(geo,'sites',None)
            if sites is None:
                return {'status':'unresolved','rule':r}
            if sites.match(v,host):
                return {'status':'matched','rule':r}
            continue
        if k == 'GEOIP':
            if ip is None:
                if 'no-resolve' in r['flags']: continue
                return {'status':'needs DNS','rule':r}
            if geo is None: return {'status':'unresolved','rule':r}
            if v not in checked: checked[v] = geo.contains(v,ip)
            if checked[v]: return {'status':'matched','rule':r}
            continue
        if k == 'RULE-SET': return {'status':'unresolved','rule':r}
        if k.startswith('IP-CIDR') and ip is None and 'no-resolve' not in r['flags']: return {'status':'needs DNS' if 'dns' in config else 'unresolved','rule':r}
        if k=='DST-PORT':
            if port is None: return {'status':'unresolved','rule':r}
            low,high = port_range(v)
            if low <= port <= high: return {'status':'matched','rule':r}
            continue
        if k=='NETWORK':
            if network not in ('tcp','udp'): return {'status':'unresolved','rule':r}
            if v == network: return {'status':'matched','rule':r}
            continue
        match = (k=='FINAL' or k=='DOMAIN' and host==v or k=='DOMAIN-SUFFIX' and (host==v or host.endswith('.'+v)) or k=='DOMAIN-KEYWORD' and v in host or k.startswith('IP-CIDR') and ip is not None and ip in ipaddress.ip_network(v))
        if match: return {'status':'matched','rule':r}
    return {'status':'unresolved'}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('file',type=Path); p.add_argument('--host'); p.add_argument('--port',type=int); a=p.parse_args()
    c=parse(a.file.read_text(encoding='utf-8-sig'))
    if a.host: c['inspection']=inspect(c,a.host,a.port)
    print(json.dumps(c,ensure_ascii=False,indent=2)); sys.exit(bool(c['errors']))
