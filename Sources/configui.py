"""Validate the actual supported session configuration before saving a draft."""
import os
import json
import ipaddress
import re
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sessionconfig import routed_session
from ruleconfig import parse, inspect


def database():
    import engine
    from geodb import GeoDB
    try:
        version = json.loads((engine.ROOT/'xray'/'state.json').read_bytes())['pin']
        if not re.fullmatch(r'\d+\.\d+\.\d+',version):
            raise ValueError()
        return GeoDB(engine.ROOT/'xray'/version)
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        raise ValueError('Pin Xray with a verified geoip.dat in Settings') from exc


def checked(text):
    cfg = routed_session({'outbounds': [{'protocol': 'http'}]}, text)
    parsed = parse(text)
    db = None
    if any(r['kind']=='GEOIP' for r in parsed['rules']):
        db = database()
        db.require(cfg['routing'])
    if any(r['kind']=='GEOSITE' for r in parsed['rules']):
        import geosite
        from types import SimpleNamespace
        db = db or SimpleNamespace()
        db.sites = geosite.pinned()
        db.sites.require(cfg['routing'])
    return parsed, db


def no_answer_route(parsed, host, port, network, db=None):
    # A domain without an address cannot satisfy IP matchers. Keep ordering
    # for domain, transport, port and FINAL, including expanded local sets.
    remaining = [r for r in parsed['rules'] if r['kind'] not in ('GEOIP','IP-CIDR','IP-CIDR6')]
    return inspect(dict(parsed,rules=remaining), host, port, db, network)['rule']


def validate(text):
    return checked(text)[0]


def insert_geo(text, group, action, transport, address, family):
    from ruleconfig import ACTIONS
    if action not in ACTIONS or not re.fullmatch('[A-Z0-9][A-Z0-9_@-]{0,63}',group):
        raise ValueError('Choose a GEOIP group and action')
    parsed = parse(text)
    if parsed['errors']:
        raise ValueError('; '.join(parsed['errors']))
    index = next(r['line'] for r in parsed['rules'] if r['kind']=='FINAL') - 1
    lines = text.splitlines()
    if transport != 'off':
        if transport not in ('tcp','https','tls') or family not in ('auto','ipv4','ipv6'):
            raise ValueError('Unknown DNS mode')
        ip = ipaddress.ip_address(address)
        if '%' in address:
            raise ValueError('Use an unscoped resolver IP')
        endpoint = str(ip) if ip.version == 4 else f'[{ip}]'
        server = transport + '://' + endpoint + ('/dns-query' if transport == 'https' else '')
        if 'dns' in parsed:
            raise ValueError('Edit existing [DNS] in the rule editor')
        lines.extend(['','[DNS]','# Xray routing lookups via proxy', 'server = '+server, 'family = '+family])
    suffix = ',no-resolve' if transport == 'off' and 'dns' not in parsed else ''
    lines.insert(index, f'GEOIP,{group},{action}{suffix}')
    updated = '\n'.join(lines)+'\n'
    if len(updated.encode()) > 1048576:
        raise ValueError('Combined draft exceeds 1 MiB')
    validate(updated)
    return updated


def import_set(text, action, path):
    from ruleconfig import ACTIONS, SET_HEADER
    if action not in ACTIONS or not path.is_file():
        raise ValueError('Select a local rule list and action')
    with path.open('rb') as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise ValueError('Rule list exceeds 1 MiB')
    entries = raw.decode('utf-8-sig').splitlines()
    if any(line.strip().startswith('[') or '\x00' in line for line in entries):
        raise ValueError('Expected matches without section headers')
    parsed = validate(text)
    index = next(r['line'] for r in parsed['rules'] if r['kind']=='FINAL') - 1
    lines = text.splitlines()
    used = {m[1].lower() for line in lines if (m := SET_HEADER.fullmatch(line.strip()))}
    base = re.sub('[^a-zA-Z0-9_-]', '-', path.stem).strip('-_')[:36] or 'local'
    name = base
    count = 1
    while name.lower() in used:
        count += 1
        name = f'{base}-{count}'
    lines.insert(index, f'RULE-SET,{name},{action}')
    result = '\n'.join(lines + ['', f'[Rule-Set {name}]'] + entries) + '\n'
    if len(result.encode()) > 1048576:
        raise ValueError('Combined draft exceeds 1 MiB')
    validate(result)
    return result


def save(root, text):
    result = validate(text)
    root.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, root / 'routing.conf')
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return result


def preset_path(root, name):
    import re
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _-]{0,47}', name):
        raise ValueError('Invalid preset name')
    return root / 'config-profiles' / (name + '.conf')


def save_preset(root, name, text):
    validate(text)
    path = preset_path(root, name)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Exclusive creation prevents accidental replacement.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
    except BaseException:
        path.unlink()
        raise


def activate_preset(root, name):
    text = preset_path(root, name).read_text(encoding='utf-8')
    return save(root, text)


def update_dns(text, suffix, scheme, address, family):
    from rulecompile import domain
    parsed = parse(text)
    if parsed['errors']:
        raise ValueError('; '.join(parsed['errors']))
    key = 'split.'+domain(suffix) if suffix else 'server'
    options = parsed.get('dns',{}).copy()
    if '%' in address:
        raise ValueError('Use an unscoped resolver IP')
    if scheme == 'remove':
        if not suffix or key not in options:
            raise ValueError('Primary resolver required')
        del options[key]
    else:
        ip = ipaddress.ip_address(address)
        endpoint = f'[{ip}]' if ip.version == 6 else str(ip)
        options[key] = scheme+'://'+endpoint+('/dns-query' if scheme=='https' else '')
    options['family'] = family
    lines = []
    section = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('[') and stripped.endswith(']'):
            section = stripped.lower() == '[dns]'
            if section:
                continue
        if not section or not stripped or stripped.startswith(('#',';')):
            lines.append(line)
    lines += ['','[DNS]']+[k+' = '+v for k,v in options.items()]
    updated = '\n'.join(lines)+'\n'
    if len(updated.encode())>1048576:
        raise ValueError('Configuration too large')
    validate(updated)
    return updated


if __name__ == '__main__':
    try:
        text = sys.stdin.read(1048577)
        if len(text) > 1048576:
            raise ValueError('Configuration too large')
        action = sys.argv[1]
        root = Path.home() / 'Library/Application Support/GOST2GO'
        if action in ('site-list','inspect'):
            import geosite
            geosite.limit_search()
        if action == 'site-list':
            sites = geosite.pinned()
            print(json.dumps(dict(groups=sorted(sites.groups),matches=sites.search(text.strip()) if text.strip() else {})))
            sys.exit(0)
        if action == 'site-add':
            from geosite import CODE
            from ruleconfig import ACTIONS
            category,route = sys.argv[2:]
            if not CODE.fullmatch(category) or route not in ACTIONS:
                raise ValueError('Invalid GEOSITE rule')
            base = validate(text)
            index = next(r['line'] for r in base['rules'] if r['kind']=='FINAL')-1
            lines = text.splitlines()
            lines.insert(index, f'GEOSITE,{category},{route}')
            updated = '\n'.join(lines)+'\n'
            if len(updated.encode())>1048576:
                raise ValueError('Configuration too large')
            validate(updated)
            print(updated,end='')
            sys.exit(0)
        if action == 'dns-list':
            from rulecompile import resolvers
            parsed = parse(text)
            options = parsed.get('dns',{})
            print(json.dumps(dict(servers=resolvers(options) if options else [], family=options.get('family','auto').lower())))
            sys.exit(0)
        if action == 'dns-edit':
            print(update_dns(text,*sys.argv[2:]),end='')
            sys.exit(0)
        if action == 'dns-report':
            from dns_engine import audit, revision
            report = validate(text)
            options = report.get('dns', {})
            scheme = options.get('server','').split(':')[0]
            print(json.dumps(dict(
                **audit(report,root), token=revision(root,text.lstrip("\ufeff")),
                transport={'tls':'DoT · 853','https':'DoH · 443','tcp':'TCP · 53','':'IP only'}[scheme],
                family={'auto':'A + AAAA','ipv4':'A','ipv6':'AAAA'}[options.get('family','auto').lower()] if options else '—',
                fallback=next(r['action'] for r in report['rules'] if r['kind']=='FINAL'),
                count=sum(r['kind'] in ('GEOIP','IP-CIDR','IP-CIDR6') for r in report['rules']))))
            sys.exit(0)
        if action == 'geo-list':
            print('\n'.join(sorted(database().groups)))
            sys.exit(0)
        if action == 'add-geo':
            print(insert_geo(text, *sys.argv[2:]), end='')
            sys.exit(0)
        if action == 'import-set':
            print(import_set(text, sys.argv[2], Path(sys.argv[3])), end='')
            sys.exit(0)
        if action == 'preset-save':
            save_preset(root, sys.argv[2], text)
            print('Preset saved')
            sys.exit(0)
        if action == 'preset-activate':
            activate_preset(root, sys.argv[2])
            print('Preset applied for next start')
            sys.exit(0)
        if action == 'inspect':
            parsed, db = checked(text)
            network = sys.argv[4].lower() if len(sys.argv)>4 else 'tcp'
            port = int(sys.argv[3])
            if network not in ('tcp','udp') or not 1 <= port <= 65535:
                raise ValueError('Choose TCP or UDP and a port from 1 to 65535')
            result = inspect(parsed, sys.argv[2], port, db, network)
            if result['status'] == 'needs DNS':
                fallback = no_answer_route(parsed, sys.argv[2], port, network, db)
                print(f"No DNS answer: {fallback['action']} | line {fallback['line']} | {fallback['kind']}")
            rule = result.get('rule', {})
            if 'ruleSet' in rule:
                print(f"RULE-SET {rule['ruleSet']} · reference line {rule['reference']}")
            print(f"{result['status']}: {rule.get('action', '')} | line {rule.get('line', '-')} | {rule.get('kind', '')} {rule.get('value', '')}")
            sys.exit(0)
        if action not in ('validate', 'save'):
            raise ValueError('Unknown action')
        result = save(Path.home() / 'Library/Application Support/GOST2GO', text) if action == 'save' else validate(text)
        print(('Saved for next start' if action == 'save' else 'Valid supported rules') + ': ' + str(len(result['rules'])))
        if 'dns' in result:
            scheme = result['dns']['server'].split(':')[0]
            print('DNS · IPOnDemand via proxy · ' + {'tls':'DoT · 853','https':'DoH','tcp':'TCP'}[scheme])
            if next(r['action'] for r in result['rules'] if r['kind']=='FINAL') == 'DIRECT':
                print('Warning: without a DNS answer unmatched domains can reach FINAL,DIRECT')
        if any(r['kind']=='GEOIP' for r in result['rules']):
            print('GEOIP · local database verified')
        print('\n'.join(result['warnings']))
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
