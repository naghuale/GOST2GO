"""Build an opt-in routed Xray session without modifying the saved profile."""
from copy import deepcopy
from rulecompile import compile_rules, dns_config, dns_routes
from ruleconfig import parse
from ruleconfig import SET_HEADER


def routed_session(profile, text):
    cfg = deepcopy(profile)
    if 'routing' in cfg or len(cfg.get('outbounds', [])) != 1:
        raise ValueError('Routing requires a single outbound without existing routing')
    outbound = cfg['outbounds'][0]
    if outbound.get('protocol') not in ('http', 'socks', 'vless', 'trojan','vmess','shadowsocks'):
        raise ValueError('Select a supported remote proxy profile first')
    # Reject sections whose settings would otherwise be silently ignored.
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith(('#', ';')) and s.startswith('[') and s.lower() not in ('[rule]','[dns]') and not SET_HEADER.fullmatch(s):
            raise ValueError('Only [Rule], [DNS] and local [Rule-Set name] are supported in the active routing file')
    parsed = parse(text)
    cfg['routing'] = compile_rules(text, parsed)
    if 'dns' in parsed:
        if 'dns' in cfg:
            raise ValueError('Profile already contains DNS settings')
        cfg['dns'] = dns_config(parsed['dns'])
    outbound['tag'] = 'proxy'
    cfg['outbounds'].extend([{'protocol': 'freedom', 'tag': 'direct'}, {'protocol': 'blackhole', 'tag': 'reject'}])
    for index,address in enumerate(dns_routes(parsed['dns'])[1] if 'dns' in parsed else []):
        tag = 'g2g-dot' if not index else 'g2g-dot-'+str(index)
        cfg['outbounds'].append(dict(protocol='freedom',tag=tag,settings={},
            streamSettings=dict(network='tcp', security='tls',
                                tlsSettings=dict(serverName=address),
                                sockopt=dict(dialerProxy='proxy'))))
    # Unique outbound tags preserve rule provenance in the Xray access log.
    targets = {out['tag'].upper():out for out in cfg['outbounds']}
    for rule in cfg['routing']['rules']:
        tag = rule['outboundTag']
        if tag.startswith('g2gs.'):
            cfg['outbounds'].append(dict(targets[tag.split('.')[1]],tag=tag))
    return cfg
