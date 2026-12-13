"""Offline compiler for the supported subset of ordered rules into Xray routing.
Never activates a configuration. Unsupported semantics fail closed.
"""
import argparse
import json
from pathlib import Path
from ruleconfig import parse
import ipaddress
import re


def dns_config(options):
    family = options.get('family', 'auto').lower()
    strategies = {'auto':'UseIP','ipv4':'UseIPv4','ipv6':'UseIPv6'}
    if family not in strategies:
        raise ValueError('DNS family must be auto, ipv4 or ipv6')
    entries = resolvers(options)
    cfg = dict(servers=[], tag='g2g-dns', queryStrategy=strategies[family])
    if len(entries) == 1:
        cfg['servers'] = [entries[0]['wire']]
    else:
        cfg['disableFallbackIfMatch'] = True
        for row in entries[1:]:
            cfg['servers'].append(dict(address=row['wire'],domains=['domain:'+row['suffix']],skipFallback=True))
        cfg['servers'].append(entries[0]['wire'])
    return cfg


def domain(value):
    name = value.lower().removesuffix('.')
    if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
                                  for part in name.split('.')) or name.split('.')[-1].isdigit():
        raise ValueError('Invalid DNS name')
    return name


def resolvers(options):
    rows = []
    suffixes = []
    for key in ['server'] + [k for k in options if k.startswith('split.')]:
        suffix = '' if key == 'server' else domain(key[6:])
        if suffix:
            if len(suffixes) >= 16 or any(('.'+suffix).endswith('.'+x) or ('.'+x).endswith('.'+suffix) for x in suffixes):
                raise ValueError('Use up to 16 non-overlapping DNS suffixes')
            suffixes.append(suffix)
        url = options.get(key,'')
        match = re.fullmatch(r'(tcp|https|tls)://(\[[0-9a-fA-F:]+\]|[0-9.]+)(/dns-query)?',url)
        if not match or (match[1]=='https') != bool(match[3]):
            raise ValueError('DNS requires tcp://IP, tls://IP or https://IP/dns-query')
        ip = ipaddress.ip_address(match[2].strip('[]'))
        if not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            raise ValueError('DNS needs a public unicast IP')
        wire = 'tcp://' + match[2] + ':853' if match[1] == 'tls' else url
        rows.append(dict(suffix=suffix, url=url, wire=wire, ip=str(ip), scheme=match[1]))
    return rows


def dns_routes(options):
    entries = resolvers(options)
    routes, dots = [], []
    for row in entries:
        if row['scheme'] != 'tls' or row['ip'] in dots:
            continue
        tag = 'g2g-dot' if not dots else 'g2g-dot-'+str(len(dots))
        dots.append(row['ip'])
        route = dict(type='field',inboundTag=['g2g-dns'],outboundTag=tag)
        if len(entries) > 1:
            route.update(ip=[row['ip']],port='853')
        routes.append(route)
    if len(entries)>1 or not dots:
        routes.append(dict(type='field',inboundTag=['g2g-dns'],outboundTag='proxy'))
    return routes, dots


def compile_rules(text, parsed=None):
    parsed = parsed or parse(text)
    if parsed['errors']:
        raise ValueError('; '.join(parsed['errors']))
    rules = []
    resolve = 'dns' in parsed
    uses_dns = False
    if resolve:
        dns_config(parsed['dns'])
        rules.extend(dns_routes(parsed['dns'])[0])
    tags = {'DIRECT': 'direct', 'PROXY': 'proxy', 'REJECT': 'reject'}
    site_count = 0
    for r in parsed['rules']:
        k, v = r['kind'], r['value']
        rule = {'type': 'field', 'outboundTag': tags[r['action']]}
        if k in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
            prefix = {'DOMAIN': 'full:', 'DOMAIN-SUFFIX': 'domain:', 'DOMAIN-KEYWORD': 'plain:'}[k]
            rule['domain'] = [prefix + v]
        elif k == 'GEOSITE':
            site_count += 1
            if site_count > 24:
                raise ValueError('Up to 24 GEOSITE rules per session')
            rule['domain'] = ['geosite:'+v.lower()]
            rule['outboundTag'] = f"g2gs.{r['action']}.{r['line']}.{v.encode('ascii').hex()}"
        elif k in ('IP-CIDR', 'IP-CIDR6','GEOIP'):
            if resolve and 'no-resolve' in r['flags']:
                raise ValueError(f"line {r['line']}: DNS resolution conflicts with no-resolve")
            if not resolve and 'no-resolve' not in r['flags']:
                raise ValueError(f"line {r['line']}: add no-resolve or configure [DNS]")
            uses_dns = resolve
            rule['ip'] = ['geoip:' + v.lower() if k == 'GEOIP' else v]
        elif k == 'DST-PORT':
            rule['port'] = v
        elif k == 'NETWORK':
            rule['network'] = v
        elif k == 'FINAL':
            rule['network'] = 'tcp,udp'
        else:
            raise ValueError(f"line {r['line']}: {k} requires unsupported resolution or rule-set semantics")
        rules.append(rule)
        if k == 'FINAL':
            break
    if resolve and not uses_dns:
        raise ValueError('DNS requires GEOIP or IP-CIDR before FINAL')
    return {'domainStrategy': 'IPOnDemand' if resolve else 'AsIs', 'rules': rules}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('file', type=Path)
    args = p.parse_args()
    try:
        print(json.dumps(compile_rules(args.file.read_text(encoding='utf-8-sig')), indent=2))
    except (ValueError, OSError) as exc:
        p.exit(1, str(exc) + '\n')


if __name__ == '__main__':
    main()
