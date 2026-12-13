"""Build a TCP session from two saved profiles without altering either."""
import json
from pathlib import Path
import runpy
import profile_store as store

parse = runpy.run_path(str(Path(__file__).with_name('profile.py')))['parse_profile']


def compose(root, cfg, entry, version, exit_profile=None):
    if exit_profile is not None:
        store.unprotected(root, exit_profile)
        _, cfg = store.read(root/'profiles'/(store.valid(exit_profile)+'.json'),exit_profile)
        if entry.lower() == exit_profile.lower():
            raise ValueError('Choose two different profiles')
    if version != '26.11.9':
        raise ValueError('Chain requires Xray 26.11.9')
    if any((root/name).exists() for name in ('routing.conf','session-policy.json')):
        raise ValueError('Remove custom routing before using a chain')
    if set(cfg) - {'inbounds','outbounds','log'}:
        raise ValueError('Chain requires a standard Xray configuration')
    local, = cfg['inbounds']
    if (local.get('listen'),local.get('port'),local.get('protocol')) != ('127.0.0.1',19081,'socks'):
        raise ValueError('Chain requires local SOCKS on 19081')
    exit_name = store.active_name(root,cfg)
    if not exit_name or entry.lower() == exit_name.lower():
        raise ValueError('Choose a different entry and exit')
    store.unprotected(root,entry)
    _, first = store.read(root/'profiles'/(store.valid(entry)+'.json'),entry)
    if 'routing' in first:
        raise ValueError('Entry has custom routing')
    outputs = []
    for source in (cfg,first):
        ob, = source['outbounds']
        clean, _ = parse(json.dumps(ob,ensure_ascii=False))
        if clean.get('streamSettings',{}).get('network','tcp') != 'tcp':
            raise ValueError('Only TCP transports are supported in chains')
        outputs.append(clean)
    end, start = outputs
    def endpoint(ob):
        row = store.server(dict(outbounds=[ob]))
        return row['address'],row['port']
    if endpoint(start) == endpoint(end):
        raise ValueError('Duplicate chain endpoint')
    start['tag'] = 'g2g-entry'
    end['tag'] = 'g2g-exit'
    end.setdefault('streamSettings',{})['sockopt'] = dict(dialerProxy=start['tag'])
    local.setdefault('settings',{})['udp'] = False
    cfg['outbounds'] = outputs
    return cfg
