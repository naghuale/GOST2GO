"""Generate an explicit, loss-checked export from one supported outbound."""
import base64
import copy
import json
from pathlib import Path
import runpy
import sys
from urllib.parse import quote, urlencode

formats = runpy.run_path(str(Path(__file__).with_name('profile.py')))


def uri_for(ob):
    proto = ob['protocol']
    row = (ob['settings'].get('servers') or ob['settings'].get('vnext'))[0]
    user = (row.get('users') or [{}])[0]
    if proto == 'shadowsocks':
        token = base64.urlsafe_b64encode((row['method']+':'+row['password']).encode()).decode().rstrip('=')
        result = f"ss://{token}@{row['address']}:{row['port']}"
    elif proto == 'vmess':
        stream = ob['streamSettings']
        net = stream.setdefault('network','tcp')
        tls = stream.setdefault('tlsSettings',{})
        if tls.get('allowInsecure') is False:
            del tls['allowInsecure']
        sni = tls.setdefault('serverName',row['address'])
        data = dict(v='2',add=row['address'],port=str(row['port']),id=user['id'],aid='0',
                    scy=user['security'],net=net,type='none',tls='tls',sni=sni,
                    alpn=','.join(tls.get('alpn',[])),fp=tls.get('fingerprint',''))
        if net == 'ws':
            ws = stream.setdefault('wsSettings',{})
            data.update(host=ws.setdefault('host',sni),path=ws.setdefault('path','/'))
        result = 'vmess://'+base64.b64encode(json.dumps(data,separators=(',',':')).encode()).decode()
    else:
        return legacy_uri(ob,proto,row,user)
    if formats['outbound'](result) != ob:
        raise ValueError('Lossy conversion')
    return result


def legacy_uri(ob,proto,row,user):
    query = {}
    if proto == 'trojan':
        auth = quote(row['password'], safe='')+'@'
    elif proto == 'vless':
        auth = quote(user['id'], safe='')+'@'
        query['encryption'] = 'none'
    elif user:
        auth = quote(user['user'], safe='')+':'+quote(user['pass'], safe='')+'@'
    else:
        auth = ''
    scheme = {'http':'https', 'socks':'socks5'}.get(proto, proto)
    if proto != 'socks':
        stream = ob['streamSettings']
        net = stream.get('network','tcp')
        tls = stream.get('tlsSettings',{})
        query.update(security='tls', type=net)
        if tls.get('serverName'):
            query['sni'] = tls['serverName']
        if tls.get('fingerprint'):
            query['fp'] = tls['fingerprint']
        if tls.get('alpn'):
            query['alpn'] = ','.join(tls['alpn'])
        if net in ('ws','xhttp'):
            query.update(stream.get(net+'Settings',{}))
    result = f"{scheme}://{auth}{row['address']}:{row['port']}"
    if query:
        result += '?'+urlencode(query, quote_via=quote)
    # Compare using the defaults of the supported Xray profile subset.
    if proto != 'socks':
        stream.setdefault('network', 'tcp')
        tls = stream.setdefault('tlsSettings', {})
        if tls.get('allowInsecure') is False:
            del tls['allowInsecure']
        tls.setdefault('serverName', row['address'])
        if net in ('ws', 'xhttp'):
            options = stream.setdefault(net+'Settings', {})
            options.setdefault('path', '/')
            options.setdefault('host', tls['serverName'])
            if net == 'xhttp':
                options.setdefault('mode', 'auto')
    if formats['outbound'](result) != ob:
        raise ValueError('Lossy conversion')
    return result


def package(raw):
    obj = json.loads(raw, object_pairs_hook=formats['unique_keys'])
    if 'gostMulti' in obj: raise ValueError('Bridge credentials are local only')
    if len(obj['outbounds']) != 1:
        raise ValueError()
    # Do not export local listeners, routing, logs, or other application state.
    ob, preview = formats['parse_profile'](json.dumps(obj['outbounds'][0], ensure_ascii=False))
    result = dict(host=preview['host'], outbound=json.dumps(ob, ensure_ascii=False, separators=(',',':')))
    # A transport URI cannot carry a client identity. Keep full JSON separate.
    identity = ob.get('streamSettings', {}).get('tlsSettings', {}).pop('certificates', None)
    result['requiresIdentity'] = bool(identity)
    try:
        result['uri'] = uri_for(copy.deepcopy(ob))
    except (ValueError, KeyError, TypeError):
        # uri_for normalizes defaults. Only serialize the original transport here.
        result['qrJSON'] = json.dumps(ob, ensure_ascii=True, separators=(',', ':'))
    return result


if __name__ == '__main__':
    try:
        print(json.dumps(package(sys.stdin.buffer.read(1048577))))
    except Exception:
        sys.exit(1)
