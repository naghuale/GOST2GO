"""Convert a single explicitly imported client link. Never echo credentials."""
from urllib.parse import urlsplit,unquote,parse_qs
from uuid import UUID
import re, json, base64

CIPHERS = ('aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305')


def decoded(token):
    return base64.b64decode(token + '=' * (-len(token) % 4), altchars=b'-_', validate=True).decode('utf-8')


def shadowsocks(token):
    # SIP002, plus legacy Base64(method:password@address:port).
    if '?' in token:
        raise ValueError()
    if '@' not in token:
        token = decoded(token)
        plain = True
    else:
        plain = False
    auth, sep, endpoint = token.rpartition('@')
    if not sep or not re.fullmatch(r'[A-Za-z0-9.-]+:[0-9]+/?', endpoint):
        raise ValueError()
    if not plain:
        auth = unquote(auth, errors='strict')
        if ':' not in auth:
            auth = decoded(auth)
    method, _, password = auth.partition(':')
    address, port = endpoint.rstrip('/').split(':')
    return json_outbound(dict(protocol='shadowsocks', settings=dict(servers=[
        dict(address=address.lower(), port=int(port), method=method, password=password)])))


def vmess(token):
    data = json.loads(decoded(token), object_pairs_hook=unique_keys)
    return vmess_object(data)


def vmess_object(data):
    fields(data, 'v ps add port id aid scy net type host path tls sni alpn fp allowInsecure')
    if data.get('allowInsecure') is False:
        data.pop('allowInsecure')
    if any(type(x) not in (str,int) for x in data.values()):
        raise ValueError()
    if (str(data.get('v','2')) != '2' or str(data.get('aid',0)) != '0'
            or data.get('type','none') not in ('','none') or data.get('tls') != 'tls'
            or str(data.get('allowInsecure',0)).lower() not in ('0','false')):
        raise ValueError()
    host = data['add'].lower()
    network = data.get('net') or 'tcp'
    if network not in ('tcp','ws') or (network == 'tcp' and (data.get('host') or data.get('path') not in (None,'','/'))):
        raise ValueError()
    tls = dict(serverName=data.get('sni') or data.get('host') or host)
    if data.get('alpn'):
        tls['alpn'] = data['alpn'].split(',')
    if data.get('fp'):
        tls['fingerprint'] = data['fp']
    stream = dict(network=network, security='tls', tlsSettings=tls)
    if network == 'ws':
        stream['wsSettings'] = dict(host=data.get('host') or tls['serverName'], path=data.get('path') or '/')
    user = dict(id=data['id'], security=data.get('scy') or 'auto')
    server = dict(address=host,port=int(data['port']),users=[user])
    return json_outbound(dict(protocol='vmess',settings=dict(vnext=[server]),streamSettings=stream))


def outbound(uri):
    uri = uri.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in uri):
        raise ValueError()
    if uri.lower().startswith('ss://'):
        return shadowsocks(uri[5:].split('#',1)[0])
    if uri.lower().startswith('vmess://'):
        return vmess(uri[8:].split('#',1)[0])
    u=urlsplit(uri)
    host=u.hostname
    if not host or not u.port or u.path not in ('','/'):raise ValueError()
    args=parse_qs(u.query)
    if any(len(values) != 1 for values in args.values()):
        raise ValueError()
    def get(k,default=''):return args.get(k,[default])[0]
    user=unquote(u.username or '')
    pwd=unquote(u.password or '')
    if any(get(k) not in ('','0','false') for k in ('allowInsecure','insecure','skip-cert-verify')):raise ValueError()
    if set(args)-{'type','security','sni','host','path','fp','alpn','encryption','mode','allowInsecure','insecure','skip-cert-verify'}:raise ValueError()
    server={'address':host,'port':u.port}
    if u.scheme in ('socks', 'socks5'):
        if args or (pwd and not user) or (user and not pwd):
            raise ValueError()
        if user:
            server['users']=[{'user':user,'pass':pwd}]
        return dict(protocol='socks',settings={'servers':[server]})
    network=get('type','tcp')
    if network not in ('tcp','ws','xhttp') or get('security','tls')!='tls':raise ValueError()
    tls={'serverName':get('sni',host)}
    if get('alpn'):tls['alpn']=get('alpn').split(',')
    if get('fp'):tls['fingerprint']=get('fp')
    stream={'network':network,'security':'tls','tlsSettings':tls}
    if network=='ws':stream['wsSettings']={'path':get('path','/'),'host':get('host',tls['serverName'])}
    if network=='xhttp':stream['xhttpSettings']={'path':get('path','/'),'host':get('host',tls['serverName']),'mode':get('mode','auto')}
    if u.scheme=='vless':
        if get('encryption','none')!='none':raise ValueError()
        server['users']=[{'id':str(UUID(user)),'encryption':'none'}]
        return dict(protocol='vless',settings={'vnext':[server]},streamSettings=stream)
    if u.scheme=='trojan' and user and not pwd:server['password']=user
    elif u.scheme=='https' and network=='tcp':
        if user:server['users']=[{'user':user,'pass':pwd}]
    else:raise ValueError()
    return dict(protocol='http' if u.scheme=='https' else 'trojan',settings={'servers':[server]},streamSettings=stream)


def unique_keys(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError()
    return result


def fields(obj, allowed):
    if not isinstance(obj, dict) or set(obj) - set(allowed.split()):
        raise ValueError()


def pem(value, labels):
    if not isinstance(value, str) or len(value.encode('utf-8')) > 32768 or '\x00' in value:
        raise ValueError()
    lines = value.strip().replace('\r\n', '\n').splitlines()
    label = next((name for name in labels if len(lines) >= 3 and
                  lines[0] == '-----BEGIN '+name+'-----' and
                  lines[-1] == '-----END '+name+'-----'), None)
    if label is None:
        raise ValueError()
    payload = ''.join(lines[1:-1])
    if not payload or not re.fullmatch(r'[A-Za-z0-9+/=]+', payload):
        raise ValueError()
    decoded = base64.b64decode(payload, validate=True)
    if len(decoded) < 64:
        raise ValueError()


def inline_certificates(value):
    # Accept a single identity and certificate chain as inline PEM arrays only.
    # File references are deliberately excluded to prevent imported profiles
    # from asking Xray to read arbitrary local files.
    if not isinstance(value, list) or len(value) != 1:
        raise ValueError()
    entry = value[0]
    fields(entry, 'certificate key')
    certs, keys = entry.get('certificate'), entry.get('key')
    if not isinstance(certs, list) or not 1 <= len(certs) <= 8:
        raise ValueError()
    if not isinstance(keys, list) or len(keys) != 1:
        raise ValueError()
    for certificate in certs:
        pem(certificate, ('CERTIFICATE',))
    pem(keys[0], ('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'))
    return value


def json_outbound(obj):
    # Extract only an outbound. Never adopt listeners, files, rules or DNS from a paste.
    if 'outbounds' in obj:
        if not isinstance(obj['outbounds'], list) or len(obj['outbounds']) != 1:
            raise ValueError()
        obj = obj['outbounds'][0]
    fields(obj, 'protocol settings streamSettings tag')
    obj.pop('tag', None)
    proto = obj['protocol']
    if proto not in ('vless', 'trojan', 'http', 'socks', 'shadowsocks', 'vmess'):
        raise ValueError()
    key = 'vnext' if proto in ('vless','vmess') else 'servers'
    fields(obj['settings'], key)
    rows = obj['settings'][key]
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError()
    row = rows[0]
    if proto == 'shadowsocks':
        fields(row, 'address port method password')
        password = row.get('password')
        if ('streamSettings' in obj or row.get('method') not in CIPHERS or not isinstance(password,str)
                or not password or any(ord(c) < 32 or ord(c) == 127 for c in password)):
            raise ValueError()
        return obj
    fields(row, 'address port password' if proto == 'trojan' else 'address port users')
    if proto == 'trojan':
        if not isinstance(row.get('password'), str) or not row['password']:
            raise ValueError()
    elif proto in ('vless','vmess') or 'users' in row:
        users = row['users']
        if not isinstance(users, list) or len(users) != 1:
            raise ValueError()
        user = users[0]
        if proto == 'vmess':
            fields(user, 'id security alterId')
            if type(user.get('alterId',0)) != int or user.pop('alterId',0) != 0:
                raise ValueError()
            user['id'] = str(UUID(user['id']))
            if user.setdefault('security','auto') not in ('auto','aes-128-gcm','chacha20-poly1305'):
                raise ValueError()
        elif proto == 'vless':
            fields(user, 'id encryption')
            user['id'] = str(UUID(user['id']))
            if user.get('encryption') != 'none':
                raise ValueError()
        else:
            fields(user, 'user pass')
            if not all(isinstance(user[k], str) for k in ('user', 'pass')):
                raise ValueError()
    if proto == 'socks':
        if 'streamSettings' in obj:
            raise ValueError()
        return obj
    stream = obj['streamSettings']
    network = stream.get('network', 'tcp')
    if network not in ('tcp','ws','xhttp') or stream.get('security') != 'tls':
        raise ValueError()
    if proto == 'vmess' and network not in ('tcp','ws'):
        raise ValueError()
    transport = network+'Settings' if network != 'tcp' else ''
    fields(stream, 'security network tlsSettings '+transport)
    tls = stream.get('tlsSettings', {})
    fields(tls, 'serverName fingerprint alpn allowInsecure certificates')
    if tls.get('allowInsecure', False) is not False:
        raise ValueError()
    if proto == 'vmess':
        for value in [tls.get('serverName',row['address']),tls.get('fingerprint','default')]:
            if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}',value):
                raise ValueError()
        if 'alpn' in tls and (not isinstance(tls['alpn'],list) or not all(
                x in ('h2','http/1.1','http/1.0','h3') for x in tls['alpn'])):
            raise ValueError()
        if network == 'ws':
            ws = stream.get('wsSettings',{})
            fields(ws,'host path')
            if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,253}',ws.get('host',row['address'])) or not re.fullmatch(r'/[^\x00-\x20\x7f]*',ws.get('path','/')):
                raise ValueError()
    if 'certificates' in tls:
        tls['certificates'] = inline_certificates(tls['certificates'])
    if transport:
        fields(stream.get(transport, {}), 'path host mode')
    return obj


def parse_profile(text):
    text = text.strip().lstrip('\ufeff').strip()
    if not text or len(text.encode()) > 65536:
        raise ValueError()
    if text.startswith(('{', '"')):
        value = json.loads(text, object_pairs_hook=unique_keys)
        if isinstance(value, dict) and set(value) == {'uri'}:
            value = value['uri']
        if isinstance(value,dict) and {'add','port','id','tls'} <= set(value):
            ob = vmess_object(value)
        else:
            ob = outbound(value) if isinstance(value, str) else json_outbound(value)
    else:
        ob = outbound(text)
    settings = ob['settings']
    row = (settings.get('servers') or settings.get('vnext'))[0]
    host = row['address']
    if not re.fullmatch(r'[A-Za-z0-9.-]{1,250}', host) or host in ('.','..'):
        raise ValueError()
    if type(row['port']) != int or not 1 <= row['port'] <= 65535:
        raise ValueError()
    row['address'] = host.lower()
    return ob, dict(host=row['address'], port=row['port'], kind=ob['protocol'])


if __name__ == '__main__':
    import sys
    try:
        text = sys.stdin.read(65537)
        if len(text) > 65536:
            raise ValueError()
        ob, preview = parse_profile(text)
        row = (ob['settings'].get('servers') or ob['settings'].get('vnext'))[0]
        preview.update(transport=ob.get('streamSettings', {}).get('network', 'tcp'),
                       hasCredentials=bool(row.get('users') or row.get('password') or
                                           ob.get('streamSettings', {}).get('tlsSettings', {}).get('certificates')))
        print(json.dumps(preview))
    except Exception:
        sys.exit(1)
