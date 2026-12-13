"""Decode a client identity locally. Password and profile travel only through pipes."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

parse = runpy.run_path(str(Path(__file__).with_name('profile.py')))['parse_profile']


def openssl(data, *args, password=None):
    cmd = ['/usr/bin/openssl', *args]
    fds = ()
    if password is not None:
        secret = password.encode()
        if len(secret) > 1024 or any(c in secret for c in (0, 10, 13)):
            raise ValueError()
        rd, wr = os.pipe()
        with os.fdopen(wr, 'wb') as stream:
            stream.write(secret + b'\n')
        fds = (rd,)
        cmd.extend(['-passin', 'fd:'+str(rd)])
    try:
        return subprocess.run(cmd, input=data, pass_fds=fds, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=6).stdout
    finally:
        for fd in fds:
            os.close(fd)


def attach(source, files, password, expected=None, preview=False, stored=None):
    original = json.loads(source)
    ob, _ = parse(source)
    if 'tag' in original:
        ob['tag'] = original['tag']
    stream = ob['streamSettings']
    tls = stream.setdefault('tlsSettings', {})
    if stored is not None:
        files = [None]
    if stream['security'] != 'tls' or not 1 <= len(files) <= 2:
        raise ValueError()
    protected = False
    certs, keys = [], []
    for name in files:
        if stored is not None:
            data = ('\n'.join(stored['certificate'] + stored['key'])).encode()
            if len(data) > 65536:
                raise ValueError()
        else:
            path = Path(name)
            if path.is_symlink() or not path.is_file():
                raise ValueError()
            with path.open('rb') as f:
                data = f.read(1048577)
            if not 0 < len(data) <= 1048576:
                raise ValueError()
            ext = path.suffix.lower()
            if ext in ('.p12', '.pfx'):
                if len(files) != 1:
                    raise ValueError()
                protected = True
                data = openssl(data, 'pkcs12', '-nodes', password=password)
            elif b'-----BEGIN ' not in data:
                if ext in ('.der', '.cer', '.crt'):
                    data = openssl(data, 'x509', '-inform', 'DER')
                elif ext in ('.key', '.pk8'):
                    protected = None
                    data = openssl(data, 'pkey', '-inform', 'DER', password=password)
                else:
                    raise ValueError()
        blocks = re.findall(rb'-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----', data, re.S)
        if not blocks or len(blocks) != data.count(b'-----BEGIN '):
            raise ValueError()
        for label, body in blocks:
            block = b'-----BEGIN '+label+b'-----'+body+b'-----END '+label+b'-----\n'
            if label == b'CERTIFICATE' and len(certs) < 8:
                certs.append(openssl(block, 'x509'))
            elif label.endswith(b'PRIVATE KEY') and not keys:
                if b'ENCRYPTED' in block:
                    protected = True
                keys.append(openssl(block, 'pkey', password=password))
            else:
                raise ValueError()
    if not keys:
        raise ValueError('missing-key')
    if not certs:
        raise ValueError('missing-cert')
    key, = keys
    public = openssl(key, 'pkey', '-pubout', password='')
    matches = [c for c in certs if openssl(c, 'x509', '-pubkey', '-noout') == public]
    if len(matches) != 1:
        raise ValueError('mismatch')
    leaf = matches[0]
    certs.remove(leaf)
    digest = hashlib.sha256(b''.join([leaf, *certs])).hexdigest()
    if stored is not None:
        digest = hashlib.sha256(''.join(stored['certificate']).encode()).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError('Certificate changed. Check files again.')
    tls['certificates'] = [dict(certificate=[c.decode() for c in [leaf, *certs]], key=[key.decode()])]
    if stored is not None:
        tls['certificates'] = [stored]
    result = json.dumps(ob, ensure_ascii=False, separators=(',', ':'))
    parse(result)
    if preview:
        return dict(digest=digest, protected=protected)
    return result


if __name__ == '__main__':
    try:
        req = json.load(sys.stdin)
        source = json.dumps(parse('https://preview.invalid:443')[0])
        if req.get('prepare') is True:
            ob = attach(source, req['files'], req['password'], expected=req['digest'])
            print(json.dumps(dict(outbounds=[json.loads(ob)])))
        else:
            print(json.dumps(attach(source, req['files'], req['password'], preview=True)))
    except subprocess.CalledProcessError:
        print('Cannot decode file. Check passphrase and certificate format.')
        sys.exit(1)
    except Exception as error:
        print({'missing-key':'Certificate read. Add the private key.',
               'missing-cert':'Key read. Add the certificate.',
               'mismatch':'No unique certificate matches this key.'}.get(
                   str(error), 'Check file access, size and format. Use one bundle or a certificate and key.'))
        sys.exit(1)


