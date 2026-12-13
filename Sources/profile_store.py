"""Operations run under the engine lock. No network calls or credential output."""
import json
import os
from pathlib import Path
import re
import tempfile
import time
import uuid


def valid(host):
    if len(host)>250 or not re.fullmatch(r'[A-Za-z0-9.-]+(?:~[1-9][0-9]*)?', host) or host.split('~')[0] in ('.', '..'):
        raise ValueError('Invalid profile name')
    return host


def server(obj):
    ob = obj['outbounds'][0]
    rows = ob['settings'].get('vnext') or ob['settings'].get('servers')
    if len(obj['outbounds']) != 1 or len(rows) != 1:
        raise ValueError('Custom profile')
    return rows[0]


def directory(path):
    if path.is_symlink():
        raise ValueError('Unsafe directory')
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def read(path, host):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Invalid profile')
    raw = path.read_bytes()
    obj = json.loads(raw)
    if server(obj)['address'].lower() != host.split('~')[0].lower():
        raise ValueError('Name mismatch')
    return raw, obj


def archive(root, host, raw):
    folder = directory(root/'profile-archive')
    name = time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex
    target = directory(folder/name)/(valid(host)+'.json')
    with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if target.read_bytes() != raw:
        raise ValueError('Archive verification failed')
    return name


def unprotected(root, host):
    if os.path.lexists(directory(root/'profiles')/(valid(host)+'.vault')):
        raise ValueError('Restore the Keychain profile first')


def active_name(root, current):
    if current['outbounds'][0]['protocol'] == 'blackhole':
        return ''
    address = server(current)['address']
    try:
        key = valid(json.loads((root/'active-profile.json').read_text()))
        if '~' in key and read(root/'profiles'/(key+'.json'), key)[1] == current:
            return key
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        pass
    return address


def snapshot_existing(root, host):
    path = directory(root/'profiles')/(valid(host)+'.json')
    if path.is_symlink():
        raise ValueError('Invalid profile')
    if path.exists():
        archive(root, host, read(path, host)[0])


def duplicate(profiles, host, raw):
    base = host.split('~')[0]
    with tempfile.TemporaryDirectory(dir=profiles) as tmp:
        candidate = Path(tmp)/'copy'
        candidate.write_bytes(raw)
        candidate.chmod(0o600)
        for i in range(2, 10001):
            name = valid(f'{base}~{i}')
            if os.path.lexists(profiles/(name+'.vault')):
                continue
            try:
                os.link(candidate, profiles/(name+'.json'))
                return 'Created copy · '+name
            except FileExistsError:
                continue
    raise ValueError('Too many copies')


def perform(root, action, key, change, validate):
    profiles = directory(root/'profiles')
    if action == 'restore-profile':
        if not re.fullmatch(r'[0-9]{8}-[0-9]{6}-[a-f0-9]{32}', key):
            raise ValueError('Invalid archive')
        folder = directory(root/'profile-archive')/key
        if folder.is_symlink():
            raise ValueError('Invalid archive')
        source, = folder.glob('*.json')
        host = valid(source.stem)
    else:
        host = valid(key)
        source = profiles/(host+'.json')
    unprotected(root, host)
    target = profiles/(host+'.json')
    raw, obj = read(source, host)
    if 'expected' in change and raw != change['expected']:
        raise ValueError('Profile changed')
    if action == 'check-profile':
        validate(source)
        return 'Xray · JSON valid (offline)'
    if action == 'duplicate-profile':
        validate(source)
        return duplicate(profiles, host, raw)
    config = root/'xray.json'
    previous = config.read_bytes()
    current = json.loads(previous)
    active = active_name(root, current).lower() == host.lower()
    if active and action != 'bind-identity':
        raise ValueError('Select another profile first')
    if active and (config.is_symlink() or current != obj):
        raise ValueError('Active configuration differs from saved profile')
    if action == 'archive-profile':
        archive(root, host, raw)
        if read(source, host)[0] != raw:
            raise ValueError('Profile changed')
        source.unlink()
        return 'Profile archived'
    if action == 'restore-profile':
        validate(source)
        with tempfile.TemporaryDirectory(dir=profiles) as tmp:
            candidate = Path(tmp)/'restore'
            candidate.write_bytes(raw)
            candidate.chmod(0o600)
            os.link(candidate, target)  # Atomic, never overwrite a re-imported profile.
        return 'Profile restored · inactive'
    if action not in ('edit-profile', 'bind-identity'):
        raise ValueError('Unknown action')
    if type(change.get('port')) is int and 1 <= change['port'] <= 65535:
        server(obj)['port'] = change['port']
    elif 'outbound' in change:
        obj['outbounds'] = [change['outbound']]
        if server(obj)['address'].lower() != host.split('~')[0].lower():
            raise ValueError('Host must match')
    else:
        raise ValueError('Invalid update')
    with tempfile.TemporaryDirectory(dir=profiles) as tmp:
        candidate = Path(tmp)/'profile.json'
        candidate.write_text(json.dumps(obj, indent=2))
        candidate.chmod(0o600)
        validate(candidate)
        archive(root, host, raw)
        if read(target, host)[0] != raw:
            raise ValueError('Profile changed')
        if active:
            # Stage both replacements and rollback before publishing either file.
            staged = Path(tmp)/'next.json'
            rollback = Path(tmp)/'original.json'
            for path, content in ((staged, candidate.read_bytes()), (rollback, raw)):
                path.write_bytes(content)
                path.chmod(0o600)
            if config.is_symlink() or config.read_bytes() != previous:
                raise ValueError('Active configuration changed')
            os.replace(candidate, target)
            try:
                os.replace(staged, config)
            except OSError:
                os.replace(rollback, target)
                raise
            return 'Certificate saved · active profile ready for next start'
        os.replace(candidate, target)
    return 'Profile updated · previous version archived'
