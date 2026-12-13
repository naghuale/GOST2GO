"""One reviewed snapshot. Never replace a profile, activate a route or print credentials."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
from profile_store import directory, valid

formats = runpy.run_path(str(Path(__file__).with_name('profile.py')))
LIMIT = 1048576


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(text):
    if len(text.encode()) > LIMIT:
        raise ValueError()
    text = text.strip().lstrip('\ufeff').strip()
    if not text.startswith(('[', '{', '"')) and '://' not in text:
        encoded = ''.join(text.split())
        text = base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True).decode('utf-8-sig').strip()
    if text.startswith(('[', '{')):
        items = json.loads(text, object_pairs_hook=formats['unique_keys'])
        if isinstance(items, dict):
            items = [items]
        lines = [item if isinstance(item, str) else json.dumps(item) for item in items]
    else:
        lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not 1 <= len(lines) <= 100:
        raise ValueError()
    result = {}
    for line in lines:
        outbound, info = formats['parse_profile'](line)
        host = valid(info['host'])
        key = '%s://%s:%d' % (info['kind'], host, info['port'])
        config = dict(inbounds=[dict(listen='127.0.0.1', port=19081, protocol='socks', settings=dict(udp=True))],
                      outbounds=[outbound])
        raw = json.dumps(config, sort_keys=True, indent=2, allow_nan=False).encode()
        if key in result and result[key][1] != raw:
            raise ValueError()
        result[key] = host, raw
    return result


def plan(root, feed, previous):
    folder = root/'profiles'
    if folder.is_symlink():
        raise ValueError()
    taken = {p.stem.lower() for p in folder.iterdir() if p.suffix.lower() in ('.vault','.json')} if folder.exists() else set()
    taken.update(valid(row["name"]).lower() for row in previous.values())
    rows, records, writes = [], {}, {}
    for key in list(feed) + sorted(set(previous) - set(feed)):
        old = previous.get(key)
        name = valid(old['name']) if old else ''
        path = folder/(name+'.json')
        if old and (os.path.lexists(folder/(name+'.vault')) or path.is_symlink() or
                    not path.is_file() or path.stat().st_size > LIMIT or digest(path.read_bytes()) != old['hash']):
            status = 'Conflict'
            records[key] = old
        elif key not in feed:
            status = 'Removed from group'
        else:
            host, raw = feed[key]
            if old and old['hash'] == digest(raw):
                status = 'Unchanged'
            else:
                status = 'Updated' if old else 'Added'
                name = host
                i = 1
                while name.lower() in taken:
                    i += 1
                    name = valid(host+'~'+str(i))
                taken.add(name.lower())
                writes[name] = raw
            records[key] = dict(name=name, hash=digest(raw))
        rows.append(dict(endpoint=key, name=name, status=status))
    return dict(rows=rows, records=records), writes


def process(root, request, validate):
    feed = decode(request['text'])
    result, writes = plan(root, feed, request['previous'])
    result['token'] = digest(json.dumps(result, sort_keys=True).encode())
    if 'token' not in request:
        return result
    if request['token'] != result['token']:
        raise ValueError()
    for raw in writes.values():
        validate(raw)
    folder = directory(root/'profiles')
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        created = []
        try:
            for name, raw in writes.items():
                target = folder/(name+'.json')
                source = Path(tmp)/name
                source.write_bytes(raw)
                source.chmod(0o600)
                if os.path.lexists(folder/(name+'.vault')):
                    raise ValueError()
                os.link(source, target)
                created.append((source, target))
        except Exception:
            for source, target in created:
                if target.exists() and source.samefile(target):
                    target.unlink()
            raise
    return result


def main():
    request = json.load(sys.stdin)
    root = engine.ROOT
    with (root/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        exe = None
        def validate(raw):
            nonlocal exe
            if exe is None:
                pin = json.loads((root/'xray/state.json').read_text())['pin']
                exe = engine.verified('xray', pin)
            subprocess.run([exe,'run','-test','-format','json','-config','stdin:'], input=raw,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=True)
        print(json.dumps(process(root, request, validate)))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit(1)
