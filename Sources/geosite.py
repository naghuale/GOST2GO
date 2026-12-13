"""Offline GeoSiteList reader for the pinned Xray database."""
import hashlib
import json
import re
import signal
from functools import lru_cache

from geodb import fields

CODE = re.compile(r'[A-Z0-9][A-Z0-9_!.-]{0,62}')


@lru_cache(maxsize=2048)
def pattern(value):
    return re.compile(value, re.ASCII)


class SiteDB:
    def __init__(self, directory):
        path = directory/'geosite.dat'
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 64000000:
            raise ValueError('Invalid geosite.dat')
        data = path.read_bytes()
        manifest = json.loads((directory/'hash.json').read_bytes())
        if hashlib.sha256(data).hexdigest() != manifest.get('geosite.dat'):
            raise ValueError('Unverified geosite.dat')
        self.groups = {}
        for tag, group in fields(memoryview(data)):
            if tag != 10:
                continue
            key = next((bytes(v).decode('ascii').upper() for t,v in fields(group) if t == 10), '')
            if not CODE.fullmatch(key) or key in self.groups:
                raise ValueError('Invalid GEOSITE category')
            self.groups[key] = group
        if not self.groups:
            raise ValueError('Empty geosite.dat')

    def require(self, routing):
        for rule in routing['rules']:
            for target in rule.get('domain',[]):
                if target.startswith('geosite:') and target[8:].upper() not in self.groups:
                    raise ValueError('Unknown GEOSITE category: '+target[8:].upper())

    def match(self, code, host):
        for tag, entry in fields(self.groups[code]):
            if tag != 18:
                continue
            kind, value = 0, None
            for key, raw in fields(entry):
                if key == 8:
                    kind = raw
                elif key == 18:
                    value = bytes(raw).decode('utf-8')
            if not value or kind not in (0,1,2,3):
                raise ValueError('Invalid GEOSITE entry')
            if kind == 1:
                try:
                    if pattern(value).search(host):
                        return 'REGEX'
                except re.error as exc:
                    raise ValueError('Unsupported GEOSITE pattern') from exc
            else:
                value = value.lower()
                if kind == 0 and value in host:
                    return 'KEYWORD'
                if kind == 2 and (host == value or host.endswith('.'+value)):
                    return 'SUFFIX'
                if kind == 3 and host == value:
                    return 'FULL'
        return None

    def search(self, name):
        from rulecompile import domain
        host = domain(name)
        return {key:hit for key in self.groups if (hit := self.match(key,host))}


def pinned():
    import engine
    version = json.loads((engine.ROOT/'xray/state.json').read_bytes())['pin']
    if not re.fullmatch(r'\d+\.\d+\.\d+',version):
        raise ValueError('Pin Xray first')
    return SiteDB(engine.ROOT/'xray'/version)


def limit_search():
    # The short-lived UI helper must not hang on a pathological regex.
    def expired(*_):
        raise ValueError('GEOSITE lookup timed out')
    signal.signal(signal.SIGALRM,expired)
    signal.alarm(12)
