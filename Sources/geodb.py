"""Read only GeoIPList / GeoIP / CIDR fields from the pinned Xray database."""
import hashlib
import json
import re


def number(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data):
            break
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('Invalid GeoIP integer')


def fields(data):
    pos = 0
    while pos < len(data):
        tag, pos = number(data, pos)
        value, pos = number(data, pos)
        if tag & 7 == 2:
            end = pos + value
            if end > len(data):
                raise ValueError('Truncated GeoIP field')
            value = data[pos:end]
            pos = end
        elif tag & 7:
            raise ValueError('Unsupported GeoIP data')
        yield tag, value


class GeoDB:
    def __init__(self, directory):
        path = directory/'geoip.dat'
        manifest = json.loads((directory/'hash.json').read_bytes())
        if path.is_symlink() or path.stat().st_size > 200000000:
            raise ValueError('Invalid geoip.dat')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest.get('geoip.dat'):
            raise ValueError('Unverified geoip.dat')
        self.groups = {}
        for tag, group in fields(memoryview(data)):
            if tag != 10:
                continue
            key = next((bytes(v).decode('ascii').upper() for t,v in fields(group) if t == 10), '')
            if re.fullmatch('[A-Z0-9][A-Z0-9_@-]{0,63}', key):
                if key in self.groups:
                    raise ValueError('Duplicate GeoIP group')
                self.groups[key] = group

    def contains(self, code, ip):
        size = len(ip.packed)
        address = int(ip)
        for tag, item in fields(self.groups[code]):
            if tag == 24 and item:
                raise ValueError('Unsupported inverse GeoIP group')
            if tag != 18:
                continue
            cidr = dict(fields(item))
            raw, prefix = cidr.get(10, b''), cidr.get(16, 0)
            if len(raw) != size:
                continue
            if prefix > 8 * size:
                raise ValueError('Invalid GeoIP prefix')
            if (address ^ int.from_bytes(raw, 'big')) >> (8 * size - prefix) == 0:
                return True
        return False

    def require(self, routing):
        for rule in routing['rules']:
            for target in rule.get('ip', []):
                if target.startswith('geoip:') and target[6:].upper() not in self.groups:
                    raise ValueError('Missing GeoIP group in pinned Xray: ' + target[6:].upper())
