"""Transactional live profile switch. Probe callback is explicit and may make a request."""
import json
import os
from pathlib import Path
import tempfile

import profile_store


class SwitchError(Exception):
    pass


def atomic_bytes(path, data):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.switch-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        stream = os.fdopen(fd, 'wb')
        fd = -1  # fdopen owns the descriptor, including on write failures.
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def switch(root, host, was_running, validate, probe, stop, start):
    root = Path(root)
    if not was_running:
        raise SwitchError('Start Xray before switching')
    if any((root/name).exists() for name in ('routing.conf', 'session-policy.json')):
        raise SwitchError('Remove custom routing before switching')
    profiles = profile_store.directory(root/'profiles')
    profile_store.unprotected(root, host)
    candidate = profiles/(profile_store.valid(host)+'.json')
    try:
        raw, obj = profile_store.read(candidate, host)
        old = (root/'xray.json').read_bytes()
        config = json.loads(old)
        marker = root/'active-profile.json'
        old_marker = marker.read_bytes() if marker.exists() else None
        if config['outbounds'][0]['protocol'] != 'blackhole':
            current_name = profile_store.active_name(root, config)
            if current_name.lower() == host.lower():
                raise SwitchError('Profile already active')
        if 'routing' in config or 'routing' in obj:
            raise SwitchError('Custom routing prevents a safe profile probe')
        if config.get('inbounds') != obj.get('inbounds'):
            raise SwitchError('Local listeners differ. Stop Xray before activation.')
        validate(raw)
        result = probe(raw)
        if not isinstance(result, dict) or not result.get('ip') or type(result.get('ms')) is not int:
            raise SwitchError('Profile probe failed')
        if (profile_store.read(candidate, host)[0] != raw or
                (root/'xray.json').read_bytes() != old or
                (marker.read_bytes() if marker.exists() else None) != old_marker or
                any((root/name).exists() for name in ('routing.conf', 'session-policy.json'))):
            raise SwitchError('Configuration changed during probe. Please retry.')
        atomic_bytes(root/'xray.previous.json', old)
    except SwitchError:
        raise
    except Exception:
        raise SwitchError('Profile validation or HTTPS check failed') from None

    try:
        stop()
    except Exception:
        raise SwitchError('Could not confirm Xray stopped. Check engine status.') from None
    try:
        atomic_bytes(root/'xray.json', raw)
        atomic_bytes(marker, json.dumps(host).encode())
        start()
        return dict(host=host, ip=result['ip'], ms=result['ms'])
    except Exception:
        try:
            stop()
            atomic_bytes(root/'xray.json', old)
            if old_marker is None:
                marker.unlink(missing_ok=True)
            else:
                atomic_bytes(marker, old_marker)
        except Exception:
            raise SwitchError('Rollback incomplete. Check Xray and xray.previous.json.') from None
        try:
            start()
        except Exception:
            raise SwitchError('Profile files restored. Previous Xray failed to restart.') from None
        raise SwitchError('Switch failed. Previous profile restored.') from None
