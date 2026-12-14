"""One disposable, authenticated Xray SOCKS listener per explicit profile test."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import subprocess
import sys
import time
import tempfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
import link_quality
from telemetry import HOST, owner, parse_response

formats = runpy.run_path(str(Path(__file__).with_name('profile.py')))
ENDPOINT = 'https://api.ipify.org'


class Failure(Exception):
    pass


def configuration(raw, port, password):
    source = json.loads(raw, object_pairs_hook=formats['unique_keys'])
    if 'gostMulti' in source:
        import multi
        multi.require_bridge(source)
    # Discard all saved listeners, DNS, logs, API and routing. No direct outbound.
    if len(source['outbounds']) != 1:
        raise ValueError()
    outbound, _ = formats['parse_profile'](json.dumps(source['outbounds'][0], ensure_ascii=False))
    settings = dict(auth='password', accounts=[dict(user='probe', **{'pass': password})], udp=False)
    return dict(log=dict(loglevel='none'),
                inbounds=[dict(listen=HOST, port=port, protocol='socks', settings=settings)],
                outbounds=[outbound])


@contextmanager
def child(args, **options):
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.DEVNULL, **options)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        proc.stdin.close()
        if proc.stdout:
            proc.stdout.close()


def guard(proc, exe, port):
    if proc.poll() is not None or owner(f'{HOST}:{port}', exe) != proc.pid:
        raise Failure('listener')


UPLOAD_URL = 'https://speed.cloudflare.com/__up'
UPLOAD_SIZE = 1024 * 1024
SIZE = 4 * 1024 * 1024
SPEED_URL = 'https://speed.cloudflare.com/__down?bytes=' + str(SIZE)


def speed_result(output):
    import math
    status, length, verified, first, total = output.split()
    first, total = float(first), float(total)
    if (status != '200' or verified != '0' or int(length) != SIZE
            or not math.isfinite(first) or not 0 < first <= total <= 30):
        raise ValueError()
    return dict(mbps=SIZE*8/total/1e6, ms=round(first*1000))


def request(port, password, cancelled, speed=False, upload=None):
    args = ['/usr/bin/curl', '-q', '--config', '-', '--silent', '--fail', '--proto', '=https',
            '--proxy', f'socks5h://{HOST}:{port}', '--noproxy', '', '--connect-timeout', '4',
            '--max-time', '8', '--max-filesize', '128', '--write-out',
            '\\n%{http_code} %{time_total} %{time_appconnect}', ENDPOINT]
    if upload:
        args = args[:args.index('--max-time')] + [
            '--max-time', '20', '--max-filesize', '65536', '--output', '/dev/null',
            '--header', 'Expect:', '--header', 'Content-Type: application/octet-stream',
            '--data-binary', '@'+upload, '--write-out',
            '%{http_code} %{size_upload} %{ssl_verify_result} %{time_total}', UPLOAD_URL]
    elif speed:
        args = args[:args.index('--max-time')] + [
            '--max-time', '30', '--max-filesize', str(SIZE), '--output', '/dev/null',
            '--write-out', '%{http_code} %{size_download} %{ssl_verify_result} %{time_starttransfer} %{time_total}',
            SPEED_URL]
    with child(args, stdout=subprocess.PIPE, env={'LC_ALL':'C'}) as curl:
        curl.stdin.write(f'proxy-user = "probe:{password}"\n'.encode())
        curl.stdin.close()
        deadline = time.monotonic() + (21 if upload else 31 if speed else 9)
        while curl.poll() is None:
            if cancelled():
                raise Failure('cancelled')
            if time.monotonic() > deadline:
                raise Failure('timeout')
            time.sleep(.05)
        if curl.returncode:
            raise Failure({28:'timeout', 35:'tls', 60:'tls', 22:'http', 63:'download' if speed else 'response'}.get(curl.returncode, 'connection'))
        try:
            output = curl.stdout.read(256).decode("ascii")
            if upload:
                status, length, verified, duration = output.split()
                seconds = float(duration)
                if (not 200 <= int(status) < 300 or int(length) != UPLOAD_SIZE
                        or verified != '0' or not 0 < seconds <= 20):
                    raise ValueError()
                return UPLOAD_SIZE * 8 / seconds / 1e6
            if speed:
                return speed_result(output)
            result = parse_response(output)
            result.pop("tlsMS", None)
            return result
        except (ValueError, OverflowError):
            raise Failure('download' if speed else 'response') from None


def measure(raw, exe, cancelled, speed=False):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    password = secrets.token_hex(24)
    try:
        config = configuration(raw, port, password)
        exe = engine.runtime_exe(exe, config)
        udp = link_quality.inbound(config) if speed else None
    except Exception:
        raise Failure('profile') from None
    if cancelled():
        raise Failure('cancelled')
    with child([exe, 'run', '-format', 'json', '-config', 'stdin:'], cwd=exe.parent,
               stdout=subprocess.DEVNULL, env={'NO_PROXY':'*'}) as proc:
        proc.stdin.write(json.dumps(config).encode())
        proc.stdin.close()
        deadline = time.monotonic() + 3
        while True:
            if cancelled():
                raise Failure('cancelled')
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise Failure('listener')
            try:
                guard(proc, exe, port)
                break
            except subprocess.CalledProcessError:
                time.sleep(.04)  # lsof has no match yet
        if cancelled():
            raise Failure('cancelled')
        result = request(port, password, cancelled, speed)
        if speed:
            try:
                with tempfile.NamedTemporaryFile() as body:
                    body.write(secrets.token_bytes(UPLOAD_SIZE))
                    body.flush()
                    result['upload'] = request(port,password,cancelled,upload=body.name)
            except (Failure, OSError):
                if cancelled():
                    raise Failure('cancelled')
                result['uploadFailed'] = True
            try:
                result.update(link_quality.probe(udp,cancelled))
            except OSError:
                pass
            if cancelled():
                raise Failure('cancelled')
        guard(proc, exe, port)
        return result


def guarded_speed(payload, exe, cancelled):
    import base64
    import full_tun
    active, alternate, index = json.loads(payload)
    profiles = [base64.b64decode(item, validate=True) for item in (active,alternate)]
    if type(index) is not int or index not in (0,1) or any(len(item)>1048576 for item in profiles):
        raise Failure('profile')

    def validate():
        current = json.loads((engine.ROOT/'xray.json').read_bytes())
        if current['outbounds'] != json.loads(profiles[0])['outbounds']:
            raise Failure('guard')
        full_tun.verify_pair(profiles[1])
    validate()
    result = measure(profiles[index], exe, cancelled, speed=True)
    validate()
    return result


def main():
    parent = os.getppid()
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    smart = sys.argv[1:] == ['guard-speed']
    limit = 3000000 if smart else 1048576
    raw = sys.stdin.buffer.read(limit+1)
    if len(raw) > limit:
        raise Failure('profile')
    try:
        pin = json.loads((engine.ROOT/'xray'/'state.json').read_text())['pin']
        exe = engine.verified('xray', pin)
    except Exception:
        raise Failure('core') from None
    if smart:
        return guarded_speed(raw, exe, lambda: stopping or parent <= 1 or os.getppid() != parent)
    if sys.argv[1:] == ['guarded']:
        from full_tun import verify_pair
        verify_pair(raw)
    return measure(raw, exe, lambda: stopping or parent <= 1 or os.getppid() != parent,
                   speed=sys.argv[1:] == ['speed'])


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except Failure as err:
        print(json.dumps(dict(error=str(err))))
    except Exception:
        print('{"error":"local"}')
