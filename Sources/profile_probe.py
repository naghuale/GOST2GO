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

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
from telemetry import HOST, owner, parse_response

formats = runpy.run_path(str(Path(__file__).with_name('profile.py')))
ENDPOINT = 'https://api.ipify.org'


class Failure(Exception):
    pass


def configuration(raw, port, password):
    source = json.loads(raw, object_pairs_hook=formats['unique_keys'])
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


def request(port, password, cancelled):
    args = ['/usr/bin/curl', '-q', '--config', '-', '--silent', '--fail', '--proto', '=https',
            '--proxy', f'socks5h://{HOST}:{port}', '--noproxy', '', '--connect-timeout', '4',
            '--max-time', '8', '--max-filesize', '128', '--write-out',
            '\\n%{http_code} %{time_total} %{time_appconnect}', ENDPOINT]
    with child(args, stdout=subprocess.PIPE, env={'LC_ALL':'C'}) as curl:
        curl.stdin.write(f'proxy-user = "probe:{password}"\n'.encode())
        curl.stdin.close()
        deadline = time.monotonic() + 9
        while curl.poll() is None:
            if cancelled():
                raise Failure('cancelled')
            if time.monotonic() > deadline:
                raise Failure('timeout')
            time.sleep(.05)
        if curl.returncode:
            raise Failure({28:'timeout', 35:'tls', 60:'tls', 22:'http'}.get(curl.returncode, 'connection'))
        try:
            result = parse_response(curl.stdout.read(256).decode("ascii"))
            result.pop("tlsMS", None)
            return result
        except (ValueError, OverflowError):
            raise Failure('response') from None


def measure(raw, exe, cancelled):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    password = secrets.token_hex(24)
    try:
        config = configuration(raw, port, password)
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
            time.sleep(.1)
            try:
                guard(proc, exe, port)
                break
            except subprocess.CalledProcessError:
                continue  # lsof has no match yet
        if cancelled():
            raise Failure('cancelled')
        result = request(port, password, cancelled)
        guard(proc, exe, port)
        return result


def main():
    parent = os.getppid()
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    raw = sys.stdin.buffer.read(1048577)
    if len(raw) > 1048576:
        raise Failure('profile')
    try:
        pin = json.loads((engine.ROOT/'xray'/'state.json').read_text())['pin']
        exe = engine.verified('xray', pin)
    except Exception:
        raise Failure('core') from None
    if sys.argv[1:] == ['guarded']:
        from full_tun import verify_pair
        verify_pair(raw)
    return measure(raw, exe, lambda: stopping or parent <= 1 or os.getppid() != parent)


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except Failure as err:
        print(json.dumps(dict(error=str(err))))
    except Exception:
        print('{"error":"local"}')
