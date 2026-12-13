"""Private loopback fixture for pinned cores. Never load a user session."""
import contextlib
import json
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
from telemetry import HOST, owner

cancelled = False


def cancel(*_):
    global cancelled
    cancelled = True


def checkpoint():
    if cancelled:
        raise InterruptedError()


class Local(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/probe':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(self.server.challenge)))
        self.end_headers()
        self.wfile.write(self.server.challenge)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def core(directory, name, config, port):
    checkpoint()
    version = json.loads((engine.ROOT/name/'state.json').read_bytes())['pin']
    exe = engine.verified(name, version)
    flag = '-config' if name == 'xray' else '-c'
    path = directory/(name+'.json')
    path.write_text(json.dumps(config))
    with subprocess.Popen([exe,'run',flag,path], cwd=directory, env={'HOME':str(directory)},
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            deadline = time.monotonic() + 4
            while True:
                checkpoint()
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError()
                try:
                    with socket.create_connection((HOST,port),timeout=.25) as conn:
                        if owner(f'{HOST}:{port}', exe) != proc.pid:
                            raise ValueError()
                        conn.settimeout(1)
                        conn.sendall(bytes([5,1,0]))
                        if conn.recv(2,socket.MSG_WAITALL) != bytes([5,0]):
                            raise ValueError()
                    break
                except ConnectionRefusedError:
                    time.sleep(.06)
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()


def transfer(method, port, target, challenge):
    scheme = 'socks5h' if method == 'SOCKS5' else 'http'
    extra = ['--proxytunnel', '--write-out', '%{http_connect}'] if method == 'CONNECT' else []
    output = subprocess.check_output(['/usr/bin/curl','-q','--max-time','3','--noproxy','',
                '-fsS','--proxy',f'{scheme}://{HOST}:{port}',*extra,f'http://{HOST}:{target}/probe'],
                env={},stderr=subprocess.DEVNULL,timeout=4)
    if output != challenge + (b'200' if method == 'CONNECT' else b''):
        raise ValueError()


def run():
    report = {'passed': [], 'stage': 'Loopback'}
    try:
        with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer((HOST, 0), Local) as http:
            with socket.socket() as a, socket.socket() as b:
                a.bind((HOST,0))
                b.bind((HOST,0))
                socks, mixed = a.getsockname()[1], b.getsockname()[1]
            xr = dict(inbounds=[dict(listen=HOST,port=socks,protocol='socks')],
                      outbounds=[dict(protocol='blackhole'),dict(protocol='freedom',tag='local')],
                      routing=dict(rules=[dict(type='field',ip=[HOST],port=str(http.server_port),outboundTag='local')]))
            sb = dict(inbounds=[dict(type='mixed',listen=HOST,listen_port=mixed)],
                      outbounds=[dict(type='socks',server=HOST,server_port=socks,version='5')])
            http.challenge = b''
            threading.Thread(target=http.serve_forever,args=(.05,),daemon=True).start()
            try:
                with contextlib.ExitStack() as stack:
                    report['stage'] = 'Xray'
                    x = stack.enter_context(core(Path(temp),'xray',xr,socks))
                    for method in ('SOCKS5','HTTP','CONNECT'):
                        checkpoint()
                        if method == 'HTTP':
                            report['stage'] = 'sing-box'
                            sb_proc = stack.enter_context(core(Path(temp),'sing-box',sb,mixed))
                        report['stage'] = method
                        http.challenge = secrets.token_hex(24).encode()
                        transfer(method, socks if method == 'SOCKS5' else mixed, http.server_port, http.challenge)
                        if x.poll() is not None or (method != 'SOCKS5' and sb_proc.poll() is not None):
                            raise RuntimeError()
                        report['passed'].append(method)
            finally:
                http.shutdown()
        checkpoint()
        report['stage'] = 'OK'
    except Exception:
        if cancelled:
            report['stage'] = 'Cancelled'
    return report


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, cancel)
    result = run()
    print(json.dumps(result))
    sys.exit(0 if result['stage'] == 'OK' else 1)
