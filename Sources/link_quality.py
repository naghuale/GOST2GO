"""Only the local Xray inbound receives datagrams from this process."""
import secrets
import socket
import struct
import time

STUN = ('stun.cloudflare.com', 3478)
COUNT = 12
COOKIE = 0x2112A442


def inbound(config):
    if config['outbounds'][0]['protocol'] == 'http':
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    config['inbounds'].append(dict(protocol='dokodemo-door', listen='127.0.0.1', port=port,
                                   settings=dict(network='udp', address=STUN[0], port=STUN[1])))
    return port


def summarize(times):
    received = sum(t is not None for t in times)
    result = dict(udpSent=len(times), udpReceived=received)
    deltas = [abs(a-b) for a,b in zip(times,times[1:]) if a is not None and b is not None]
    if deltas:
        result['jitter'] = round(sum(deltas)/len(deltas), 2)
    return result


def probe(port, cancelled):
    if not port:
        return {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(('127.0.0.1', port))
        pending = {}
        times = [None]*COUNT
        start = time.monotonic()
        sent = 0
        while not cancelled():
            now = time.monotonic()
            if sent < COUNT and now >= start + sent * .1:
                tx = secrets.token_bytes(12)
                sock.send(struct.pack('!HHI', 1, 0, COOKIE) + tx)
                pending[tx] = (sent, now)
                sent += 1
            if sent == COUNT and (not pending or now >= start + (COUNT-1)*.1 + 1):
                return summarize(times)
            sock.settimeout(.02)
            try:
                packet = sock.recv(2048)
            except socket.timeout:
                continue
            if len(packet) < 20:
                continue
            kind, length, cookie, tx = struct.unpack('!HHI12s',packet[:20])
            if kind != 0x101 or cookie != COOKIE or length != len(packet)-20 or tx not in pending:
                continue
            i, when = pending.pop(tx)
            elapsed = time.monotonic()-when
            if elapsed <= 1:
                times[i] = elapsed*1000
    return {}
