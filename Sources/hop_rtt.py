"""Measure only the two endpoints of the current managed Xray chain."""
import hashlib
import ipaddress
import json
import socket
import time
from profile_store import server
from telemetry import managed_chain


def plan(cfg):
    if not managed_chain(cfg):
        return None
    endpoints = []
    nested = True
    for ob in reversed(cfg['outbounds']):
        row = server(dict(outbounds=[ob]))
        addr, port = row['address'], row['port']
        if not isinstance(addr, str) or not addr or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError()
        endpoints.append((addr, port))
        if (ob['protocol'] != 'socks' or row.get('users') or
                ob.get('streamSettings', {}).get('security', 'none') != 'none'):
            nested = False
    if endpoints[0] == endpoints[1]:
        raise ValueError()
    return ('socks' if nested else 'tcp'), endpoints


def descriptor(cfg):
    route = plan(cfg)
    if route is None:
        return None
    # Bind the consent prompt to the same layout without exposing endpoint names.
    token = hashlib.sha256(json.dumps(route).encode()).hexdigest()
    return dict(mode=route[0], token=token)


def read_exact(sock, count):
    data = b''
    while len(data) < count:
        block = sock.recv(count-len(data))
        if not block:
            raise ConnectionError()
        data += block
    return data


def greeting(sock):
    start = time.monotonic_ns()
    sock.sendall(bytes([5,1,0]))
    if read_exact(sock,2) != bytes([5,0]):
        raise ConnectionError()
    return (time.monotonic_ns()-start)/1e6


def tunnel(sock, endpoint):
    host, port = endpoint
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode('idna')
        destination = bytes([3,len(name)]) + name
    else:
        destination = bytes([1 if ip.version == 4 else 4]) + ip.packed
    sock.sendall(bytes([5,1,0]) + destination + port.to_bytes(2,'big'))
    reply = read_exact(sock,4)
    if reply[:3] != bytes([5,0,0]):
        raise ConnectionError()
    length = read_exact(sock,1)[0] if reply[3] == 3 else {1:4,4:16}.get(reply[3])
    if not length:
        raise ConnectionError()
    read_exact(sock,length+2)


def resolve(endpoint):
    return socket.getaddrinfo(*endpoint, type=socket.SOCK_STREAM)[0]


def dial(address):
    family, kind, proto, _, target = address
    sock = socket.socket(family,kind,proto)
    try:
        sock.settimeout(2)
        start = time.monotonic_ns()
        sock.connect(target)
        return sock, (time.monotonic_ns()-start)/1e6
    except BaseException:
        sock.close()
        raise


def measure(cfg, mode, token, guard):
    if descriptor(cfg) != dict(mode=mode,token=token):
        raise ValueError()
    _, endpoints = plan(cfg)
    entry, exit_node = [], []
    guard()
    if mode == 'socks':
        # Only Entry is resolved here. No fallback to a direct Exit connection.
        try:
            address = resolve(endpoints[0])
            for _ in range(3):
                guard()
                sock, _ = dial(address)
                with sock:
                    entry.append(greeting(sock))
                    try:
                        tunnel(sock,endpoints[1])
                        exit_node.append(greeting(sock))
                    except OSError:
                        break
        except OSError:
            pass
    else:
        for endpoint, results in zip(endpoints,(entry,exit_node)):
            try:
                guard()
                address = resolve(endpoint)
                for _ in range(3):
                    guard()
                    sock, elapsed = dial(address)
                    sock.close()
                    results.append(elapsed)
            except OSError:
                continue
    guard()
    return dict(entry=entry,exit=exit_node)
