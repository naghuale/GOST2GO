"""One user-requested check on a frozen Traffic endpoint. No shell or redirects."""
import ipaddress
import json
import re
import socket
import subprocess
import sys


def target(value):
    name = value.strip('[]').rstrip('.').lower()
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        if (len(name) > 253 or '.' not in name or name.endswith(('.local','.internal','.localhost','.home.arpa'))
                or not all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                           for label in name.split('.')) or name.split('.')[-1].isdigit()):
            raise ValueError('Public address required')
        return name, None
    if not addr.is_global or addr.is_multicast or '%' in name:
        raise ValueError('Public address required')
    return str(addr), addr


def run(args):
    result = subprocess.run(args, timeout=9, capture_output=True, env={'LC_ALL':'C'},
                            stdin=subprocess.DEVNULL, text=True, errors='replace')
    if result.returncode:
        raise ValueError('Check failed')
    return result.stdout.strip()


def check(kind, value, port, network):
    host, literal = target(value)
    if kind == 'dig':
        base = ['/usr/bin/dig', '-r', '+short', '+tries=1', '+time=3']
        if literal:
            return run(base + ['-x',host])
        return '\n'.join(q + '   ' + (run(base + [host+'.',q]) or '—') for q in ('A','AAAA'))
    if kind not in ('whois','curl'):
        raise ValueError('Unsupported check')
    if kind == 'curl' and (port not in (80,443,8443) or network != 'tcp'):
        raise ValueError('HTTP port required')
    ip = host
    if not literal:
        answers = socket.getaddrinfo(host+'.',None,type=socket.SOCK_STREAM)
        ip = target(answers[0][4][0])[0]
    if kind == 'whois':
        fields = {'netname','inetnum','inet6num','country','org-name','orgname','netrange','origin','organization','cidr','route'}
        lines = run(['/usr/bin/whois',ip]).splitlines()
        return '\n'.join([ip] + [line[:180] for line in lines if line.partition(':')[0].lower() in fields][:12])
    scheme = 'http' if port == 80 else 'https'
    authority = '['+host+']' if ':' in host else host
    addr = '['+ip+']' if ':' in ip else ip
    pin = [] if literal else ['--resolve',f'{host}:{port}:{addr}']
    result = run(['/usr/bin/curl','-q','--silent','--head','--noproxy','*','--max-time','7',
                  '--connect-timeout','4','--output','/dev/null','--write-out',
                  '%{remote_ip}   HTTP %{http_code}   %{time_total} s', *pin,
                  f'{scheme}://{authority}:{port}/'])
    return result


if __name__ == '__main__':
    try:
        request = json.loads(sys.stdin.read(2048))
        answer = check(**request)
        print(json.dumps({'text':answer[:3000] or '—'}))
    except subprocess.TimeoutExpired:
        print(json.dumps({'error':'Timeout'}))
    except (OSError,ValueError,TypeError,IndexError) as error:
        print(json.dumps({'error':'Public address required' if str(error)=='Public address required' else 'Check failed'}))
