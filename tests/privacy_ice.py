"""Loopback STUN reflectors with synthetic XOR-MAPPED-ADDRESS and a fallback utun sensor."""
import os, select, socket, struct, subprocess, threading, time

cookie=b'\x21\x12\xa4\x42'
def response(request, index):
    if len(request)<20 or request[:2]!=b'\0\1' or request[4:8]!=cookie: return None
    addr=socket.inet_aton('198.51.100.'+str(11+index))
    return (b'\x01\x01\0\x0c'+request[4:20]+b'\0\x20\0\x08\0\1'+
            struct.pack('!H',54321^0x2112)+bytes(a^b for a,b in zip(addr,cookie)))

def sensor():
    s=socket.socket(socket.AF_SYSTEM,socket.SOCK_DGRAM,socket.SYSPROTO_CONTROL)
    s.connect('com.apple.net.utun_control')
    name=s.getsockopt(socket.SYSPROTO_CONTROL,2,32).split(b'\0')[0].decode()
    subprocess.run(['/sbin/ifconfig',name,'inet','192.0.2.1','192.0.2.2','up'],check=True)
    subprocess.run(['/sbin/ifconfig',name,'inet6','2001:db8:1::1','prefixlen','64','alias'],check=True)
    subprocess.run(['/sbin/route','-n','add','-net','192.0.2.0/24','-interface',name],check=True)
    return s,name

def check(lab):
    assert os.uname().machine=='arm64'
    tun=lab.tun
    sink,fallback=sensor()
    cfg=tun.full_config('1.1.1.1,9.9.9.9')
    inbound=cfg['inbounds'][0]
    inbound['route_address']=[lab.ips[0]+'/32',lab.ips[1]+'/128']
    name=inbound['interface_name']
    tun.application_rules(cfg,'{}','',True)
    rule=tun.guard_rules(name,'1.1.1.1,9.9.9.9','443,443').splitlines()[1]
    assert rule.endswith('to ! <g2g>')
    scoped=rule.replace('to ! <g2g>','to { '+', '.join(lab.ips)+' }')+'\n'
    def at(interface): return all(x.get('interface')==interface for x in lab.routes())
    def observe():
        found=set()
        end=time.monotonic()+.35
        while select.select([sink],[],[],max(0,end-time.monotonic()))[0]:
            p=sink.recv(65535)[4:]
            dest=socket.inet_ntop(socket.AF_INET,p[16:20]) if p[0]>>4==4 else socket.inet_ntop(socket.AF_INET6,p[24:40])
            if dest in lab.ips: found.add(dest)
        return found
    def probe(ip,expected=None):
        data=b'\0\1\0\0'+cookie+os.urandom(12)
        with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(.22 if expected is None else 2)
            try:
                sock.sendto(data,(ip,3478))
                packet=sock.recv(512)
            except OSError:
                assert expected is None, 'missing STUN reply'
            else:
                assert expected is not None and packet==response(data,expected),'unexpected STUN exit'
    def phase(label,expected=None):
        tun.inspect_guard()
        for ip in lab.ips: probe(ip,expected)
        assert not observe(), 'unexpected fallback packet'
        print('PASS',label,'STUN IPv4+IPv6 exit',expected,'fallback=0')
    def web(index):
        code=subprocess.run(['/usr/bin/sudo','-n','-u',lab.username,'-H',str(lab.base/'webkit')],timeout=18).returncode
        print('WebKit srflx',code)
        assert code==11+index,'missing or incorrect WebKit exit'
        return code==11+index
    with sink:
        lab.wait(lambda:at(fallback))
        for ip in lab.ips: probe(ip)
        assert observe()==set(lab.ips),'sensor positive control'
        print('PASS fallback positive control IPv4+IPv6')
        if lab.fault=='rtc':
            import rtc_monitor
            rtc_monitor.check_handshake(lab,'control')
        with lab.patch.object(tun,'guard_rules',return_value=scoped):
            tun.arm_guard(name,'1.1.1.1,9.9.9.9','443,443')
        phase('before TUN')
        sb=lab.start('sing-box',cfg)
        lab.wait(lambda:at(name))
        if lab.fault=='rtc':
            sb=rtc_monitor.exercise(lab,sb,cfg,observe,at,name,fallback)
            lab.kill(sb)
            lab.wait(lambda:at(fallback))
            phase('TUN offline')
            return
        phase('A',0)
        a=web(0)
        stop=threading.Event()
        def continuous():
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                while not stop.is_set():
                    try: sock.sendto(b'\0\1\0\0'+cookie+os.urandom(12),(lab.ips[0],3478))
                    except OSError: pass
                    stop.wait(.025)
        traffic=threading.Thread(target=continuous,daemon=True)
        traffic.start()
        old=lab.lab_pid()
        try: lab.smart()
        finally:
            stop.set()
            traffic.join()
        assert old!=lab.lab_pid() and at(name)
        phase('Smart B',1)
        b=web(1)
        lab.unload()
        phase('Xray offline')
        lab.kill(sb)
        lab.wait(lambda:at(fallback))
        phase('TUN offline')
        print('WebKit confirmed A and B:',a and b)
