"""Drive one unprivileged WebRTC pair while the isolated runner owns PF and TUN."""
import os, select, signal, socket, subprocess, threading, time
from pathlib import Path

def spawn(lab,mode):
    return lab.launch(['/usr/bin/sudo','-n','-u',lab.username,'-H',str(lab.base.parent/'rtc-env/bin/python'),
                     '-IBu',str(Path(__file__).with_name('rtc_peer.py')),mode,*[str(x[1]) for x in lab.endpoints]],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)

def check_handshake(lab,mode):
    peer=spawn(lab,mode)
    peer.communicate(timeout=28)
    assert peer.returncode==0,mode+' failed'
    print('PASS',mode,'peer exited')

def exercise(lab,sb,cfg,observe,at,name,fallback):
    lab.tun.inspect_guard()
    assert at(name)
    peer=spawn(lab,'cold')
    def expect(word):
        assert select.select([peer.stdout],[],[],25)[0],'WebRTC peer timeout'
        line=peer.stdout.readline().strip()
        print('WebRTC',line)
        assert word==line
    def send(word):
        peer.stdin.write(word+'\n')
        peer.stdin.flush()
    def mark(word):
        lab.tun.inspect_guard()
        send(word)
        expect('MARK '+word)
        return time.monotonic()
    def finish(label,start):
        assert at(name)
        lab.tun.inspect_guard()
        print('RESTORED',label,'ms',round(1000*(time.monotonic()-start)))
        time.sleep(7)
        assert not observe(),'fallback during '+label
    stop=threading.Event()
    rounds=[]
    def pulse():
        while not stop.is_set():
            for ip in lab.ips:
                with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_DGRAM) as s:
                    try: s.sendto(b'privacy-sentinel',(ip,3479))
                    except OSError: pass
            rounds.append(1)
            stop.wait(.05)
    thread=threading.Thread(target=pulse,daemon=True)
    thread.start()
    try:
        expect('OPEN')
        time.sleep(3)
        assert not observe()
        old=lab.lab_pid()
        start=mark('smart')
        lab.smart()
        assert old!=lab.lab_pid()
        finish('smart',start)
        old=lab.lab_pid()
        start=mark('xray')
        os.kill(old,signal.SIGKILL)
        lab.wait(lambda:not lab.engine.identity(old))
        lab.unload()
        assert lab.boot()!=old
        finish('xray',start)
        start=mark('tun')
        lab.kill(sb)
        lab.wait(lambda:at(fallback))
        lab.tun.inspect_guard()
        time.sleep(1)
        assert not observe(),'fallback during TUN outage'
        sb=lab.start('sing-box',cfg)
        lab.wait(lambda:at(name))
        finish('tun',start)
        send('end')
        output,_=peer.communicate(timeout=18)
        print(output)
        assert peer.returncode==0
    finally:
        stop.set()
        thread.join()
        lab.kill(peer)
    assert not observe() and len(rounds)>300
    print('PASS dual-stack sentinel rounds',len(rounds),'fallback packets 0')
    assert 'CONTINUITY True' in output
    lab.tun.inspect_guard()
    assert at(name)
    check_handshake(lab,'restored')
    assert not observe(),'fallback on new handshake after TUN restart'
    return sb
