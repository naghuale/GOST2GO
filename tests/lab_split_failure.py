"""Use the production DNS compiler and probe. Replace only the wire addresses with loopback."""
import socketserver
import threading
import socket
import struct
from lab_system_dns import Zone


def verify(exe):
    import rulecompile
    import dns_engine

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(4)
            with self.request.makefile('rb') as stream:
                size=int.from_bytes(stream.read(2),'big')
                if not 12<=size<=1024: return
                reply=self.server.zone.reply(stream.read(size))
                if reply and not self.server.zone.drop:
                    self.request.sendall(struct.pack('!H',len(reply))+reply)

    with socketserver.ThreadingTCPServer(('127.0.0.1',0),Handler) as primary, \
         socketserver.ThreadingTCPServer(('127.0.0.1',0),Handler) as trap:
        primary.zone=Zone()
        trap.zone=Zone()
        trap.zone.zone=primary.zone.parent
        for srv in (primary,trap):
            threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            for stage in ('before','failed','restored'):
                primary.zone.drop=stage=='failed'
                for kind in (1,28):
                    parent=stage=='before'
                    host=stage+str(kind)+'.'+(trap.zone.zone if parent else primary.zone.zone)
                    options={'server':'tcp://1.1.1.1','split.'+primary.zone.zone:'tcp://9.9.9.9',
                             'family':'ipv4' if kind==1 else 'ipv6'}
                    config=rulecompile.dns_config(options)
                    config['servers'][0]['address']='tcp://127.0.0.1:'+str(primary.server_address[1])
                    config['servers'][1]='tcp://127.0.0.1:'+str(trap.server_address[1])
                    cfg=dict(dns=config,routing=dict(rules=rulecompile.dns_routes(options)[0]),
                             outbounds=[dict(protocol='freedom',tag='proxy',sendThrough='127.0.0.1')])
                    try:
                        result=dns_engine.measure(cfg,exe,host,kind)
                        success=result['answers']>0
                    except (socket.timeout,ConnectionError,ValueError):
                        success=False
                    key=(host.encode(),kind)
                    assert key in (trap if parent else primary).zone.seen,(stage,kind,'missing request')
                    assert success==(stage!='failed'),(stage,kind,'unexpected DNS status')
                    assert not any(n.endswith(b'.'+primary.zone.zone.encode()) for n,_ in trap.zone.seen)
                    print('PASS Xray split DNS',stage,kind)
        finally:
            primary.shutdown()
            trap.shutdown()
