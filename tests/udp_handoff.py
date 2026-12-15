"""Offline handshake and policy checks. No sockets or system routes."""
import asyncio, fcntl, sys, tempfile
from pathlib import Path
from unittest.mock import patch, Mock, AsyncMock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import udp_gate, tun

def stream(data):
    reader=asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader

async def main():
    greeting=bytes.fromhex('050100')
    request=bytes.fromhex('05030001000000000000')
    reply=bytes.fromhex('050000017f000001c0ab')
    core=stream(bytes.fromhex('0500')+reply)
    writer=Mock(drain=AsyncMock())
    out=Mock()
    with tempfile.TemporaryDirectory() as tmp, patch.object(udp_gate,'ROOT',Path(tmp)), \
         patch.object(asyncio,'open_connection',new=AsyncMock(return_value=(core,out))) as dial:
        assert await udp_gate.negotiate(stream(greeting+bytes.fromhex('05020001')),writer,[]) is None
        dial.assert_not_called()
        with (Path(tmp)/'udp-handoff.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            task=asyncio.create_task(udp_gate.negotiate(stream(greeting+request),writer,[]))
            await asyncio.sleep(.02)
            dial.assert_not_called()
            fcntl.flock(lock,fcntl.LOCK_UN)
            assert await asyncio.wait_for(task,1)==core
        dial.assert_awaited_once_with('127.0.0.1',19081)
        assert [c.args[0] for c in out.write.call_args_list]==[greeting,request]
        assert writer.write.call_args.args==(reply,)
        tcp=bytes.fromhex('050100030361626301bb')
        server=stream(bytes.fromhex('0500')+reply+b'response')
        dial.return_value=server,out
        out.drain=AsyncMock()
        with (Path(tmp)/'handoff-intent.lock').open('a') as intent:
            fcntl.flock(intent,fcntl.LOCK_EX)
            waiting=asyncio.create_task(udp_gate.negotiate(stream(greeting+tcp+b'request'),writer,[]))
            await asyncio.sleep(.03)
            assert dial.await_count==1
            fcntl.flock(intent,fcntl.LOCK_UN)
            task=await asyncio.wait_for(waiting,1)
        await task
        assert [c.args[0] for c in out.write.call_args_list][-3:]==[greeting,tcp,b'request']
        assert writer.write.call_args.args==(reply+b'response',)
        out.write_eof.assert_called_once()
    full=tun.full_config('1.1.1.1')
    def idle():
        return {r['port']:r['udp_timeout'] for r in full['route']['rules'] if 'udp_timeout' in r}
    assert idle()=={53:'5s',443:'15s'}
    tun.guarded_udp(full,29082)
    assert idle()=={53:'5s',443:'3s'}
    config=dict(outbounds=[dict(type='socks',server='127.0.0.1',tag='xray')],route=dict(rules=[]))
    tun.application_rules(config,'{"/app/a":"REJECT","/app/b":"PROXY","/app/c":"ASK"}','en0',True,'12345:'+'A'*43+'=')
    tun.guarded_udp(config,29082)
    assert config['route']['final']=='handoff'
    def action(app,net):
        for r in config['route']['rules']:
            if 'process_path' in r and app not in r['process_path']: continue
            if 'network' in r and net not in r['network']: continue
            return r.get('outbound',r['action'])
    assert action('/app/a','udp')==action('/app/c','udp')=='reject'
    assert action('/app/b','udp')==action('/app/d','udp')=='handoff'
    assert action('/app/b','tcp')=='handoff' and action('/app/c','tcp').startswith('ask-')
    print('PASS TCP and UDP admission waits for handoff, one association, ASK/REJECT precedence')

asyncio.run(main())
