"""No sockets or administrator privileges. Kill only the disposable admission worker."""
import asyncio, json, os, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import ask_watch

if '--handler' in sys.argv:
    print(json.dumps(dict(event='armed')),flush=True)
    for line in sys.stdin:
        data=json.loads(line)
        if 'check' in data:
            os._exit(5)
    sys.exit()

async def check():
    reader=asyncio.StreamReader()
    events=asyncio.Queue()
    server=SimpleNamespace(sockets=[SimpleNamespace(getsockname=lambda:('127.0.0.1',49201))])
    gate=SimpleNamespace(emit=events.put_nowait)
    async def expect(name):
        item=await asyncio.wait_for(events.get(),5)
        assert item['event']==name
        return item
    task=asyncio.create_task(ask_watch.run(reader,gate,None,server,'fixture'))
    assert (await expect('ready'))['port']==49201
    reader.feed_data(json.dumps(dict(paths=['/fixture'],token='a'*64)).encode()+b'\n')
    pids=set()
    request=None
    for _ in range(4):
        pids.add((await expect('armed'))['handler'])
        if request is None:
            request=asyncio.create_task(gate.admission.authorize('/fixture','test.invalid',443,'UDP'))
        await expect('offline')
    await asyncio.wait_for(task,2)
    assert len(pids)==4 and events.empty() and not request.done()
    request.cancel()
    await asyncio.gather(request,return_exceptions=True)
    print('PASS initial handler plus three replacements, no grant after budget')
asyncio.run(check())
