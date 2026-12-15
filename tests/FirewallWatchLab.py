"""No sockets or administrator privileges. Only the disposable fake handler dies."""
import asyncio, json, os, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import ask_watch

if '--handler' in sys.argv:
    initial=json.loads(sys.stdin.readline())
    assert initial['material']==['fake'] and initial['port'] in (0,49201)
    print(json.dumps(dict(port=49201)),flush=True)
    for line in sys.stdin:
        data=json.loads(line)
        if 'paths' in data:
            assert data['paths']==['/fixture']
            print(json.dumps(dict(event='armed')),flush=True)
        if 'simulate_exit' in data:
            os._exit(5)
    sys.exit()

async def check():
    ask_watch.transparent_ask.material=lambda: (['fake'],'fixture')
    reader=asyncio.StreamReader()
    events=asyncio.Queue()
    def send(msg): reader.feed_data(json.dumps(msg).encode()+b'\n')
    async def expect(name):
        item=await asyncio.wait_for(events.get(),5)
        assert item['event']==name
        return item
    task=asyncio.create_task(ask_watch.run(reader,events.put_nowait,None))
    assert (await expect('ready'))['port']==49201
    send(dict(paths=['/fixture']))
    pids=set()
    for _ in range(4):
        pids.add((await expect('armed'))['handler'])
        send(dict(simulate_exit=True))
        await expect('offline')
    await asyncio.wait_for(task,2)
    assert len(pids)==4 and events.empty()
    print('PASS initial handler plus three replacements, stop after budget')
asyncio.run(check())
