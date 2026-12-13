"""No sockets or system processes. Check pinned leases and stale decisions."""
import asyncio, hashlib, json, sys, tempfile
from pathlib import Path
from unittest.mock import patch, AsyncMock, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import handoff

async def run(root):
    h=handoff.Handoff()
    h.monitor.cancel()
    worker=Mock(returncode=None)
    worker.stdout.readline=AsyncMock()
    h.worker=worker
    async def open_exit(exit,ob):
        exit.proc=Mock(returncode=None)
        exit.name=ob['tag']
    async def connect(exit,ends):
        return exit.name
    async def select(name,writer,stale=False):
        data=json.dumps(dict(name=name)).encode()
        (root/'session.json').write_bytes(data)
        key='old' if stale else hashlib.sha256(data).hexdigest()
        worker.stdout.readline.return_value=json.dumps([key,dict(tag=name)])
        return await h.dial([writer])
    with patch.object(handoff.Exit,'start',open_exit),patch.object(handoff.Exit,'connect',connect):
        assert await select('A',1)=='A'
        assert await select('B',2)=='B'
        try:
            await select('B',3,True)
            raise AssertionError('stale choice accepted')
        except ConnectionError: pass
        assert h.leases[1].name=='A' and h.leases[2].name=='B' and 3 not in h.leases
        assert await select('A',4)=='A' and h.leases[1] is h.leases[4]
        h.release(1)
        assert h.leases[4].users==1
        h.release(2)
        h.release(4)
        assert all(not e.users for e in h.exits.values())
        assert not h.leases
    print('PASS A-B-A, reuse, stale session rejection, release')

with tempfile.TemporaryDirectory() as tmp, patch.object(handoff,'ROOT',Path(tmp)):
    asyncio.run(run(Path(tmp)))
