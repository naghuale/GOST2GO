"""Inject one failure only into the child of this test relay."""
import asyncio, os, signal, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import udp_gate

async def run():
    assert os.getuid()!=0 and os.getenv('GITHUB_ACTIONS')=='true'
    assert os.environ['GITHUB_REPOSITORY']=='naghuale/GOST2GO'
    loop=asyncio.get_running_loop()
    server=await udp_gate.serve(29082)
    task=asyncio.current_task()
    loop.add_signal_handler(signal.SIGTERM,task.cancel)
    command=asyncio.Event()
    loop.add_reader(sys.stdin.fileno(),command.set)
    try:
        print('ready',flush=True)
        await command.wait()
        loop.remove_reader(sys.stdin.fileno())
        if sys.stdin.readline()!='crash\n': return
        old=server.backend.worker
        old.kill()
        assert await old.wait()==-9
        while server.backend.worker is old: await asyncio.sleep(.01)
        assert server.backend.worker.returncode is None
        print('recovered',flush=True)
        await asyncio.Event().wait()
    finally:
        server.close()
        await server.backend.close()

asyncio.run(run())
