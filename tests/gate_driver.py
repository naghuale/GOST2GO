"""Inject one failure only into the relay owned by this disposable test."""
import asyncio, os, signal, sys, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import udp_gate

async def run():
    assert os.getuid()!=0 and os.getenv('GITHUB_ACTIONS')=='true'
    assert os.environ['GITHUB_REPOSITORY']=='naghuale/GOST2GO'
    loop=asyncio.get_running_loop()
    task=asyncio.current_task()
    loop.add_signal_handler(signal.SIGTERM,task.cancel)
    command=asyncio.Event()
    async with udp_gate.RelaySupervisor(29082) as supervisor:
        loop.add_reader(sys.stdin.fileno(),command.set)
        print('ready',flush=True)
        await command.wait()
        loop.remove_reader(sys.stdin.fileno())
        if sys.stdin.readline()!='crash\n': return
        old=supervisor.child
        start=time.monotonic()
        old.kill()
        assert await old.wait()==-9
        while supervisor.child in (None,old): await asyncio.sleep(.01)
        await asyncio.wait_for(supervisor.ready.wait(),5)
        assert supervisor.child.returncode is None
        print('recovered',round(time.monotonic()-start,3),flush=True)
        await asyncio.Event().wait()

asyncio.run(run())
