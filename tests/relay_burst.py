"""Offline rolling window for the Smart health hint."""
import asyncio, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import handoff

async def run():
    relay=handoff.Handoff()
    relay.monitor.cancel()
    await asyncio.gather(relay.monitor,return_exceptions=True)
    with patch.object(handoff,'time') as clock:
        clock.time.return_value=12345
        for i in range(20):
            clock.monotonic.return_value=i
            relay.remote_close()
        assert relay.burst==0
        clock.monotonic.return_value=25
        for _ in range(11): relay.remote_close()
        assert relay.burst==0
        relay.remote_close()
        assert relay.burst==12345 and not relay.closed
    print('PASS slow shutdown, 11 closures, 12-closure burst and reset')

asyncio.run(run())
