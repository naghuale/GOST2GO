"""One-way process lifetime notification. No configuration or network access."""
import select, sys
from contextlib import closing

def watch(pid):
    with closing(select.kqueue()) as queue:
        changes=[select.kevent(0,filter=select.KQ_FILTER_READ,flags=select.KQ_EV_ADD),
                 select.kevent(pid,filter=select.KQ_FILTER_PROC,flags=select.KQ_EV_ADD|select.KQ_EV_ONESHOT,
                               fflags=select.KQ_NOTE_EXIT)]
        try: queue.control(changes,0,0)
        except ProcessLookupError:
            print('exit',flush=True)
            return
        print('ready',flush=True)
        for event in queue.control(None,2):
            if event.filter==select.KQ_FILTER_PROC:
                print('exit',flush=True)
                return

if __name__=='__main__':
    watch(int(sys.argv[1]))
