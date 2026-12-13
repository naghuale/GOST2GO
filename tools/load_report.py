"""Generate an offline Beta 1.3 report from numeric GitHub lab observations only."""
import csv
from datetime import datetime
import json
from pathlib import Path
import re
import sys

def extract(log):
    rows=[]
    for line in log.splitlines():
        m=re.search(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d).*?fds \[(\d+), (\d+)\] phase (idle-\d+|\d+) RSS KiB (\d+) (\d+)',line)
        if not m: continue
        stamp,xfd,sfd,phase,xmem,smem=m.groups()
        when=datetime.fromisoformat(stamp)
        if not rows: first=when
        rows.append([int((when-first).total_seconds()),phase,int(xfd),int(sfd),int(xmem),int(smem)])
    phases=list(map(str,range(200,12801,200)))+['idle-'+str(i) for i in range(10,61,10)]
    if [r[1] for r in rows]!=phases: raise ValueError('Missing or duplicated measurements')
    return rows

def write(path,out):
    rows=extract(path.read_text())
    out.mkdir(exist_ok=True,parents=True)
    with (out/'BETA13-load.csv').open('w',newline='') as f:
        writer=csv.writer(f,lineterminator='\n')
        writer.writerow(['seconds_from_first_sample','phase','xray_fd','singbox_fd','xray_rss_kib','singbox_rss_kib'])
        writer.writerows(rows)
    template=Path(__file__).with_name('load_report.html').read_text()
    (out/'BETA13-load.html').write_text(template.replace('/*SAMPLES*/',json.dumps(rows)))
    for key,index in [('Xray',2),('sing-box',3)]:
        print(key,'FD, RSS KiB')
        for col in (index,index+2):
            print('first, peak, end of load, idle',rows[0][col],max(r[col] for r in rows),rows[63][col],rows[-1][col])

if __name__=='__main__': write(Path(sys.argv[1]),Path(sys.argv[2]))
