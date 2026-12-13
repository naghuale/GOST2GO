"""Only the disposable Watch.app uses loopback servers and the test utun supervisor."""
import os
from pathlib import Path
if not (os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('GITHUB_REPOSITORY')=='naghuale/GOST2GO'
        and os.getenv('INTEGRATED')=='true' and __debug__):
    raise SystemExit(2)
resources=Path('build/Watch.app/Contents/Resources')
def edit(path,old,new):
    raw=path.read_text()
    assert raw.count(old)==1,old
    path.write_text(raw.replace(old,new))

edit(Path('build/watch/Controls.swift'), '"/private/var/run/local.gost2go.guard"',
     'ProcessInfo.processInfo.environment["HOME"]! + "/pair-marker"')
# The isolated supervisor runs sing-box directly. Check its actual PID and binary.
edit(Path('build/watch/Controls.swift'),
     'let loaded=(try? invoke("/bin/launchctl",["print","system/local.gost2go.utun"])) != nil',
     """let labHome = ProcessInfo.processInfo.environment["HOME"]!
            let labPID = try? String(contentsOfFile:labHome + "/guard-ready", encoding:.utf8)
            let labProcess = try? invoke("/bin/ps",["-p",labPID ?? "0","-o","comm="])
            let loaded = labProcess?.hasSuffix("sing-box") == true""")
for var in ('tun','state'):
    edit(resources/'engine.py', f"{var}.returncode==0 and b'state = running' in {var}.stdout",
         "(Path.home()/'pair-marker').is_file()")
path=resources/'full_tun.py'
edit(path,"ip, = tun.parse_targets(server['address'])","ip = server['address']")
edit(path,"tun.guard_rules('utun0',ips,ports)","assert ips=='127.0.0.1,127.0.0.1'")
edit(path,'in tun.probes(ips)',"in ('192.0.2.42','2001:db8:1::42')")
edit(path,'import engine, proxycheck, tun',"import engine, proxycheck, tun\ntun.MARKER=Path.home()/'pair-marker'")

if os.getenv('SMART_LAB')=='true':
    edit(resources/'profile_probe.py','https://speed.cloudflare.com/__down','https://127.0.0.1:24444/__down')
    edit(resources/'profile_probe.py','https://speed.cloudflare.com/__up','https://127.0.0.1:24444/__up')
    edit(resources/'link_quality.py',"'stun.cloudflare.com'", "'127.0.0.1'")
