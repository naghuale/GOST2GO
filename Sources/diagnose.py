"""Fixed diagnostics scoped to the current endpoint. No shell, ranges or scripts."""
import subprocess,json,sys,ipaddress,socket,re,concurrent.futures,runpy
from pathlib import Path
current=runpy.run_path(str(Path(__file__).with_name('flows.py')))['current']
def run(args,t=9):
    p=subprocess.run(args,capture_output=True,timeout=t,text=True,errors='replace')
    if p.returncode:raise ValueError((p.stderr or p.stdout or 'Нет ответа')[:130])
    return p.stdout.strip()
def resolve(host):
    return str(ipaddress.ip_address(socket.gethostbyname(host)))
def lookup(ip):
    try:
        data=run(['/usr/bin/whois',ip],7)
        keys={'netname','inetnum','country','org-name','orgname','netrange','origin','organization','cidr','route'}
        rows=[l.strip() for l in data.splitlines() if l.partition(':')[0].lower() in keys]
        if rows:return 'WHOIS · '+' · '.join(dict.fromkeys(rows[:7]))
    except Exception:pass
    data=json.loads(run(['/usr/bin/curl','-q','-fsSL','--max-time','14','--proto','=https','--proto-redir','=https',('https://rdap.db.ripe.net/ip/' if ip=='2.27.121.221' else 'https://rdap.org/ip/')+ip],16))
    return 'RDAP · '+' · '.join(str(data.get(k) or '—') for k in ('name','country','startAddress','endAddress'))
def diagnose(host,port):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) or not 1<=port<=65535:raise ValueError('Нет VPS')
    ip=resolve(host)
    if not ipaddress.ip_address(ip).is_global:raise ValueError('Нужен публичный IP VPS')
    def ping():
        data=run(['/sbin/ping','-n','-c','3','-W','1200',ip])
        return ' · '.join(data.splitlines()[-2:])
    def tcp():
        result=run(['/opt/homebrew/bin/nmap','-n','-Pn','-sT','--unprivileged','--host-timeout','6s','-p',str(port),ip])
        return next((line for line in result.splitlines() if line.startswith(str(port)+'/tcp')),'Нет данных о порте')
    def web():
        return run(['/usr/bin/curl','-q','--noproxy','*','--resolve',host+':'+str(port)+':'+ip,'-sS','--max-time','7','-o','/dev/null','-w','HTTP %{http_code} · TLS verify=%{ssl_verify_result} · %{time_total} s','https://'+host+':'+str(port)+'/'])
    def exitip():
        data=run(['/usr/bin/curl','-q','--proxy','socks5h://127.0.0.1:19080','--noproxy','','--max-time','10','-fsS','https://api.ipify.org'],12)
        return 'IP выхода '+str(ipaddress.ip_address(data))
    tasks={'dig':lambda:run(['/usr/bin/dig','+short','+tries=1','+time=3',host,'A']) or 'Нет A-записи','ping':ping,'nmap':tcp,'curl · VPS':web,'WHOIS':lambda:lookup(ip),'curl · прокси':exitip}
    result=[['VPS',host+':'+str(port)+' → '+ip]]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for name,f in [(k,pool.submit(v)) for k,v in tasks.items()]:
            try:result.append([name,f.result()])
            except Exception as e:result.append([name,'⚠ '+str(e)[:140]])
    return result
if __name__=='__main__':
    _,host,port=current()
    print(json.dumps(diagnose(host,port),ensure_ascii=False))
