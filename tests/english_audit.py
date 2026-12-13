"""Audit app-owned EN strings and helper literals without touching user data."""
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]/'Sources'
def catalog(lang):
    path=root/(lang+'.lproj')/'Localizable.strings'
    keys=re.findall(r'^"(.+?)" = "',path.read_text(),re.M)
    assert len(set(keys))==len(keys),lang
    return set(keys)
keys=catalog('en')
assert keys==catalog('ru')
allowed={
    'InterfaceLanguage.swift':'Text(verbatim:"Русский")',
    'OverviewAlerts.swift':'message.hasPrefix("Действует с")',
    'CertificateWindow.swift':'ru ? "',
}
files=[*root.glob('*.swift'),*root.glob('*.py'),root/'RoutesEN.html',*(root/'en.lproj').glob('*')]
for path in files:
    for n,line in enumerate(path.read_text().splitlines(),1):
        if re.search('[А-Яа-яЁё]',line):
            assert path.name in allowed and allowed[path.name] in line,(path.name,n)
print('PASS English audit',len(files),'files,',len(keys),'paired keys')
