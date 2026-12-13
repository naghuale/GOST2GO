#!/bin/zsh
set -eu
cd "${0:A:h}/.."
mkdir -p build/cache
sed '/^@MainActor private final class ShareState/,$d' Sources/ProfileShare.swift >build/ShareCore.swift
xcrun swiftc -module-cache-path "$PWD/build/cache" -parse-as-library build/ShareCore.swift Sources/ProfileClipboard.swift tests/ShareRoundtrip.swift -o build/share-roundtrip
/usr/bin/python3 -B - <<'PY'
import sys,json,subprocess,uuid
sys.path.insert(0,'Sources')
import share_profile as share
parse=share.formats['parse_profile']
for uri in [f'vless://{uuid.uuid4()}@server.test:443?security=tls&sni=server.test','socks5://lab:sample@server.test:1080']:
    ob=parse(uri)[0]
    data=share.package(json.dumps(dict(outbounds=[ob])))
    assert parse(data['outbound'])[0]==ob and parse(data['uri'])[0]==ob
    subprocess.run(['build/share-roundtrip'],input=json.dumps(data).encode(),check=True)
PY
