"""Offline inspection for one frozen access event. Never serialize the session."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import configui
from flows import session_key
from rulecompile import compile_rules
from ruleconfig import inspect


def explain(root, event):
    _, status, network, host, port, route = event['row']
    if status == 'rejected':
        return dict(state='listener')
    if route == 'CHAIN':
        return dict(state='chain')
    if route == 'DoT':
        return dict(state='dot')
    if network not in ('tcp', 'udp') or not 1 <= int(port) <= 65535:
        return dict(state='unsupported')
    session = root / 'session.json'
    key = event.get('session')
    active = None
    if key and key == session_key(root) and not session.is_symlink() and session.stat().st_size <= 4194304:
        active = json.loads(session.read_bytes()).get('routing', {})
        if key != session_key(root):
            active = None
    if active and any(r.get('outboundTag') == 'gost2go-block' for r in active.get('rules', [])):
        return dict(state='temporary' if route == 'REJECT' else 'default')
    path = root / 'routing.conf'
    if not path.exists():
        return dict(state='default' if active == {} and route == 'PROXY' else 'missing')
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
        return dict(state='invalid')
    text = path.read_text(encoding='utf-8-sig')
    parsed, db = configui.checked(text)
    result = inspect(parsed, host.strip('[]'), int(port), db, network)
    rule = result.get('rule')
    context = 'unknown' if active is None else 'same' if active == compile_rules(text, parsed) else 'changed'
    if result['status'] == 'needs DNS':
        fallback = configui.no_answer_route(parsed, host, int(port), network, db)
        return dict(state='dns', context=context, rule=rule, fallback=fallback)
    if result['status'] != 'matched':
        return dict(state='unsupported')
    return dict(state='matched', context=context, rule=rule)


if __name__ == '__main__':
    try:
        from geosite import limit_search
        limit_search()
        root = Path.home() / 'Library/Application Support/GOST2GO'
        print(json.dumps(explain(root, json.loads(sys.stdin.read(4096)))))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print(json.dumps(dict(state='invalid')))
