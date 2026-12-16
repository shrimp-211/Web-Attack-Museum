"""Offline checks for console APIs, lab safety and real-service event minimization."""
import http.client
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
LABS = ROOT / 'real-services' / 'labs'
sys.path[:0] = [str(ROOT), str(LABS)]
from hp import bus, dynbackends, real, web
import merge_backends as inventory
import verify


SECRET = 'not-for-display'


def test_labs(tmp):
    disabled = inventory.load(inventory.INVENTORY)
    inventory.check_inventory(disabled)
    legacy = {
        'lab-dvwa': {'image': 'local', 'pinned': True},
        'old': {'network': 'hp-labs', 'pinned': True},
        'renamed': {'image': 'registry.example:5010/mirror/webgoat/webgoat:v1'},
        'historical': {'ports': [18081]},
    }
    core = SimpleNamespace(settings={'dynamic_backends': {'pin_hot': False}},
                           paths=SimpleNamespace(config=tmp))
    target = tmp / 'dyn_backends.json'
    target.write_text(json.dumps({**legacy, 'port_map': {'9099': 'old'}, 'http': {'image': 'example'}}))
    manager = dynbackends.DynamicBackends(core)
    manager._docker = Mock(side_effect=AssertionError('no Docker operations permitted'))
    manager._pin_hot_services()
    assert not manager.pinned and manager.enabled_for('http', 80)
    assert not manager.enabled_for('http', 18085) and not manager.enabled_for('http', 9099)
    for service in legacy:
        assert not manager.enabled_for(service) and manager.ensure(service) is None
        manager.defs[service]['enabled'] = True
        assert manager.ensure(service) is None
        try:
            inventory.check_live({service: legacy[service]}, disabled)
        except ValueError:
            pass
        else:
            raise AssertionError(service)
    core.software_catalog = SimpleNamespace(items=[{'name': 'alias', 'image_exists': True,
        'image': 'docker.io/bkimminich/juice-shop:tag', 'internal_port': 8091}])
    assert not manager.deploy_catalog('alias')['ok']
    manager._docker.assert_not_called()
    original = target.read_bytes()
    try:
        inventory.archive(target, disabled, True)
    except ValueError:
        pass
    else:
        raise AssertionError('legacy config must be refused')
    assert target.read_bytes() == original
    clean = tmp / 'clean.json'
    clean.write_text('{"http":{"image":"example"}}')
    assert 'dry run' in inventory.archive(clean, disabled, False)
    assert inventory.KEY not in inventory.load(clean)
    assert 'archived' in inventory.archive(clean, disabled, True)
    assert inventory.load(clean) == {'http': {'image': 'example'}, inventory.KEY: disabled}
    assert 'unchanged' in inventory.archive(clean, disabled, True)
    with patch('subprocess.run') as run:
        run.return_value.stdout = 'hp-lumen|hp-lumen:1|hp-real\n'
        verify.check_docker()
        assert run.call_args.args[0][:3] == ['docker', 'ps', '-a']
        run.return_value.stdout = 'old|untagged|hp-real,hp-labs\n'
        try:
            verify.check_docker()
        except ValueError:
            pass
        else:
            raise AssertionError('old Docker network not detected')


def test_collector():
    core = Mock()
    collector = real.RealServiceCollector(core)
    record = {'service': 'lumen', 'kind': 'security', 'event': 'login.failed', 'client_ip': '172.31.250.1',
              'request_id': 'a' * 24, 'route': '/login', 'cookie': SECRET, 'token': SECRET, 'username': SECRET}
    bad_lines = ['not json ' + SECRET, '[]', '{', json.dumps({**record, 'event': SECRET}),
                 json.dumps({**record, 'request_id': SECRET}), 'x' * 12000 + SECRET]
    for bad in bad_lines:
        collector._handle('hp-lumen', bad)
    assert core.bus.emit.call_count == len(bad_lines)
    for call, line in zip(core.bus.emit.call_args_list, bad_lines):
        assert call.args[0]['data']['line'] == line
    core.bus.emit.reset_mock()
    core.creds.capture.reset_mock()
    line = json.dumps(record)
    collector._handle('hp-lumen', line)
    event = core.bus.emit.call_args.args[0]
    assert event['event_type'] == 'AUTH' and event['source_ip'] == record['client_ip']
    assert event['data']['success'] is False and event['service_id'] == 'real-lumen'
    assert event['data']['line'] == line and event['data']['cookie'] == SECRET
    assert event['data']['token'] == SECRET and event['data']['username'] == SECRET
    core.creds.capture.assert_called_once()
    assert core.creds.capture.call_args.kwargs['username'] == SECRET
    core.bus.emit.reset_mock()
    collector._handle('hp-lumen', json.dumps({**record, 'kind': 'access', 'event': 'http.request',
        'route': '/share/' + SECRET, 'status': 404, 'response_bytes': SECRET}))
    event = core.bus.emit.call_args.args[0]
    assert event['event_type'] == 'ACCESS' and event['data']['status'] == 404
    assert event['data']['route'] == '/share/' + SECRET
    raw = {'service': 'lumen', 'kind': 'raw', 'event': 'http.raw_request',
           'client_ip': '203.0.113.7', 'raw_request': {'body_b64': 'c2VjcmV0', 'body_text': SECRET}}
    collector._handle('hp-lumen', json.dumps(raw))
    event = core.bus.emit.call_args.args[0]
    assert event['event_type'] == 'ACCESS' and event['data']['raw_request']['body_text'] == SECRET
    core.bus.emit.reset_mock()
    for _ in range(130):
        collector._handle('hp-lumen', line)
    assert core.bus.emit.call_count == 130  # no drops from a per-container rate cap


def test_api(tmp):
    db_file = tmp / 'ops.db'
    db = sqlite3.connect(db_file)
    try:
        db.executescript(bus.SCHEMA)
        db.executemany('INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)',
                       [(i, SECRET, 'action-' + str(i), SECRET) for i in range(25)])
        db.commit()
    finally:
        db.close()
    manager = Mock(enabled=True)
    manager.stats.return_value = {'services': [{'service': 'lumen', 'image': 'hp-lumen:1',
        'running': True, 'pinned': True, 'env': {'password': SECRET}, 'command': SECRET}], 'secrets': SECRET}
    core = SimpleNamespace(reader=bus.Reader(db_file), dynbackends=manager, settings={'web': {'allow_query_login': True}})
    token = 'test-token-only'
    server = web.ThreadingHTTPServer(('127.0.0.1', 0), web.make_handler(core, token))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def req(path, code, headers=None, method='GET'):
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            conn.request(method, path, headers={'X-Token': token} if headers is None else headers)
            r = conn.getresponse()
            raw = r.read()
            assert r.status == code, (path, r.status, raw[:80])
            assert r.headers['Cache-Control'] == 'no-store' and r.headers['Referrer-Policy'] == 'no-referrer'
            if path.startswith('/api/'):
                assert SECRET.encode() not in raw
                return json.loads(raw)
            return r.headers, raw
        finally:
            conn.close()

    try:
        with patch('subprocess.run') as docker:
            for path in ('/api/backends', '/api/real', '/api/audit'):
                req(path, 401, {})
                req(path, 401, {'Authorization': 'Bearer wrong'})
                req(path, 404, method='POST')
            docker.assert_not_called()
            manager.stats.assert_not_called()
            hdr, _ = req('/?token=' + token, 302, {})
            assert hdr['Location'] == '/' and 'HttpOnly' in hdr['Set-Cookie']
            _, page = req('/', 200, {'Cookie': hdr['Set-Cookie'].split(';')[0]})
            assert b'id="tab-real"' in page
            state = req('/api/backends', 200, {'Authorization': 'Bearer ' + token})
            assert state['running'] == state['pinned'] == 1 and state['services'][0]['kind'] == 'lumen'
            actions = req('/api/audit', 200)['actions']
            assert len(actions) == 20 and actions[0] == {'ts': 24, 'action': 'action-24'}
            docker.return_value.stdout = 'hp-dyn-lab-old|old:v1|Up|\nhp-lumen|hp-lumen:1|Up|5000/tcp\n'
            assert [s['kind'] for s in req('/api/real', 200)['containers']] == ['lab', 'lumen']
            docker.side_effect = OSError(SECRET)
            req('/api/real', 503)
            core.dynbackends = None
            req('/api/backends', 503)
            with patch.object(web.log, 'exception'):
                with patch.object(core.reader, 'q', side_effect=sqlite3.OperationalError(SECRET)):
                    req('/api/audit', 503)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_js():
    script = web.APP_HTML.split('<script>', 1)[1].split('</script>', 1)[0]
    for args in (['node', '--check'], ['node', str(ROOT / 'tests' / 'ops_ui.js')]):
        subprocess.run(args, input=script, encoding='utf-8', check=True, timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='hp-ops-') as tmp:
        test_labs(Path(tmp))
        test_api(Path(tmp))
    test_collector()
    test_js()
    print('lab guards, Lumen collector, console API and frontend checks passed')
