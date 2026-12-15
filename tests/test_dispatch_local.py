"""Exercise the real TCP dispatcher on ephemeral loopback ports; no Docker or external traffic."""
import asyncio
import json
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from hp.dispatcher import Dispatcher
from hp.sim import REG, http, mc
from test_v3_local import FakePersona, FakeSession

MARK = 'sensitive-test-marker'


class Settings(dict):
    limits = {'handshake_timeout': 2}


class Core:
    def __init__(self):
        self.settings = Settings(tcp_proxy_port=10000)
        self.router = SimpleNamespace(lookup=lambda port: {'service': 'http'},
                                      detect=lambda prefix, port: {'service': 'http'})
        self.dynbackends = object()
        self.sessions = SimpleNamespace(end=lambda s, reason: setattr(s, 'ended', reason))
        self.persona = FakePersona()
        self.persona.app_for = lambda port: 'homeassistant' if port == 8123 else 'generic'
        self.persona.http_apps = [{'path': '/admin', 'app': 'tomcat'}]
        self.persona.users = [{'name': 'builder'}]

    def persona_for(self, ip):
        return self.persona

    def new_session(self, ip, sport, port, proto, service, persona):
        self.last = FakeSession()
        self.last.service = service
        self.last.dest_port = port
        return self.last


def request(path, obj=None, method=None):
    method = method or ('POST' if obj is not None else 'GET')
    body = json.dumps(obj).encode() if obj is not None else b''
    return (f'{method} {path} HTTP/1.1\r\nHost: {MARK}\r\nUser-Agent: {MARK}\r\n'
            f'Authorization: Bearer {MARK}\r\nContent-Type: application/json\r\n'
            f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body


def frame(data, opcode=1):
    payload = json.dumps(data).encode() if opcode == 1 else data
    mask = b'test'
    n = len(payload)
    size = bytes([128 + n]) if n < 126 else b'\xfe' + struct.pack('>H', n)
    return bytes([128 + opcode]) + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def frames(raw):
    result = []
    while raw:
        op, length = raw[:2]
        raw = raw[2:]
        if length == 126:
            length = int.from_bytes(raw[:2], 'big')
            raw = raw[2:]
        assert len(raw) >= length
        payload, raw = raw[:length], raw[length:]
        result.append(json.loads(payload) if op == 129 else (op, payload))
    return result


async def main():
    core = Core()
    dispatcher = Dispatcher(core)
    local = {}
    backend = AsyncMock(return_value=True)

    async def exchange(port, packet, split=0):
        if port not in local:
            local[port] = await dispatcher.start_test_listener(port)
        reader, writer = await asyncio.open_connection('127.0.0.1', local[port])
        try:
            if split:
                writer.write(packet[:split])
                await writer.drain()
                await asyncio.sleep(0.01)
            writer.write(packet[split:])
            await writer.drain()
            writer.write_eof()
            data = await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()
            await writer.wait_closed()
        s = core.last
        assert s.ended != 'error', s.events
        return data

    async def form_post(port, path, fields, status=200):
        from urllib.parse import urlencode
        body = urlencode(fields).encode()
        wire = (f'POST {path} HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body
        raw = await exchange(port, wire)
        head, payload = raw.split(b'\r\n\r\n', 1)
        assert head.startswith(f'HTTP/1.1 {status} '.encode()), (path, head)
        return payload

    async def get(port, path, obj=None, status=200, method=None, split=0):
        wire = await exchange(port, request(path, obj, method), split)
        head, body = wire.split(b'\r\n\r\n', 1)
        assert head.startswith(f'HTTP/1.1 {status} '.encode()), (port, path, head)
        assert MARK.encode() not in body
        if method == 'HEAD':
            assert not body and b'Content-Length: 0\r\n' not in head
        elif b'application/json' in head:
            return json.loads(body)
        return body

    try:
        with patch('hp.dispatcher.try_backend', backend):
            for port in http.DEDICATED.keys() | http.SHARED:
                assert REG.get(port) is http.http_handler, port
            assert (await get(80, '/api/client?key=' + MARK, split=2))['data']
            first_events = repr(core.last.events)
            assert "'detail': 'raw_request'" in first_events and 'key=' + MARK in first_events
            assert 'Bearer ' + MARK in first_events
            assert ('api_key', MARK, 'pterodactyl-api', 'token') in core.last.logins
            assert (await get(23333, '/api/overview'))['data']['instances']['total'] == 3
            assert (await get(8123, '/up/configuration'))['defaultworld'] == 'world'
            assert (await get(8100, '/settings.json'))['maps']
            assert (await get(8000, '/version'))['version']
            for path in ('/health', '/health_generate'):
                assert await get(8000, path) == b''
            assert (await get(8000, '/load'))['server_load'] == 0
            assert (await get(8000, '/v1/models'))['data']
            assert (await get(11434, '/api/tags'))['models']
            data = {'messages': [{'role': MARK, 'content': MARK}], 'model': MARK}
            assert (await get(8000, '/v1/chat/completions', data))['choices']
            ai_events = repr(core.last.events)
            assert "'roles': ['" + MARK + "']" in ai_events and "'prompt': '" + MARK in ai_events
            assert "'model': '" + MARK in ai_events
            assert (await get(8000, '/v1/completions', {'messages': 1, 'prompt': MARK}))['usage']
            assert b'[DONE]' in await get(8080, '/v1/chat/completions', {**data, 'stream': True})
            tok = await get(8000, '/tokenize', {'model': 'local-model', 'prompt': MARK + ' two'})
            assert tok['count'] == 2 and tok['tokens']
            assert (await get(8000, '/detokenize', {'tokens': tok['tokens']}))['tokens'] == tok['tokens']
            assert (await get(8000, '/pooling', {'model': 'local-model', 'input': MARK}))['data']
            assert (await get(8000, '/score', {'text_1': MARK, 'text_2': 'other'}))['data'][0]['score'] >= 0
            reranked = await get(8000, '/rerank', {'query': MARK, 'documents': ['a', 'b', 'c']})
            assert len(reranked['results']) == 3
            resp = await get(8000, '/v1/responses', {'model': 'local-model', 'input': MARK})
            assert resp['output_text'] and resp['output'][0]['type'] == 'message'
            raw_resp = await get(8000, '/v1/responses', {'model': 'local-model', 'input': MARK, 'stream': True})
            assert b'event: response.completed' in raw_resp
            await get(11434, '/api/embed', {'input': ['x'] * 65}, status=400)
            await get(8000, '/v1/chat/completions', {'messages': 7}, status=400)
            assert b'Harbor Notes' in await get(18089, '/')
            for path in ('/review', '/review/builds', '/review/builds/47', '/review/decision/public'):
                assert b'Harbor Notes' in await get(18089, path)
            assert (await get(18089, '/api/exports/47?token=' + MARK))['download'] is False
            assert 'DECEPTION' in repr(core.last.events)
            await get(18089, '/review', method='HEAD')
            assert b'Practice range' in await get(18089, '/range')
            assert b'flag{' not in await get(18089, '/range/login')
            page = await form_post(18089, '/range/login',
                                   {'username': "admin' --", 'password': MARK})
            assert b'flag{synthetic-login-bypass}' in page
            assert any(ev[0][1].get('protocol') == 'harbor-range' and ev[0][1].get('input') == "admin' --"
                       and ev[0][1].get('solved') for ev in core.last.events)
            assert MARK in repr(core.last.events)  # raw body is retained
            page = await form_post(18089, '/range/ping', {'host': '127.0.0.1; ' + MARK})
            assert b'flag{synthetic-command-output}' in page
            page = await form_post(18089, '/range/file', {'file': '../../etc/passwd'})
            assert b'flag{synthetic-traversal-fixture}' in page and b'www-data' in page
            assert b'flag{' not in await form_post(18089, '/range/login', {'username': 'normal'})
            await get(18089, '/range', method='POST', obj={}, status=405)
            await get(18089, '/.env', status=404)
            await get(18089, '/admin/' + MARK, status=404)
            await get(18089, '/cmd.php', {'password': MARK}, status=405)
            await get(18089, '/', status=405, method='OPTIONS')
            assert b'Harbor' not in await get(8099, '/', status=503)

            sent = await get(5700, '/', {'action': 'send_group_msg', 'params': {'group_id': 1, 'message': MARK}})
            assert sent['data']['message_id']
            onebot_events = repr(core.last.events)
            assert "'message': '" + MARK in onebot_events and "'body': '" in onebot_events
            assert (await get(5712, '/', {'action': 'get_version'}))['data']['onebot_version'] == '12'
            assert 'get_status' in (await get(5712, '/', {'action': 'get_supported_actions'}))['data']
            bad = await get(5712, '/', {'action': MARK, 'echo': 'ref'})
            assert bad['retcode'] == 10002 and bad['echo'] == 'ref'
            assert (await get(5712, '/', {'action': 'get_status', 'params': []}))['retcode'] == 10003
            await get(5712, '/', status=405)
            await get(5712, '/other', {}, status=404)
            ws = (f'GET / HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  f'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n'
                  f'X-Self-Id: {MARK}\r\nUser-Agent: {MARK}\r\n\r\n').encode()
            for port, echo in ((6700, 42), (5712, 'ref')):
                wire = ws + frame({'action': 'get_status', 'echo': echo, 'padding': MARK * 12})
                wire += frame(b'ok', 9) + frame([]) + frame({'action': 'get_version'}) + frame(b'', 8)
                header, raw = (await exchange(port, wire, len(ws) + 1)).split(b'\r\n\r\n', 1)
                assert b'101 Switching Protocols' in header
                status, pong, malformed, version, close = frames(raw)
                assert status['echo'] == echo and pong == (138, b'ok') and close == (136, b'')
                assert malformed['status'] == 'failed'
                assert ('bots' in status['data']) == (port == 5712)
                assert ('online' in status['data']) == (port == 6700)
                assert (version['retcode'] == 0) == (port == 5712)
                assert MARK in repr(core.last.events) and 'websocket_frame' in repr(core.last.events)
            incomplete = await exchange(5712, ws + frame({'action': 'get_status'})[:-1])
            assert not incomplete.split(b'\r\n\r\n', 1)[1]

            address = MARK.encode() * 9 + b'\x00FML\x00'
            handshake = mc._packet(0, mc._varint(769) + mc._string(address) + struct.pack('>HB', 25565, 1))
            ping = mc._packet(1, bytes(range(8)))
            raw = await exchange(25565, handshake + mc._packet(0) + ping)
            assert raw.endswith(ping) and b'builder' in raw and "'legacy_forge': True" in repr(core.last.events)
            mc_events = repr(core.last.events)
            assert MARK in mc_events and "'server_address':" in mc_events
            # Login-start identity is retained in an AUTH credential event.
            login_payload = mc._packet(0, mc._string(MARK))
            login_state = mc._packet(0, mc._varint(769) + mc._string(b'localhost')
                                     + struct.pack('>HB', 25565, 2))
            await exchange(25577, login_state + login_payload)
            assert MARK in repr(core.last.events) and core.last.logins
            for invalid in (b'\x80' * 6, b'\x10\x00', mc._packet(0, b'\x80'), handshake + mc._packet(2)):
                assert not await exchange(25577, invalid)
            backend.assert_not_awaited()
            # A non-special first request must still reach the original backend intact.
            wire = request('/ordinary')
            assert not await exchange(80, wire, split=3)
            backend.assert_awaited_once()
            ctx = backend.await_args.args[0]
            assert backend.await_args.kwargs['prefix'] + await ctx.reader.read() == wire
    finally:
        dispatcher.stop()
        for server in dispatcher.servers:
            await server.wait_closed()
    print('dispatcher loopback, protocol and full-retention tests passed')


if __name__ == '__main__':
    asyncio.run(main())
