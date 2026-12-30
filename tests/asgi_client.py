import asyncio
import json


class AsgiResponse:

    def __init__(self, status, headers, body):
        self.status_code = status
        self.headers = {k.decode('latin-1').lower(): v.decode('latin-1') for k, v in headers}
        self.body = body
        self.text = body.decode('utf-8', 'replace')

    def json(self):
        return json.loads(self.body)


class AsgiClient:
    """Client mínimo por ASGI direto (o TestClient deforma paths longos neste setup)."""

    def __init__(self, server):
        self.server = server
        self.cookies = {}

    def request(self, method, path, query='', body=b'', headers=None, chunked=False):
        raw_headers = []
        if self.cookies:
            raw_headers.append((b'cookie', '; '.join(f'{k}={v}' for k, v in self.cookies.items()).encode('latin-1')))
        raw_headers.append((b'user-agent', b'pytest-asgi'))
        for key, value in (headers or {}).items():
            raw_headers.append((key.lower().encode('latin-1'), value.encode('latin-1')))
        if body and not chunked:
            raw_headers.append((b'content-length', str(len(body)).encode('latin-1')))
        scope = {
            'type': 'http', 'method': method, 'path': path, 'query_string': query.encode('latin-1'),
            'headers': raw_headers, 'client': ('testclient', 50000), 'scheme': 'http', 'server': ('testserver', 80),
        }
        messages = []

        async def run():
            if chunked and body:
                half = max(1, len(body) // 2)
                parts = [body[:half], body[half:]]
            else:
                parts = [body]
            index = 0

            async def receive():
                nonlocal index
                if index >= len(parts):
                    return {'type': 'http.disconnect'}
                part = parts[index]
                index += 1
                return {'type': 'http.request', 'body': part, 'more_body': index < len(parts)}

            async def send(message):
                messages.append(message)

            await self.server(scope, receive, send)

        asyncio.run(run())
        start = next(m for m in messages if m['type'] == 'http.response.start')
        body_bytes = b''.join(m.get('body', b'') for m in messages if m['type'] == 'http.response.body')
        response = AsgiResponse(start['status'], start['headers'], body_bytes)
        for key, value in start['headers']:
            if key.decode('latin-1').lower() == 'set-cookie':
                pair = value.decode('latin-1').split(';', 1)[0]
                name, _, val = pair.partition('=')
                if val:
                    self.cookies[name] = val
                else:
                    self.cookies.pop(name, None)
        return response

    def get(self, path, query=''):
        return self.request('GET', path, query=query)

    def post_form(self, path, data, query=''):
        from urllib.parse import urlencode

        body = urlencode(data).encode('utf-8')
        return self.request('POST', path, query=query, body=body,
                            headers={'content-type': 'application/x-www-form-urlencoded'})
