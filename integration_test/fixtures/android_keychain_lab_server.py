"""Run from the temporary directory prepared by android_keychain_lab_certs.sh.

Use an Android emulator with the lab CA trusted by the app and WebView, and
import client.pfx into Android KeyChain. Reverse TCP ports 18443 and 18445
through 18448 with adb. The emulator reaches the provider at 10.0.2.2:18444.
Remove token-issued before testing token creation. The logs contain booleans
indicating whether the client offered its certificate and used an API token.
Run check_android_keychain_lab.py with a fresh log after the integration test.
"""

import http.server
import json
import ssl
import threading
from pathlib import Path

TOKEN = 'a' * 40
token_state = Path('token-issued')
log_lock = threading.Lock()


def log(message):
    with log_lock:
        print(message, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_HEAD(self):
        self.respond()

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def do_PATCH(self):
        self.respond()

    def send_payload(self, status, body=None, **headers):
        if isinstance(body, (dict, list)):
            content = json.dumps(body).encode()
            mime = 'application/json'
        elif isinstance(body, bytes):
            content, mime = body, 'application/octet-stream'
        elif body is None:
            content, mime = b'', 'text/plain'
        else:
            content, mime = body.encode(), 'text/html'
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('X-Api-Version', '9')
        for name, value in headers.items():
            self.send_header(name.replace('_', '-'), value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(content)

    def respond(self):
        mode = self.server.mode
        path = self.path.split('?')[0]
        cert = bool(self.connection.getpeercert())
        cookie = self.headers.get('Cookie', '')
        has_token = self.headers.get('Authorization') == 'Token ' + TOKEN
        session = 'sessionid=synthetic' in cookie
        csrf = self.headers.get('X-CSRFToken') == 'synthetic-csrf'
        size = int(self.headers.get('Content-Length', '0'))
        if size:
            self.rfile.read(size)
        log(f'{mode} {self.command} {path} client={cert} token={has_token} '
            f'session={session} csrf={csrf} bytes={size}')
        if mode == 'outsider':
            return self.send_payload(200, """
              <script>
                fetch('/bridge-' + (typeof window.PaperlessWebLogin));
              </script>
            """)
        if mode in ('paperless', 'dex', 'wrong-host', 'untrusted') and not cert:
            return self.send_payload(400, 'No required SSL certificate was sent')
        if mode == 'dex':
            return self.send_payload(200, """
              <input type="text" id="username" aria-label="Synthetic user">
              <input type="password" id="password" aria-label="Synthetic password">
              <iframe src="https://127.0.0.1:18445/foreign"></iframe>
              <button onclick="
                if (typeof window.PaperlessWebLogin === 'undefined') {
                  location.href='https://127.0.0.1:18443/callback';
                }
              ">Finish synthetic Dex sign-in</button>
            """)
        if path == '/':
            return self.send_payload(302, Location='/accounts/login/')
        if path == '/accounts/login/':
            return self.send_payload(200, """
              <form method="post" action="/accounts/oidc/dex/login/?process=login">
                <input type="hidden" name="csrfmiddlewaretoken" value="lab-only">
                <button><span>Dex</span> SSO</button>
              </form>
            """)
        if path == '/accounts/oidc/dex/login/' and self.command == 'POST' and size > 0:
            return self.send_payload(303, Location='https://10.0.2.2:18444/login')
        if path == '/callback':
            return self.send_payload(302, Location='/app',
                Set_Cookie='sessionid=synthetic; HttpOnly; Secure; Path=/')
        if path == '/app':
            return self.send_payload(200, '<h1>Authenticated Paperless fixture</h1>',
                Set_Cookie='csrftoken=synthetic-csrf; Secure; Path=/')
        if path == '/api/schema/':
            return self.send_payload(200)
        if path == '/api/profile/':
            return self.send_payload(200, {'auth_token': TOKEN if token_state.exists() else None}) if session or has_token else self.send_payload(403)
        if path == '/api/profile/generate_auth_token/' and self.command == 'POST':
            if not session or not csrf or token_state.exists():
                return self.send_payload(403)
            token_state.touch()
            return self.send_payload(200, '"' + TOKEN + '"', Content_disposition='inline')
        if path == '/api/token/' and self.command == 'POST' and size:
            return self.send_payload(200, {'token': TOKEN})
        if not has_token:
            return self.send_payload(403)
        if path == '/api/ui_settings/':
            return self.send_payload(200, {'user': {'id': 1, 'username': 'lab'}, 'permissions': []})
        if path.startswith('/api/documents/') and path.endswith('/external/'):
            return self.send_payload(302, Location='https://127.0.0.1:18445/api/foreign/')
        if path.startswith('/api/documents/') and path.endswith('/redirect/'):
            return self.send_payload(302, Location='/api/documents/1/download/')
        if path.startswith('/api/documents/') and path.endswith(('/download/', '/preview/', '/thumb/')):
            return self.send_payload(200, b'DOC!' * 300_000)
        if path == '/api/documents/post_document/' and self.command == 'POST' and size > 100_000:
            return self.send_payload(200, 'fixture-task')
        if path.startswith('/api/documents/') and self.command in ('POST', 'PATCH'):
            return self.send_payload(200, {'size': size})
        if path in ('/api/documents/', '/api/saved_views/', '/api/tags/', '/api/document_types/', '/api/correspondents/'):
            return self.send_payload(200, {'count': 0, 'next': None, 'previous': None, 'results': []})
        return self.send_payload(200, {})

class Server(http.server.ThreadingHTTPServer):
    def get_request(self):
        sock, addr = self.socket.accept()
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except OSError:
            sock.close()
            raise

def tls_message(mode):
    def event(socket, direction, version, content_type, msg_type, data):
        if direction == 'read' and content_type == 22 and msg_type == 1:
            log(f'{mode} client_hello')
        if direction == 'read' and content_type == 22 and msg_type == 11:
            # A TLS 1.3 empty client Certificate has no certificate-list bytes.
            log(f'{mode} client_certificate_present={len(data) > 8}')
    return event

for port, mode, certificate in [
    (18443, 'paperless', 'server'),
    (18444, 'dex', 'server'),
    (18445, 'outsider', 'server'),
    (18446, 'wrong-host', 'wrong'),
    (18447, 'untrusted', 'untrusted'),
    (18448, 'password', 'server'),
]:
    server = Server(('127.0.0.1', port), Handler)
    server.mode = mode
    server.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.ctx.load_cert_chain(f'{certificate}.pem', f'{certificate}.key')
    server.ctx.verify_mode = ssl.CERT_OPTIONAL
    server.ctx.load_verify_locations('ca.pem')
    server.ctx._msg_callback = tls_message(mode)
    threading.Thread(target=server.serve_forever, daemon=True).start()

log('Paperless TLS lab ready')
threading.Event().wait()
