#!/usr/bin/env python3
"""
Ewon Flexy Mock Service
A test target for developing a Metasploit module against CVE-2024-7755.

The vulnerability being modeled: the Ewon Flexy transmits credentials
via HTTP Basic Authentication (base64 encoded), which can be trivially
decoded if observed on the network.

This mock replicates:
  - The device's HTTP Server header ('eWON')
  - The Basic auth realm used by the real device
  - Known endpoints like /rcgi.bin/ParamForm and /config.txt
  - Default credentials adm:adm
  - A capture log to demonstrate the vulnerability in action

Optional services (enabled when their library is installed):
  - HTTPS on port 8443 with a self-signed eWON cert (pip install cryptography)
  - FTP on port 2121 with the same credentials   (pip install pyftpdlib)

Run: python3 ewon_flexy_mock.py
"""

import base64
import logging
import os
import ssl
import threading
import time
from datetime import datetime

from flask import Flask, request, Response, jsonify
from werkzeug.serving import WSGIRequestHandler, make_server

# Replace the default Werkzeug Server header with one that matches a real Ewon
WSGIRequestHandler.server_version = 'eWON'
WSGIRequestHandler.sys_version = ''

app = Flask(__name__)

DEVICE_CONFIG = {
    'model': 'Flexy 205',
    'firmware_version': '14.2s0',
    'serial': 'FLX205-24-081337',
    'mac_address': '00:03:19:AA:BB:CC',  # HMS Industrial Networks OUI
    'hostname': 'eWON',
}

VALID_USERS = {
    'adm': 'adm',
    'usr': 'usr',
}

# Stores every auth attempt seen across all protocols, decoded
auth_capture_log = []

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
log = logging.getLogger('ewon_mock')


# ---------------------------------------------------------------------------
# HTTP auth helpers
# ---------------------------------------------------------------------------

def check_basic_auth(auth_header):
    """Validate Basic auth and log captured credentials."""
    if not auth_header or not auth_header.startswith('Basic '):
        return None

    try:
        encoded = auth_header.split(' ', 1)[1]
        decoded = base64.b64decode(encoded).decode('utf-8')
        username, password = decoded.split(':', 1)

        auth_capture_log.append({
            'timestamp': datetime.now().isoformat(),
            'protocol': 'http',
            'source_ip': request.remote_addr,
            'raw_header': auth_header,
            'decoded_username': username,
            'decoded_password': password,
        })
        log.info(f'[CAPTURE] HTTP {request.remote_addr} sent {username}:{password}')

        if VALID_USERS.get(username) == password:
            return username
    except Exception as e:
        log.warning(f'Auth parse error: {e}')
    return None


def require_auth():
    """Return the 401 challenge that real Ewon devices send."""
    return Response(
        'Authentication required',
        401,
        {'WWW-Authenticate': 'Basic realm="eWON"'}
    )


# ---------------------------------------------------------------------------
# HTTP routes (served on both port 8080 and 8443)
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    user = check_basic_auth(request.headers.get('Authorization'))
    if not user:
        return require_auth()

    html = f'''<!DOCTYPE html>
<html>
<head><title>eWON Flexy</title></head>
<body>
<h1>eWON Flexy Configuration</h1>
<p>Model: {DEVICE_CONFIG['model']}</p>
<p>Firmware: {DEVICE_CONFIG['firmware_version']}</p>
<p>Serial: {DEVICE_CONFIG['serial']}</p>
<p>Welcome, {user}</p>
</body>
</html>'''
    return Response(html, mimetype='text/html')


@app.route('/rcgi.bin/ParamForm')
def param_form():
    user = check_basic_auth(request.headers.get('Authorization'))
    if not user:
        return require_auth()

    ast_param = request.args.get('AST_Param', '')
    return Response(
        f'Processing AST_Param: {ast_param}\nDevice: {DEVICE_CONFIG["model"]}\n',
        mimetype='text/plain'
    )


@app.route('/config.txt')
def config_txt():
    user = check_basic_auth(request.headers.get('Authorization'))
    if not user:
        return require_auth()

    config = f'''[SYSTEM]
Identification:{DEVICE_CONFIG['hostname']}
FWRVersion:{DEVICE_CONFIG['firmware_version']}
SerNum:{DEVICE_CONFIG['serial']}

[USERS]
User1Name:adm
User1Pass:$placeholder_hash$
User2Name:usr
User2Pass:$placeholder_hash$
'''
    return Response(config, mimetype='text/plain')


@app.route('/_capture')
def view_capture():
    """Show all captured auth attempts across all protocols."""
    return jsonify({'count': len(auth_capture_log), 'entries': auth_capture_log})


@app.route('/_reset')
def reset_capture():
    auth_capture_log.clear()
    return jsonify({'status': 'cleared'})


# ---------------------------------------------------------------------------
# HTTPS: self-signed cert mimicking the Ewon's certificate
# ---------------------------------------------------------------------------

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime as _dt
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False


def make_ssl_context():
    """Generate a self-signed cert with eWON identity fields."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u'BE'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u'HMS Industrial Networks'),
        x509.NameAttribute(NameOID.COMMON_NAME, u'eWON'),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_dt.datetime.utcnow())
        .not_valid_after(_dt.datetime.utcnow() + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    import atexit, tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix='.pem') as f:
        f.write(cert_pem)
        certpath = f.name
    with tempfile.NamedTemporaryFile(delete=False, suffix='.pem') as f:
        f.write(key_pem)
        keypath = f.name

    # Clean up temp files on exit; they're only needed at load_cert_chain time
    atexit.register(lambda: os.unlink(certpath) if os.path.exists(certpath) else None)
    atexit.register(lambda: os.unlink(keypath) if os.path.exists(keypath) else None)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certpath, keypath)
    return ctx


def start_https_server():
    ctx = make_ssl_context()
    server = make_server('0.0.0.0', 8443, app, ssl_context=ctx)
    server.serve_forever()


# ---------------------------------------------------------------------------
# FTP: same credentials, captures USER/PASS on the wire
# ---------------------------------------------------------------------------

try:
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    PYFTPDLIB_AVAILABLE = True
except ImportError:
    PYFTPDLIB_AVAILABLE = False


if PYFTPDLIB_AVAILABLE:
    class CapturingAuthorizer(DummyAuthorizer):
        """DummyAuthorizer that logs each USER/PASS attempt to auth_capture_log."""
        def validate_authentication(self, username, password, handler):
            auth_capture_log.append({
                'timestamp': datetime.now().isoformat(),
                'protocol': 'ftp',
                'source_ip': handler.remote_ip,
                'raw_header': f'USER {username} / PASS {password}',
                'decoded_username': username,
                'decoded_password': password,
            })
            log.info(f'[CAPTURE] FTP {handler.remote_ip} sent {username}:{password}')
            return super().validate_authentication(username, password, handler)

    def start_ftp_server():
        authorizer = CapturingAuthorizer()
        for username, password in VALID_USERS.items():
            authorizer.add_user(username, password, '/', perm='elr')

        handler = FTPHandler
        handler.authorizer = authorizer
        handler.banner = 'eWON FTP server ready.'
        handler.passive_ports = range(60000, 60100)

        server = FTPServer(('0.0.0.0', 2121), handler)
        server.serve_forever()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    active_ports = []

    # HTTP (always on)
    http_server = make_server('0.0.0.0', 8080, app)
    threading.Thread(target=http_server.serve_forever, daemon=True).start()
    active_ports.append('HTTP  → http://127.0.0.1:8080')

    # HTTPS (optional)
    if CRYPTOGRAPHY_AVAILABLE:
        threading.Thread(target=start_https_server, daemon=True).start()
        active_ports.append('HTTPS → https://127.0.0.1:8443  (self-signed cert, CN=eWON)')
    else:
        active_ports.append('HTTPS → DISABLED  (pip install cryptography)')

    # FTP (optional)
    if PYFTPDLIB_AVAILABLE:
        threading.Thread(target=start_ftp_server, daemon=True).start()
        active_ports.append('FTP   → ftp://127.0.0.1:2121')
    else:
        active_ports.append('FTP   → DISABLED  (pip install pyftpdlib)')

    services = '\n'.join(f'  {p}' for p in active_ports)

    banner = f'''
{'=' * 60}
Ewon Flexy Mock Service
{'=' * 60}
Model:    {DEVICE_CONFIG['model']}
Firmware: {DEVICE_CONFIG['firmware_version']}
Default credentials: adm:adm  |  usr:usr

{services}

Auth-protected endpoints:
  GET /                      Main interface
  GET /rcgi.bin/ParamForm    Config block retrieval
  GET /config.txt            Device config file

Debug endpoints (not on real devices):
  GET /_capture              View all captured auth attempts
  GET /_reset                Clear capture log
{'=' * 60}
'''
    print(banner)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('\nShutting down.')
