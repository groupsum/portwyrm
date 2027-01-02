from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.sync.server import serve

pytestmark = pytest.mark.skipif(
    os.getenv("PORTWYRM_RUN_DOCKER_TESTS") != "1",
    reason="set PORTWYRM_RUN_DOCKER_TESTS=1 to run real container protocols",
)


class _HTTP3Client(QuicConnectionProtocol):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.response: asyncio.Future[dict[bytes, bytes]] = (
            asyncio.get_running_loop().create_future()
        )

    def quic_event_received(self, event: QuicEvent) -> None:
        for message in self.http.handle_event(event):
            if isinstance(message, HeadersReceived) and not self.response.done():
                self.response.set_result(dict(message.headers))


async def _http3_status(port: int, host: str, certificate: Path) -> bytes:
    config = QuicConfiguration(
        is_client=True, alpn_protocols=H3_ALPN, server_name=host, cafile=str(certificate)
    )
    async with (
        asyncio.timeout(10),
        connect("127.0.0.1", port, configuration=config, create_protocol=_HTTP3Client) as client,
    ):
        stream = client._quic.get_next_available_stream_id()
        client.http.send_headers(
            stream,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", host.encode()),
                (b":path", b"/"),
            ],
            end_stream=True,
        )
        client.transmit()
        return (await client.response)[b":status"]


@pytest.mark.parametrize("listener", ["8443/udp", "8444/udp"], ids=["nginx", "sni-passthrough"])
def test_container_serves_http3_with_explicit_quic_configuration(
    tmp_path: Path, listener: str
) -> None:
    image = os.getenv("PORTWYRM_TEST_IMAGE", "portwyrm:s1-test")
    container = f"portwyrm-http3-{uuid.uuid4().hex[:10]}"
    host = "backend.example.test"
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (tmp_path / "nginx.conf").write_text(
        f"""events {{}}
http {{
    server {{
        listen 8443 quic reuseport;
        server_name {host};
        ssl_certificate /smoke/cert.pem;
        ssl_certificate_key /smoke/key.pem;
        ssl_protocols TLSv1.3;
        location / {{ return 200; }}
    }}
}}
""",
        encoding="utf-8",
    )
    (tmp_path / "routes.json").write_text(
        json.dumps(
            {
                "version": 1,
                "listeners": [
                    {
                        "listen_address": "0.0.0.0",
                        "incoming_port": 8444,
                        "routes": [
                            {
                                "server_name": host,
                                "alpn": "h3",
                                "target": "127.0.0.1",
                                "target_port": 8443,
                                "idle_timeout_seconds": 30,
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    try:
        _docker(
            "run",
            "-d",
            "--name",
            container,
            "-p",
            f"127.0.0.1::{listener}",
            "--mount",
            f"type=bind,source={tmp_path},target=/smoke,readonly",
            "--entrypoint",
            "sh",
            image,
            "-ec",
            "nginx -c /smoke/nginx.conf; "
            "exec python -m portwyrm.runtime.quic_router --config /smoke/routes.json --port 8444",
        )
        port = _published_port(container, listener)
        assert asyncio.run(_http3_status(port, host, cert_path)) == b"200"
    finally:
        _docker("rm", "-f", container, check=False)


def test_namecheap_renewal_reloads_the_certificate_served_by_nginx() -> None:
    image = os.getenv("PORTWYRM_TEST_IMAGE", "portwyrm:s1-test")
    container = f"portwyrm-renewal-{uuid.uuid4().hex[:10]}"
    host = "tenant.login.example.test"
    _docker(
        "run",
        "-d",
        "--name",
        container,
        "-p",
        "127.0.0.1::81",
        "-p",
        "127.0.0.1::443",
        "-e",
        "INITIAL_ADMIN_EMAIL=admin@example.test",
        "-e",
        "INITIAL_ADMIN_PASSWORD=correct-password",
        "-e",
        "PORTWYRM_INITIAL_ADMIN_REQUIRE_PASSWORD_CHANGE=0",
        image,
    )
    try:
        api_port = _published_port(container, "81/tcp")
        tls_port = _published_port(container, "443/tcp")
        _wait_ready(api_port, container)
        # Replace the ACME client in this disposable container only. Nginx,
        # the renewal API, and the persisted credential path stay real.
        _docker(
            "exec",
            container,
            "sh",
            "-ec",
            """cat > /usr/local/bin/certbot <<'CERTBOT'
#!/bin/sh
set -eu
serial=1
while [ "$#" -gt 0 ]; do
    case "$1" in
        --cert-name) name=$2; shift ;;
        --config-dir) config=$2; shift ;;
        --dns-namecheap-credentials) credentials=$2; shift ;;
        --force-renewal) serial=2 ;;
    esac
    shift
done
test -f "$credentials"
if [ "$serial" = 2 ]; then
    case "$credentials" in */.dns-credentials/*) ;; *) exit 1 ;; esac
fi
live="$config/live/$name"
mkdir -p "$live"
openssl req -x509 -nodes -newkey rsa:2048 -days 90 -set_serial "$serial" \
    -subj '/CN=*.login.example.test' -addext 'subjectAltName=DNS:*.login.example.test' \
    -keyout "$live/privkey.pem" -out "$live/cert.pem" >/dev/null 2>&1
cp "$live/cert.pem" "$live/chain.pem"
CERTBOT
chmod +x /usr/local/bin/certbot""",
        )
        base = f"http://127.0.0.1:{api_port}/api"
        token = _json_request(
            f"{base}/tokens",
            method="POST",
            payload={
                "identity": "admin@example.test",
                "secret": "correct-password",
                "scope": "user",
            },
        )["result"]["token"]
        response = _json_request(
            f"{base}/nginx/certificates/request",
            method="POST",
            token=token,
            payload={
                "domain_names": ["*.login.example.test"],
                "email": "admin@example.test",
                "challenge_type": "dns-01",
                "dns_provider": "namecheap",
                "dns_credentials": {
                    "dns_namecheap_username": "test",
                    "dns_namecheap_api_key": "test-key",
                },
            },
        )
        certificate_id = response.get("result", response)["id"]
        _json_request(
            f"{base}/nginx/dead-hosts",
            method="POST",
            token=token,
            payload={"domain_names": ["*.login.example.test"], "certificate_id": certificate_id},
        )

        # Trust the disposable certificate directly, while keeping SNI and hostname validation.
        def wait_for_certificate() -> None:
            certificate = _docker(
                "exec", container, "cat", f"/etc/letsencrypt/live/npm-{certificate_id}/cert.pem"
            ).stdout
            context = ssl.create_default_context(cadata=certificate)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            last_error = None
            for _attempt in range(40):
                try:
                    with (
                        socket.create_connection(("127.0.0.1", tls_port), timeout=2) as raw,
                        context.wrap_socket(raw, server_hostname=host) as connection,
                    ):
                        assert connection.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(
                            certificate
                        )
                        return
                except OSError as error:
                    last_error = error
                    time.sleep(0.25)
            raise AssertionError(
                "Nginx did not serve the current wildcard certificate"
            ) from last_error

        wait_for_certificate()
        initial = _docker(
            "exec",
            container,
            "openssl",
            "x509",
            "-noout",
            "-serial",
            "-in",
            f"/etc/letsencrypt/live/npm-{certificate_id}/cert.pem",
        ).stdout.strip()
        assert initial == "serial=01"
        _json_request(
            f"{base}/nginx/certificates/{certificate_id}/renew?force=true",
            method="POST",
            token=token,
        )
        assert (
            _docker(
                "exec",
                container,
                "openssl",
                "x509",
                "-noout",
                "-serial",
                "-in",
                f"/etc/letsencrypt/live/npm-{certificate_id}/cert.pem",
            ).stdout.strip()
            == "serial=02"
        )
        wait_for_certificate()
    finally:
        _docker("rm", "-f", container, check=False)


class _HTTPHandler(BaseHTTPRequestHandler):
    requests: ClassVar[dict[str, int]] = {}

    def do_GET(self) -> None:
        self.requests[self.path] = self.requests.get(self.path, 0) + 1
        body = f"portwyrm-upstream:{self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _TCPEcho(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.sendall(self.request.recv(4096))


class _UDPEcho(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        sock.sendto(data, self.client_address)


@contextmanager
def _server(server: Any) -> Iterator[Any]:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def _websocket_server() -> Iterator[int]:
    def echo(connection: Any) -> None:
        for message in connection:
            connection.send(message)

    server = serve(echo, "0.0.0.0", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.socket.getsockname()[1])
    finally:
        server.shutdown()
        thread.join(timeout=5)


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        check=check,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _published_port(container: str, target: str) -> int:
    output = _docker("port", container, target).stdout.strip()
    return int(output.rsplit(":", 1)[1])


def _json_request(
    url: str,
    *,
    method: str = "GET",
    token: str | None = None,
    payload: dict[str, Any] | None = None,
) -> Any:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read())


def _wait_ready(api_port: int, container: str) -> None:
    for _attempt in range(60):
        try:
            result = _json_request(f"http://127.0.0.1:{api_port}/health/ready")
            if result["status"] == "ok":
                return
        except (OSError, urllib.error.URLError):
            time.sleep(0.25)
    logs = _docker("logs", container, check=False).stdout
    raise AssertionError(f"Portwyrm did not become ready:\n{logs}")


def _http(
    port: int, host: str, path: str = "/", *, authorization: str | None = None
) -> tuple[int, dict[str, str], bytes]:
    headers = {"Host": host}
    if authorization is not None:
        headers["Authorization"] = authorization
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    body = response.read()
    headers = {key.lower(): value for key, value in response.getheaders()}
    connection.close()
    return response.status, headers, body


def _websocket_echo(port: int, host: str, message: bytes) -> bytes:
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(
            (
                "GET /socket HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        )
        handshake = b""
        while b"\r\n\r\n" not in handshake:
            chunk = connection.recv(4096)
            if not chunk:
                raise AssertionError("WebSocket handshake connection closed before a response")
            handshake += chunk
        assert handshake.startswith(b"HTTP/1.1 101")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        )
        assert expected_accept in handshake

        mask = secrets.token_bytes(4)
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(message))
        connection.sendall(bytes((0x81, 0x80 | len(message))) + mask + masked)
        header = connection.recv(2)
        assert header[0] & 0x0F == 1
        length = header[1] & 0x7F
        return connection.recv(length)


def _wait_websocket_echo(port: int, host: str, message: bytes) -> bytes:
    deadline = time.monotonic() + 10
    while True:
        try:
            return _websocket_echo(port, host, message)
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)


def _wait_http(
    port: int, host: str, path: str, predicate: Callable[[tuple[int, dict[str, str], bytes]], bool]
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + 10
    while True:
        try:
            result = _http(port, host, path)
            if predicate(result):
                return result
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError(f"Nginx route for {host}{path} did not converge")
        time.sleep(0.2)


def _wait_http_connection_closed(port: int, host: str, path: str) -> None:
    deadline = time.monotonic() + 10
    while True:
        try:
            _http(port, host, path)
        except http.client.RemoteDisconnected:
            return
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError(f"Nginx route for {host}{path} did not close the connection")
        time.sleep(0.2)


def _wait_tcp_echo(port: int, message: bytes) -> None:
    deadline = time.monotonic() + 10
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                client.sendall(message)
                if client.recv(64) == message:
                    return
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("TCP stream did not converge")
        time.sleep(0.2)


def _wait_udp_echo(port: int, message: bytes) -> None:
    deadline = time.monotonic() + 10
    while True:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(1)
                client.sendto(message, ("127.0.0.1", port))
                if client.recv(64) == message:
                    return
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("UDP stream did not converge")
        time.sleep(0.2)


def test_s1_real_http_websocket_cache_redirect_dead_tcp_and_udp() -> None:
    image = os.getenv("PORTWYRM_TEST_IMAGE", "portwyrm:s1-test")
    suffix = uuid.uuid4().hex[:10]
    network = f"portwyrm-s1-{suffix}"
    container = f"portwyrm-s1-{suffix}"
    http_server = ThreadingHTTPServer(("0.0.0.0", 0), _HTTPHandler)
    tcp_server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), _TCPEcho)
    udp_server = socketserver.ThreadingUDPServer(("0.0.0.0", 0), _UDPEcho)
    _HTTPHandler.requests = {}

    with ExitStack() as stack:
        stack.enter_context(_server(http_server))
        stack.enter_context(_server(tcp_server))
        stack.enter_context(_server(udp_server))
        websocket_port = stack.enter_context(_websocket_server())
        linux_host_network = sys.platform.startswith("linux")
        if not linux_host_network:
            _docker("network", "create", network)
            stack.callback(lambda: _docker("network", "rm", network, check=False))
        network_args = (
            ["--network", "host"]
            if linux_host_network
            else [
                "--network",
                network,
                "--add-host",
                "host.docker.internal:host-gateway",
                "-p",
                "127.0.0.1::80",
                "-p",
                "127.0.0.1::81",
                "-p",
                "127.0.0.1::19091/tcp",
                "-p",
                "127.0.0.1::19092/udp",
            ]
        )
        _docker(
            "run",
            "-d",
            "--name",
            container,
            *network_args,
            "-e",
            "PORTWYRM_BASIC_AUTH_CACHE_HOST=protected.example.test",
            "-e",
            "INITIAL_ADMIN_EMAIL=admin@example.test",
            "-e",
            "INITIAL_ADMIN_PASSWORD=correct-password",
            "-e",
            "PORTWYRM_INITIAL_ADMIN_REQUIRE_PASSWORD_CHANGE=0",
            image,
        )
        stack.callback(lambda: _docker("rm", "-f", container, check=False))

        http_port = 80 if linux_host_network else _published_port(container, "80/tcp")
        api_port = 81 if linux_host_network else _published_port(container, "81/tcp")
        tcp_port = 19091 if linux_host_network else _published_port(container, "19091/tcp")
        udp_port = 19092 if linux_host_network else _published_port(container, "19092/udp")
        upstream_host = "127.0.0.1" if linux_host_network else "host.docker.internal"
        _wait_ready(api_port, container)
        control_ui = _http(api_port, "127.0.0.1", "/ui/")
        assert control_ui[0] == 200
        assert b"Portwyrm Control Plane" in control_ui[2]
        _docker("exec", container, "sh", "-c", "! command -v node && ! command -v npm")
        assets = re.findall(rb'(?:src|href)="(/ui/assets/[^"]+)"', control_ui[2])
        assert {url.rsplit(b".", 1)[-1] for url in assets} >= {b"js", b"css"}
        for url in assets:
            status, _, body = _http(api_port, "127.0.0.1", url.decode())
            assert status == 200 and body
        _wait_http_connection_closed(http_port, "127.0.0.1", "/ui/")
        login = _json_request(
            f"http://127.0.0.1:{api_port}/api/tokens",
            method="POST",
            payload={
                "identity": "admin@example.test",
                "secret": "correct-password",
                "scope": "user",
            },
        )
        token = login["result"]["token"]

        def create(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            return _json_request(
                f"http://127.0.0.1:{api_port}{path}",
                method="POST",
                token=token,
                payload=payload,
            )

        create(
            "/api/nginx/proxy-hosts",
            {
                "domain_names": ["app.example.test"],
                "forward_scheme": "http",
                "forward_host": upstream_host,
                "forward_port": http_server.server_port,
                "caching_enabled": 1,
                "enabled": 1,
            },
        )
        assert (
            _wait_http(
                http_port,
                "app.example.test",
                "/",
                lambda result: result[2] == b"portwyrm-upstream:/",
            )[2]
            == b"portwyrm-upstream:/"
        )
        protected_host = "protected.example.test"
        access_list = create(
            "/api/nginx/access-lists",
            {
                "name": "Approved users",
                "items": [{"username": "alice", "password": "approved-password"}],
            },
        )
        create(
            "/api/nginx/proxy-hosts",
            {
                "domain_names": [protected_host],
                "forward_scheme": "http",
                "forward_host": upstream_host,
                "forward_port": http_server.server_port,
                "access_list_id": access_list["id"],
                "enabled": 1,
            },
        )
        config = _docker(
            "exec",
            container,
            "sh",
            "-ec",
            "grep -lF 'auth_request /.portwyrm/basic-auth;' /data/nginx/current/http/proxy-*.conf",
        ).stdout
        assert config.strip()
        anonymous = _wait_http(http_port, protected_host, "/", lambda result: result[0] == 401)
        assert anonymous[1]["www-authenticate"].startswith("Basic ")

        wrong = base64.b64encode(b"alice:wrong-password").decode("ascii")
        approved = base64.b64encode(b"alice:approved-password").decode("ascii")
        rejected = _http(http_port, protected_host, authorization=f"Basic {wrong}")
        accepted = _http(http_port, protected_host, authorization=f"Basic {approved}")
        assert (rejected[0], accepted[0]) == (401, 200)
        assert rejected[1]["www-authenticate"].startswith("Basic ")
        assert accepted[2] == b"portwyrm-upstream:/"
        assert _http(http_port, protected_host, authorization=f"Basic {approved}")[0] == 200
        assert _http(http_port, protected_host, "/.portwyrm/basic-auth")[0] == 404
        _json_request(
            f"http://127.0.0.1:{api_port}/api/nginx/access-lists/{access_list['id']}",
            method="PUT",
            token=token,
            payload={
                "name": "Approved users",
                "items": [{"username": "alice", "password": "rotated-password"}],
            },
        )
        assert _http(http_port, protected_host, authorization=f"Basic {approved}")[0] == 401
        rotated = base64.b64encode(b"alice:rotated-password").decode("ascii")
        assert _http(http_port, protected_host, authorization=f"Basic {rotated}")[0] == 200

        create(
            "/api/nginx/proxy-hosts",
            {
                "domain_names": ["socket.example.test"],
                "forward_scheme": "http",
                "forward_host": upstream_host,
                "forward_port": websocket_port,
                "allow_websocket_upgrade": 1,
                "enabled": 1,
            },
        )
        assert _wait_websocket_echo(http_port, "socket.example.test", b"hello") == b"hello"
        create(
            "/api/nginx/redirection-hosts",
            {
                "domain_names": ["old.example.test"],
                "forward_domain_name": "new.example.test",
                "forward_scheme": "http",
                "forward_http_code": 308,
                "preserve_path": 1,
                "enabled": 1,
            },
        )
        redirect = _wait_http(
            http_port,
            "old.example.test",
            "/path?value=1",
            lambda result: result[0] == 308,
        )
        assert redirect[1]["location"] == "http://new.example.test/path?value=1"
        create(
            "/api/nginx/dead-hosts",
            {"domain_names": ["gone.example.test"], "enabled": 1},
        )
        assert (
            _wait_http(http_port, "gone.example.test", "/", lambda result: result[0] == 404)[0]
            == 404
        )
        create(
            "/api/nginx/streams",
            {
                "incoming_port": 19091,
                "forwarding_host": upstream_host,
                "forwarding_port": tcp_server.server_address[1],
                "tcp_forwarding": 1,
                "udp_forwarding": 0,
                "enabled": 1,
            },
        )
        _wait_tcp_echo(tcp_port, b"tcp-echo")
        create(
            "/api/nginx/streams",
            {
                "incoming_port": 19092,
                "forwarding_host": upstream_host,
                "forwarding_port": udp_server.server_address[1],
                "tcp_forwarding": 0,
                "udp_forwarding": 1,
                "enabled": 1,
            },
        )
        _wait_udp_echo(udp_port, b"udp-echo")

        assert _http(http_port, "app.example.test", "/asset.css")[2].endswith(b"/asset.css")
        assert _http(http_port, "app.example.test", "/asset.css")[2].endswith(b"/asset.css")
        assert _HTTPHandler.requests["/asset.css"] == 1
