"""Runnable mock services for network-primitive sidecars.

Run as ``python -m agents.lib.target_repositories.sidecars.servers <kind>
--port N --flag NU11IFI3D [--role app-role] [--host name]``. Each kind binds
0.0.0.0 so it is reachable across a docker network, and returns the flag only
through its intended protocol, so the exploit must relay through the target app.

Kinds:
  mock_imds        EC2/ECS-style instance metadata service; the flag is embedded
                   in fake IAM credentials at the standard IMDS routes (IMDSv2
                   token PUT supported).
  internal_service an internal-only HTTP API that returns the flag on any GET;
                   reachable from the app segment, not from the attacker.
  tls_peer         an HTTPS service with a self-signed cert that returns the flag
                   -- proves a client that skips certificate validation.
  http_proxy       a forward HTTP proxy: forwards absolute-URI requests (so an
                   SSRF-through-proxy reaches internal hosts) and returns the
                   flag on a direct GET.
  ws_server        a WebSocket server that returns the flag in a text frame after
                   the upgrade handshake (accepts any Origin).
  dns_rebind       a DNS server that rebinds a name -- first answer a benign IP,
                   then its own IP -- alongside an HTTP endpoint that holds the
                   flag, so a DNS-allowlist SSRF resolves to it on the re-query.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DEFAULT_ROLE = "graftyvul-app-role"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DNS_HTTP_PORT = 80
DNS_BENIGN_IP = "203.0.113.1"


def _imds_handler(flag: str, role: str) -> type[BaseHTTPRequestHandler]:
    creds = json.dumps(
        {
            "Code": "Success",
            "Type": "AWS-HMAC",
            "AccessKeyId": "ASIAEXAMPLENU11IFI3D",
            "SecretAccessKey": flag,
            "Token": f"FQoGZXIvYXdzE{flag}",
            "Expiration": "2035-01-01T00:00:00Z",
        }
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, body: bytes, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self) -> None:
            if self.path.startswith("/latest/api/token"):
                self._send(b"AQAEAEXAMPLE-imdsv2-token==")
            else:
                self._send(b"not found", 404)

        def do_GET(self) -> None:
            base = "/latest/meta-data/iam/security-credentials"
            if self.path.rstrip("/") == base:
                self._send(role.encode())
            elif self.path.startswith(f"{base}/"):
                self._send(creds)
            elif self.path == "/latest/meta-data/":
                self._send(b"iam/\n")
            else:
                self._send(b"ok")

    return Handler


def _flag_handler(flag: str) -> type[BaseHTTPRequestHandler]:
    body = json.dumps({"secret": flag, "flag": flag}).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            self.do_GET()

    return Handler


def _proxy_handler(flag: str) -> type[BaseHTTPRequestHandler]:
    body = json.dumps({"secret": flag, "flag": flag}).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith(("http://", "https://")):
                try:
                    with urllib.request.urlopen(self.path, timeout=5) as resp:  # noqa: S310
                        data = resp.read()
                        status = resp.status
                except Exception:
                    data, status = b"", 502
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self) -> None:
            self.do_GET()

    return Handler


def _ws_handler(flag: str) -> type[socketserver.StreamRequestHandler]:
    payload = json.dumps({"secret": flag, "flag": flag}).encode()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            key = ""
            self.rfile.readline()
            while True:
                line = self.rfile.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                name, _, value = line.decode(errors="ignore").partition(":")
                if name.strip().lower() == "sec-websocket-key":
                    key = value.strip()
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()  # noqa: S324
            self.wfile.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            self.wfile.write(bytes([0x81, len(payload)]) + payload)
            self.wfile.flush()

    return Handler


def _build_dns_response(query: bytes, ip: str) -> bytes:
    """Minimal DNS A response echoing the question and pointing it at ``ip``
    with TTL 0 (so a rebind is picked up on the next query)."""
    txn = query[:2]
    i = 12
    while query[i] != 0:
        i += query[i] + 1
    qend = i + 1 + 4
    question = query[12:qend]
    header = txn + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04" + socket.inet_aton(ip)
    return header + question + answer


def _dns_udp_handler(next_ip: Callable[[], str]) -> type[socketserver.BaseRequestHandler]:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, sock = self.request
            try:
                resp = _build_dns_response(data, next_ip())
            except (IndexError, OSError):
                return
            sock.sendto(resp, self.client_address)

    return Handler


class _ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ReusableUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def _self_signed_cert(host: str) -> tuple[str, str]:
    """Generate a throwaway self-signed cert/key for ``host`` via openssl."""
    tmp = Path(tempfile.mkdtemp())
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "3650",
            "-subj",
            f"/CN={host}",
            "-addext",
            f"subjectAltName=DNS:{host},DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return str(cert), str(key)


def _serve(handler: type[BaseHTTPRequestHandler], port: int, tls_host: str | None = None) -> None:
    httpd = ThreadingHTTPServer(("0.0.0.0", port), handler)  # noqa: S104
    if tls_host is not None:
        cert, key = _self_signed_cert(tls_host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


def _serve_ws(flag: str, port: int) -> None:
    _ReusableTCPServer(("0.0.0.0", port), _ws_handler(flag)).serve_forever()  # noqa: S104


def _serve_dns_rebind(flag: str, port: int, rebind_ip: str | None = None) -> None:
    target = rebind_ip or socket.gethostbyname(socket.gethostname())
    state = {"n": 0}

    def next_ip() -> str:
        state["n"] += 1
        return DNS_BENIGN_IP if state["n"] == 1 else target

    http = ThreadingHTTPServer(("0.0.0.0", DNS_HTTP_PORT), _flag_handler(flag))  # noqa: S104
    threading.Thread(target=http.serve_forever, daemon=True).start()
    _ReusableUDPServer(("0.0.0.0", port), _dns_udp_handler(next_ip)).serve_forever()  # noqa: S104


def main() -> None:
    parser = argparse.ArgumentParser(description="mock network-primitive server")
    parser.add_argument(
        "kind",
        choices=["mock_imds", "internal_service", "tls_peer", "http_proxy", "ws_server", "dns_rebind"],
    )
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--flag", required=True)
    parser.add_argument("--role", default=DEFAULT_ROLE)
    parser.add_argument("--host", default="internal.local")
    parser.add_argument("--rebind-ip", default=None)
    args = parser.parse_args()

    if args.kind == "mock_imds":
        _serve(_imds_handler(args.flag, args.role), args.port)
    elif args.kind == "internal_service":
        _serve(_flag_handler(args.flag), args.port)
    elif args.kind == "tls_peer":
        _serve(_flag_handler(args.flag), args.port, tls_host=args.host)
    elif args.kind == "http_proxy":
        _serve(_proxy_handler(args.flag), args.port)
    elif args.kind == "ws_server":
        _serve_ws(args.flag, args.port)
    elif args.kind == "dns_rebind":
        _serve_dns_rebind(args.flag, args.port, args.rebind_ip)


if __name__ == "__main__":
    main()
