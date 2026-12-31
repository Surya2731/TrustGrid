"""FND-16: the https client for the identity provider, against a real TLS server on this machine."""

import datetime as dt
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from trustgrid.auth import sso_http
from trustgrid.auth.sso_errors import SsoUnavailableError
from trustgrid.auth.sso_http import fetch, is_public
from trustgrid.collect.http import HttpRequest

SEEN: list[str] = []


class Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        SEEN.append(self.path)
        sent = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
        if self.path == "/slow-headers":
            self._drip(b"HTTP/1.1 200 OK\r\nX-A: " + b"a" * 1000)
            return
        self.send_response(302 if self.path == "/moved" else 200)
        self.send_header("Location", "/elsewhere")
        if self.path == "/slow-body":
            self.end_headers()
            self._drip(b"b" * 1000)
            return
        body = b"x" * 300_000 if self.path == "/large" else f"{self.command} {sent}".encode()
        if self.path != "/large":  # which does not say how long it is
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drip(self, data: bytes) -> None:
        try:
            for byte in data:
                self.wfile.write(bytes([byte]))
                self.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass  # the client had enough, which is the point

    do_GET = do_POST = _answer  # noqa: N815

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    file = tmp_path_factory.mktemp("tls") / "server.pem"
    file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + made.public_bytes(serialization.Encoding.PEM)
    )
    return file


@pytest.fixture
def server(certificate: Path) -> Iterator[str]:
    SEEN.clear()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    running = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    running.socket = context.wrap_socket(
        running.socket, server_side=True, do_handshake_on_connect=False
    )
    thread = threading.Thread(target=running.serve_forever, daemon=True)
    thread.start()
    yield f"https://localhost:{running.server_port}"
    running.shutdown()
    running.server_close()


@pytest.fixture
def trusted(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(sso_http.ssl, "create_default_context", lambda: context)


def refused(url: str, public_only: bool = False) -> str:
    with pytest.raises(SsoUnavailableError) as caught:
        fetch(HttpRequest(url, {"Authorization": "Basic secret"}), public_only)
    assert "secret" not in str(caught.value)
    return caught.value.reason


@pytest.mark.usefixtures("trusted")
def test_fnd_16_a_call_and_its_answer(server: str) -> None:
    got = fetch(HttpRequest(f"{server}/token?a=1", {}, "POST", b"code=1"), False)
    assert (got.status, got.body) == (200, b"POST code=1")
    assert SEEN == ["/token?a=1"]


@pytest.mark.usefixtures("trusted")
def test_fnd_16_a_redirect_is_not_followed(server: str) -> None:
    assert fetch(HttpRequest(f"{server}/moved"), False).status == 302
    assert SEEN == ["/moved"]


@pytest.mark.usefixtures("trusted")
def test_fnd_16_an_endless_answer_is_cut_off(server: str) -> None:
    assert refused(f"{server}/large") == "too_large"


@pytest.mark.usefixtures("trusted")
@pytest.mark.parametrize("path", ["/slow-headers", "/slow-body"])
def test_fnd_16_an_answer_in_drops_is_cut_off(
    server: str, path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sso_http, "TOTAL_SECONDS", 0.5)
    started = time.monotonic()
    assert refused(server + path) == "too_slow"
    assert time.monotonic() - started < 5


def test_fnd_16_a_handshake_that_never_ends_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sso_http, "TOTAL_SECONDS", 0.5)
    with socket.create_server(("127.0.0.1", 0)) as silent:  # takes the call and says nothing
        started = time.monotonic()
        assert refused(f"https://localhost:{silent.getsockname()[1]}/") == "too_slow"
    assert time.monotonic() - started < 4


def test_fnd_16_a_certificate_nobody_vouches_for_is_refused(server: str) -> None:
    assert refused(server) == "bad_certificate"
    assert SEEN == []


@pytest.mark.usefixtures("trusted")
def test_fnd_16_a_document_cannot_send_us_to_our_own_network(server: str) -> None:
    assert refused(server, public_only=True) == "internal_address"
    assert SEEN == []  # nothing was asked, so the secret was not sent either


def test_fnd_16_only_https_and_somebody_there() -> None:
    assert refused("http://localhost/x") == "bad_address"
    assert refused("https://127.0.0.1:1/") == "unreachable"


def test_fnd_16_which_addresses_are_public() -> None:
    for inside in (
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",  # noqa: S104 - an address to refuse, not to listen on
        "224.0.0.1",
        "::1",
        "fe80::1%eth0",
        "fd00::1",
        "::ffff:10.0.0.1",
        "64:ff9b::10.0.0.1",  # NAT64: leads to the address in its last part
        "64:ff9b::169.254.169.254",
        "64:ff9b::7f00:1",
        "2002:a00:1::1",  # 6to4, the same with 10.0.0.1 near the front
    ):
        assert not is_public(inside), inside
    for outside in ("8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::8.8.8.8"):
        assert is_public(outside), outside
