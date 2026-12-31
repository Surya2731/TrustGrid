"""TEL-15: the https client against a real local TLS server."""

import datetime as dt
import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from trustgrid.collect import http as client
from trustgrid.collect.errors import CollectError
from trustgrid.collect.http import HttpRequest, fetch


class Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        size = int(self.headers.get("content-length") or 0)
        sent = self.rfile.read(size).decode()
        status = 302 if self.path == "/moved" else 200
        body = f"{self.command} {self.path} {self.headers.get('authorization')} {sent}".encode()
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/elsewhere")
        self.send_header("Link", '<a>; rel="self"')
        self.send_header("Link", '<b>; rel="next"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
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
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    running = HTTPServer(("127.0.0.1", 0), Handler)
    running.socket = context.wrap_socket(running.socket, server_side=True)
    thread = threading.Thread(target=running.serve_forever, daemon=True)
    thread.start()
    yield f"https://localhost:{running.server_port}"
    running.shutdown()
    running.server_close()


@pytest.fixture
def trusted(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(client.ssl, "create_default_context", lambda: context)


@pytest.mark.usefixtures("trusted")
def test_tel_15_a_request_and_its_answer(server: str) -> None:
    got = fetch(HttpRequest(f"{server}/logs?a=1", {"Authorization": "Bearer t"}))
    assert (got.status, got.body) == (200, b"GET /logs?a=1 Bearer t ")
    assert got.headers["link"] == '<a>; rel="self", <b>; rel="next"'
    posted = fetch(HttpRequest(server, {}, "POST", b"x=1"))
    assert posted.body == b"POST / None x=1"


@pytest.mark.usefixtures("trusted")
def test_tel_15_a_redirect_is_not_followed(server: str) -> None:
    got = fetch(HttpRequest(f"{server}/moved", {"Authorization": "Bearer t"}))
    assert got.status == 302
    assert got.body.startswith(b"GET /moved")


def test_tel_15_a_certificate_nobody_vouches_for_is_refused(server: str) -> None:
    with pytest.raises(CollectError) as caught:
        fetch(HttpRequest(server))
    assert caught.value.code == "bad_certificate"


@pytest.mark.usefixtures("trusted")
def test_tel_15_an_endless_answer_is_cut_off(server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client, "MAX_RESPONSE_BYTES", 5)
    with pytest.raises(CollectError) as caught:
        fetch(HttpRequest(server))
    assert caught.value.code == "too_large"


def test_tel_15_nobody_there_is_unreachable() -> None:
    with pytest.raises(CollectError) as caught:
        fetch(HttpRequest("https://127.0.0.1:1/"))
    assert caught.value.code == "unreachable"
