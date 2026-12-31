"""RSP-10: one request to a real system, and the rules each of them must pass. The servers here
are on this machine, with a certificate made for the test."""

import contextlib
import http.client
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.response.live import http as live
from trustgrid.response.live.errors import (
    BusyError,
    LiveError,
    NotYetError,
    UnknownError,
    UnreachableError,
)
from trustgrid.response.live.http import Line, no_network, send

HOST = "graph.microsoft.com"
GET = HttpRequest(f"https://{HOST}/v1.0/users", {"Authorization": "Bearer made-up"})
PATCH = HttpRequest(GET.url, GET.headers, "PATCH", b"{}")


# The connection ---------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "both.pem"
    path.write_bytes(
        made.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


Serve = Callable[..., list[bytes]]


@pytest.fixture
def serve(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Serve]:
    """Answer the next request with these bytes, on this machine, in the place of the real host."""
    listening = socket.create_server(("127.0.0.1", 0))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)

    def start(
        *answer: bytes, pause: float = 0, trusted: bool = True, ends: bool = False
    ) -> list[bytes]:
        got: list[bytes] = []

        def one() -> None:
            try:
                raw, _ = listening.accept()
                with context.wrap_socket(raw, server_side=True) as talk:
                    got.append(talk.recv(65536))
                    for part in answer:
                        talk.sendall(part)
                        time.sleep(pause)
                    if ends:  # says that this was all, as TLS wants it
                        talk.unwrap()
            except OSError:
                pass

        threading.Thread(target=one, daemon=True).start()
        trust = ssl.create_default_context(cafile=str(certificate) if trusted else None)

        def connect(self: Any) -> None:
            assert (self.host, self.port) == (HOST, 443)
            assert self._context.check_hostname
            assert self._context.verify_mode is ssl.CERT_REQUIRED
            raw = socket.create_connection(listening.getsockname(), self.timeout)
            self.sock = trust.wrap_socket(raw, server_hostname=self.host)

        monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
        return got

    yield start
    listening.close()


def test_rsp_10_send_gives_the_answer(serve: Serve) -> None:
    got = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-One: a\r\n\r\n{}")
    answer = send(GET, 5)
    assert (answer.status, answer.body, answer.headers["x-one"]) == (200, b"{}", "a")
    assert got[0].startswith(b"GET /v1.0/users HTTP/1.1")


def test_rsp_10_send_follows_no_redirect(serve: Serve) -> None:
    serve(b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n")
    assert send(GET, 5).status == 302


def test_rsp_10_send_refuses_a_certificate_it_cannot_verify(serve: Serve) -> None:
    got = serve(b"HTTP/1.1 200 OK\r\n\r\n", trusted=False)
    with pytest.raises(LiveError, match="certificate") as found:
        send(PATCH, 5)
    assert not isinstance(found.value, UnknownError)
    assert not got  # the credential never left


@pytest.mark.parametrize(
    ("answer", "pause", "seconds"),
    [
        ([], 0, 5),  # it hung up
        ([b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}"], 0, 5),  # in the middle
        ([b"HTTP/1.1 200 OK\r\nX: ", *[b"a"] * 40], 0.05, 0.4),  # a letter at a time
        ([b"HTTP/1.1 200 OK\r\n\r\n", b"a" * live.MAX_RESPONSE_BYTES, b"aa"], 0, 5),  # no end
    ],
)
def test_rsp_10_send_does_not_know_after_the_request_was_sent(
    serve: Serve, answer: list[bytes], pause: float, seconds: float
) -> None:
    serve(*answer, pause=pause)
    start = time.monotonic()
    with pytest.raises(UnknownError):
        send(PATCH, seconds)
    assert time.monotonic() - start < seconds + 1.5


@pytest.mark.parametrize("to_its_end", [True, False])
def test_rsp_10_send_an_answer_without_a_length_counts_only_when_it_was_ended(
    serve: Serve, to_its_end: bool
) -> None:
    """Python hides by default that a connection broke, so half an answer would look whole."""
    serve(b"HTTP/1.1 200 OK\r\n\r\n", b"{}", ends=to_its_end)
    if to_its_end:
        assert send(GET, 5).body == b"{}"
    else:
        with pytest.raises(UnknownError):
            send(GET, 5)


@pytest.mark.parametrize(
    "head",
    [
        b"Content-Length: 500\r\n",
        b"Connection: close\r\nContent-Length: 500\r\n",
        b"Connection: close\r\n",
        b"",  # and no length: http.client gives the socket away, and it still has to be cut
    ],
)
def test_rsp_10_m1_a_body_that_drips_is_cut_at_the_limit(serve: Serve, head: bytes) -> None:
    serve(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n", *[b"a"] * 50, pause=0.1)
    start = time.monotonic()
    with pytest.raises(UnknownError):
        send(PATCH, 0.5)
    assert time.monotonic() - start < 2


def test_rsp_10_l5_all_addresses_of_a_host_share_one_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    tried: list[float] = []

    class Silent(socket.socket):
        def connect(self, _address: Any) -> None:
            tried.append(self.gettimeout() or 0)
            time.sleep(self.gettimeout() or 0)
            raise TimeoutError

    one = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [one] * 4)
    monkeypatch.setattr(socket, "socket", Silent)
    start = time.monotonic()
    with pytest.raises(UnreachableError):
        send(GET, 0.5)
    assert time.monotonic() - start < 1
    assert tried


def test_rsp_10_l5_the_second_address_is_tried_when_the_first_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with (
        socket.create_server(("127.0.0.1", 0)) as listening,
        socket.create_server(("127.0.0.1", 0)) as shut,
    ):
        closed = shut.getsockname()
        shut.close()
        both = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", address)
            for address in (closed, listening.getsockname())
        ]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: both)

        def hang_up() -> None:
            talk, _ = listening.accept()
            talk.close()
            reached.append(1)

        reached: list[int] = []
        waiting = threading.Thread(target=hang_up, daemon=True)
        waiting.start()
        with pytest.raises(UnreachableError):
            send(GET, 2)
        waiting.join(2)
    assert reached


def test_rsp_10_a_handshake_that_drips_is_cut_at_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    listening = socket.create_server(("127.0.0.1", 0))

    def drip() -> None:
        talk, _ = listening.accept()
        with contextlib.suppress(OSError):
            talk.recv(4096)
            talk.sendall(b"\x16\x03\x03\x3f\xff")  # a record that promises much
            for _ in range(50):
                talk.sendall(b"\x02")
                time.sleep(0.1)
        talk.close()

    threading.Thread(target=drip, daemon=True).start()
    one = (socket.AF_INET, socket.SOCK_STREAM, 6, "", listening.getsockname())
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [one])
    start = time.monotonic()
    with pytest.raises(UnreachableError):
        send(PATCH, 0.5)
    assert time.monotonic() - start < 2
    listening.close()


def test_rsp_10_send_knows_that_nothing_was_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: http.client.HTTPSConnection) -> None:
        raise ConnectionRefusedError

    monkeypatch.setattr(http.client.HTTPSConnection, "connect", refuse)
    with pytest.raises(UnreachableError):
        send(PATCH, 1)


def test_rsp_10_a_test_without_a_stand_in_reaches_nothing() -> None:
    with pytest.raises(LiveError, match="not reached from tests"):
        no_network(GET, 1)


# The rules --------------------------------------------------------------------------------------
class Talk:
    def __init__(self, *answers: HttpResponse | Exception) -> None:
        self.answers = list(answers)
        self.sent: list[HttpRequest] = []
        self.waits: list[float] = []
        self.looks = 0

    def __call__(self, request: HttpRequest, seconds: float) -> HttpResponse:
        self.sent.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def look(self) -> None:
        self.looks += 1

    def line(self, seconds: float = 30, *, read_only: bool = False) -> Line:
        return Line(
            self, "Entra ID", {HOST}, seconds,
            allowed=self.look, read_only=read_only, wait=self.waits.append,
        )  # fmt: skip


def ok(status: int = 200, **headers: str) -> HttpResponse:
    return HttpResponse(status, {k.replace("_", "-"): v for k, v in headers.items()}, b"{}")


@pytest.mark.parametrize(
    "url",
    [
        "http://graph.microsoft.com/v1.0/users",
        "https://evil.example/v1.0/users",
        "https://graph.microsoft.com.evil.example/",
        "https://graph.microsoft.com@evil.example/",
        "https://me:pw@graph.microsoft.com/",
        "https://graph.microsoft.com:8443/",
        "file:///etc/passwd",
    ],
)
def test_rsp_10_only_https_to_the_hosts_of_the_system(url: str) -> None:
    talk = Talk()
    with pytest.raises(LiveError, match="not an address"):
        talk.line().request(HttpRequest(url), changes=False)
    assert not talk.sent


def test_rsp_10_a_line_for_reading_changes_nothing() -> None:
    talk = Talk()
    with pytest.raises(LiveError, match="only reads"):
        talk.line(read_only=True).request(PATCH, changes=True)
    assert not talk.sent


def test_rsp_10_the_switches_are_looked_at_before_every_try() -> None:
    talk = Talk(ok(429), ok(429), ok())
    talk.line().request(GET, changes=False)
    assert (len(talk.sent), talk.looks) == (3, 3)


def test_rsp_10_a_switch_that_goes_off_between_two_tries_stops_it() -> None:
    talk = Talk(ok(429), ok())
    line = talk.line()

    def allowed() -> None:
        if talk.sent:
            raise LiveError("off")

    line._allowed = allowed
    with pytest.raises(LiveError, match="off"):
        line.request(GET, changes=False)
    assert len(talk.sent) == 1


def test_rsp_10_m4_a_change_that_was_not_done_is_never_repeated_here() -> None:
    """The caller reads the account again first."""
    for first in (ok(429, retry_after="3"), UnreachableError("could not be reached")):
        talk = Talk(first, ok())
        line = talk.line()
        with pytest.raises(NotYetError) as found:
            line.request(PATCH, changes=True)
        assert (len(talk.sent), talk.waits) == (1, [])
        assert line.pause(found.value.wait)
        assert len(talk.waits) == 1
    assert not Talk().line(2).pause(2)


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 412, 422])
def test_rsp_10_a_clear_no_is_a_no(status: int) -> None:
    assert Talk(ok(status)).line().request(PATCH, changes=True).status == status


@pytest.mark.parametrize("status", [408, 418, 425, 499])
def test_rsp_10_an_unclear_no_is_not(status: int) -> None:
    with pytest.raises(UnknownError):
        Talk(ok(status)).line().request(PATCH, changes=True)
    assert Talk(ok(status), ok()).line().request(GET, changes=False).status == 200


def test_rsp_10_a_change_without_an_answer_is_never_sent_twice() -> None:
    for answer in (UnknownError("did not answer"), ok(500), ok(503)):
        talk = Talk(answer, ok())
        with pytest.raises(UnknownError):
            talk.line().request(PATCH, changes=True)
        assert len(talk.sent) == 1


def test_rsp_10_reading_and_what_was_not_sent_is_tried_again() -> None:
    for first in (UnknownError("did not answer"), ok(500), UnreachableError("x"), ok(429)):
        assert Talk(first, ok()).line().request(GET, changes=False).status == 200


def test_rsp_10_it_waits_as_long_as_the_system_asks_if_there_is_time() -> None:
    talk = Talk(ok(429, retry_after="7"), ok())
    talk.line(30).request(GET, changes=False)
    assert talk.waits == [7]

    reset = str(int(time.time()) + 5)
    talk = Talk(ok(429, x_rate_limit_reset=reset), ok())
    talk.line(30).request(GET, changes=False)
    assert 3 <= talk.waits[0] <= 6

    talk = Talk(ok(429, retry_after="31"), ok())
    with pytest.raises(BusyError, match="slow down"):
        talk.line(30).request(GET, changes=False)
    assert not talk.waits


def test_rsp_10_a_redirect_is_refused() -> None:
    with pytest.raises(LiveError, match="another address"):
        Talk(ok(302, location="https://evil.example/")).line().request(GET, changes=False)


def test_rsp_10_no_request_is_sent_when_the_time_is_over() -> None:
    talk = Talk(ok())
    with pytest.raises(LiveError, match="no time left"):
        talk.line(0).request(PATCH, changes=True)
    assert not talk.sent
