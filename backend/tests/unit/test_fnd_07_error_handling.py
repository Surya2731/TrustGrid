"""FND-07: consistent error envelope, request IDs and structured JSON logs.

The tests use a tiny FastAPI app. The real API (PLT-01) installs the same handlers.
"""

import contextlib
import io
import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel

from trustgrid.api.setup import install_error_handling
from trustgrid.core.errors import NotFoundError
from trustgrid.core.logging import configure_logging, get_logger

SAFE_ID = "req-12345.abc_DEF"
HEX_ID = re.compile(r"^[0-9a-f]{32}$")


class ImportRequest(BaseModel):
    count: int
    name: str


def build_app() -> FastAPI:
    app = FastAPI()
    install_error_handling(app)

    @app.post("/imports")
    def create_import(body: ImportRequest) -> dict[str, bool]:
        return {"ok": True}

    @app.get("/ping")
    def ping() -> dict[str, bool]:
        get_logger("test").info("ping_handled")
        return {"pong": True}

    @app.get("/missing")
    def missing() -> None:
        raise NotFoundError("Identity not found")

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("db password is hunter2")

    @app.get("/stream")
    def stream() -> StreamingResponse:
        def chunks() -> Iterator[bytes]:
            yield b"first"
            raise RuntimeError("failed mid-stream")

        return StreamingResponse(chunks())

    return app


def read_logs(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


@pytest.fixture
def stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def client(stream: io.StringIO) -> TestClient:
    configure_logging(level="INFO", stream=stream)
    return TestClient(build_app(), raise_server_exceptions=False)


def test_fnd_07_invalid_payload_uses_the_error_envelope(client: TestClient) -> None:
    response = client.post("/imports", json={"count": "not-a-number"})

    body = response.json()
    assert response.status_code == 422
    assert set(body) == {"code", "message", "details", "request_id"}
    assert body["code"] == "validation_error"
    assert {item["field"] for item in body["details"]} == {"body.count", "body.name"}
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_fnd_07_request_id_is_propagated_to_logs_and_response(
    client: TestClient, stream: io.StringIO
) -> None:
    response = client.get("/ping", headers={"X-Request-ID": SAFE_ID})

    logs = read_logs(stream)
    handler_line = next(line for line in logs if line["event"] == "ping_handled")
    access_line = next(line for line in logs if line["event"] == "request_completed")
    assert response.headers["X-Request-ID"] == SAFE_ID
    assert handler_line["request_id"] == SAFE_ID
    assert access_line["request_id"] == SAFE_ID


def test_fnd_07_request_id_is_generated_when_absent(client: TestClient) -> None:
    first = client.get("/missing")
    second = client.get("/missing")

    assert HEX_ID.match(first.headers["X-Request-ID"])
    assert first.headers["X-Request-ID"] != second.headers["X-Request-ID"]
    assert first.json()["request_id"] == first.headers["X-Request-ID"]


@pytest.mark.parametrize("unsafe", ["<script>alert(1)</script>", "a" * 200, "has space"])
def test_fnd_07_unsafe_request_id_is_replaced(
    client: TestClient, stream: io.StringIO, unsafe: str
) -> None:
    response = client.get("/ping", headers={"X-Request-ID": unsafe})

    assert HEX_ID.match(response.headers["X-Request-ID"])
    assert unsafe not in stream.getvalue()


def test_fnd_07_app_error_maps_to_its_status_and_code(client: TestClient) -> None:
    response = client.get("/missing")

    body = response.json()
    assert response.status_code == 404
    assert body["code"] == "not_found"
    assert body["message"] == "Identity not found"
    assert body["request_id"]


def test_fnd_07_unknown_route_uses_the_error_envelope(client: TestClient) -> None:
    response = client.get("/nope")

    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


def test_fnd_07_unexpected_error_returns_a_generic_500(
    client: TestClient, stream: io.StringIO
) -> None:
    response = client.get("/boom", headers={"X-Request-ID": SAFE_ID})

    body = response.json()
    assert response.status_code == 500
    assert body["code"] == "internal_error"
    assert "hunter2" not in response.text
    assert body["request_id"] == SAFE_ID
    assert response.headers["X-Request-ID"] == SAFE_ID
    logs = read_logs(stream)
    error_line = next(line for line in logs if line["event"] == "unhandled_error")
    assert error_line["level"] == "error"
    assert error_line["request_id"] == SAFE_ID
    assert "exception" in error_line
    access_line = next(line for line in logs if line["event"] == "request_completed")
    assert access_line["status"] == 500


def test_fnd_07_logs_are_json_lines_with_level_and_utc_timestamp(stream: io.StringIO) -> None:
    configure_logging(level="INFO", stream=stream)

    get_logger("test").info("something_happened", answer=42)

    (line,) = read_logs(stream)
    assert line["event"] == "something_happened"
    assert line["level"] == "info"
    assert line["answer"] == 42
    assert line["timestamp"].endswith("Z")


def test_fnd_07_log_level_is_respected(stream: io.StringIO) -> None:
    configure_logging(level="WARNING", stream=stream)

    get_logger("test").info("quiet")
    get_logger("test").warning("loud")

    assert [line["event"] for line in read_logs(stream)] == ["loud"]


def test_fnd_07_query_string_is_not_logged(client: TestClient, stream: io.StringIO) -> None:
    client.get("/ping?token=abc123")

    assert "abc123" not in stream.getvalue()
    access_line = next(line for line in read_logs(stream) if line["event"] == "request_completed")
    assert access_line["path"] == "/ping"


def test_fnd_07_access_log_has_the_expected_fields(client: TestClient, stream: io.StringIO) -> None:
    client.get("/ping", headers={"X-Request-ID": SAFE_ID})

    access_line = next(line for line in read_logs(stream) if line["event"] == "request_completed")
    assert access_line["method"] == "GET"
    assert access_line["path"] == "/ping"
    assert access_line["status"] == 200
    assert access_line["duration_ms"] >= 0
    assert access_line["request_id"] == SAFE_ID


def test_fnd_07_validation_errors_do_not_echo_submitted_values(client: TestClient) -> None:
    response = client.post("/imports", json={"count": "super-secret-value", "name": "x"})

    assert response.status_code == 422
    assert "super-secret-value" not in response.text


def test_fnd_07_wrong_method_keeps_its_headers_in_the_envelope(client: TestClient) -> None:
    response = client.post("/ping")

    assert response.status_code == 405
    assert response.json()["code"] == "method_not_allowed"
    assert "GET" in response.headers["allow"]


def test_fnd_07_server_startup_and_shutdown_pass_through(stream: io.StringIO) -> None:
    configure_logging(level="INFO", stream=stream)

    with TestClient(build_app()) as running:
        assert running.get("/ping").status_code == 200


def test_fnd_07_error_after_the_response_started_is_logged(
    client: TestClient, stream: io.StringIO
) -> None:
    # The status line is already sent, so no error envelope is possible; the failure must be logged.
    with contextlib.suppress(RuntimeError):  # the test client may surface the aborted stream
        client.get("/stream", headers={"X-Request-ID": SAFE_ID})

    error_line = next(line for line in read_logs(stream) if line["event"] == "unhandled_error")
    assert error_line["request_id"] == SAFE_ID
    assert error_line["path"] == "/stream"
