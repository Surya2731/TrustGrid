"""PLT-01 contract: the published OpenAPI document matches how the API really behaves."""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from helpers import make_settings
from trustgrid.api.app import create_app

METHODS = {"get", "post", "put", "patch", "delete"}


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    with TestClient(create_app(make_settings())) as running:
        document: dict[str, Any] = running.get("/openapi.json").json()
    return document


def operations(schema: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (method, path, operation)
        for path, item in schema["paths"].items()
        for method, operation in item.items()
        if method in METHODS
    ]


def test_plt_01_operations_are_documented_consistently(schema: dict[str, Any]) -> None:
    found = operations(schema)
    ids = [operation["operationId"] for _, _, operation in found]

    assert found, "the API has no operations"
    assert len(ids) == len(set(ids)), "operationId values must be unique"
    for method, path, operation in found:
        where = f"{method.upper()} {path}"
        assert operation.get("summary"), f"{where} has no summary"
        assert operation.get("tags"), f"{where} has no tag"
        assert any(code[0] in "23" for code in operation["responses"]), where


def test_plt_01_error_responses_use_the_error_envelope(schema: dict[str, Any]) -> None:
    envelope = schema["components"]["schemas"]["ErrorResponse"]
    assert set(envelope["properties"]) == {"code", "message", "details", "request_id"}

    for method, path, operation in operations(schema):
        for status, response in operation["responses"].items():
            if status[0] in "23":  # a result, or a redirect, which has no body
                continue
            ref = response["content"]["application/json"]["schema"]["$ref"]
            assert ref.endswith("/ErrorResponse"), f"{method.upper()} {path} {status}"
    assert "HTTPValidationError" not in schema["components"]["schemas"]


def test_plt_01_live_responses_match_their_declared_schema(
    schema: dict[str, Any],
) -> None:
    health = schema["components"]["schemas"]["HealthResponse"]
    with TestClient(create_app(make_settings())) as running:
        body = running.get("/api/v1/health").json()

    assert set(body) == set(health["properties"])
    assert set(health["required"]) == set(health["properties"])
    for name, value in body.items():
        assert isinstance(value, str), name
