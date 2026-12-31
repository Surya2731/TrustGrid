"""FND-21: key management — envelope encryption, Vault/AWS KMS providers, live rotation."""

import base64
import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, TEST_SECRET, add_user, make_app, make_settings
from trustgrid.auth.secret_box import box_for_session, box_from_settings
from trustgrid.auth.totp import code_at, step_of
from trustgrid.core.errors import ConflictError, ExternalCallsDisabledError
from trustgrid.crypto import (
    AwsKmsKeyProvider,
    KeyManager,
    LocalKeyProvider,
    VaultTransitKeyProvider,
    decrypt_bytes,
    encrypt_bytes,
    envelope_version,
)
from trustgrid.crypto.providers import HttpResult
from trustgrid.db.models import (
    CollectorRecord,
    EncryptionKeyRecord,
    LiveConnectionRecord,
    UserMfaRecord,
)
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    tok = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def test_fnd_21_t01_envelope_encryption_tamper_resistance_and_legacy_fallback(
    tmp_path: Path,
) -> None:
    """FND-21-T01: Envelope encryption protects text/binary data and reads legacy Fernet."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'fnd21.db'}")
    with app.state.session_factory() as session:
        legacy_box = box_from_settings(app.state.settings)
        legacy_ct = legacy_box.seal("super-secret-legacy-token")

        mgr = KeyManager(app.state.settings)
        v1 = mgr.ensure_active_key(session, "secrets")
        assert v1.version == 1
        assert v1.status == "active"

        box = mgr.secret_box(session)
        env_ct = box.seal("super-secret-v1-token")
        assert env_ct.startswith("tgk:v1:")
        assert envelope_version(env_ct) == 1
        assert "super-secret" not in env_ct
        assert box.open(env_ct) == "super-secret-v1-token"
        assert box.open(legacy_ct) == "super-secret-legacy-token"

        # Tampered ciphertext is rejected cleanly.
        tampered = env_ct[:-4] + ("AAAA" if not env_ct.endswith("AAAA") else "BBBB")
        assert box.open(tampered) is None

        # Binary envelope round-trip (used by PLT-08 encrypted backups).
        b_ver, b_keys = mgr.unwrap_all(session, "backups")
        blob = encrypt_bytes(b"backup-payload-bytes", b_keys[b_ver], b_ver, aad=b"tgbackup")
        assert b"backup-payload" not in blob
        assert decrypt_bytes(blob, b_keys, aad=b"tgbackup") == b"backup-payload-bytes"
        with pytest.raises(ValueError, match="authentication"):
            decrypt_bytes(blob[:-1] + bytes([blob[-1] ^ 0xFF]), b_keys, aad=b"tgbackup")
        with pytest.raises(ValueError, match="authentication"):
            decrypt_bytes(blob, b_keys, aad=b"wrong-aad")


def test_fnd_21_t02_live_key_rotation_reencrypts_all_secrets_without_downtime(
    tmp_path: Path,
) -> None:
    """FND-21-T02: Live DEK rotation re-encrypts MFA, collector, and live-connection secrets."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'rot.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@kms.test", role=Role.ADMIN)
        add_user(app, email="user@kms.test", role=Role.ANALYST)
        admin = _login(client, "admin@kms.test")
        user = _login(client, "user@kms.test")

        # 1. Enrol MFA for user@kms.test (initially sealed with legacy Fernet).
        setup = client.post(f"{API}/auth/mfa/setup", headers=user).json()
        totp_secret = setup["secret"]
        confirm = client.post(
            f"{API}/auth/mfa/confirm",
            json={"code": code_at(totp_secret, step_of(time.time()))},
            headers=user,
        )
        assert confirm.status_code == 200, confirm.text

        # 2. Seed a collector credential and a live connection credential.
        with app.state.session_factory() as session:
            scope_session(session, DEFAULT_ORGANIZATION_ID)
            legacy_box = box_from_settings(app.state.settings)
            now = datetime.now(UTC)
            session.add(
                CollectorRecord(
                    id="col-1",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    pack_id="okta",
                    name="Okta API",
                    source_id="okta-api",
                    transport="api",
                    settings={"domain": "acme.okta.com"},
                    credential_sealed=legacy_box.seal("okta-api-secret-value"),
                    time_zone="UTC",
                    interval_minutes=15,
                    enabled=True,
                    checkpoint=None,
                    next_run_at=now,
                    last_run_at=None,
                    last_success_at=None,
                    last_event_at=None,
                    lag_minutes=None,
                    failures=0,
                    last_status=None,
                    last_error=None,
                    lease_until=None,
                    synthetic=False,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                LiveConnectionRecord(
                    id="live-1",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    kind="okta",
                    name="Okta Live",
                    enabled=False,
                    settings={"domain": "acme.okta.com"},
                    credential_sealed=legacy_box.seal('{"token":"live-okta-token"}'),
                    checked_at=None,
                    problem=None,
                    created_by="admin@kms.test",
                    created_at=now,
                )
            )
            session.commit()

        # 3. Rotate DEK -> v1 (re-encrypts all 3 legacy secrets to tgk:v1:...)
        r1 = client.post(
            f"{API}/keys/rotate",
            json={"purpose": "secrets", "reencrypt": True},
            headers=admin,
        )
        assert r1.status_code == 200, r1.text
        body1 = r1.json()
        assert body1["new_version"] == 1
        assert body1["mfa_reencrypted"] == 1
        assert body1["collectors_reencrypted"] == 1
        assert body1["live_connections_reencrypted"] == 1

        # 4. Rotate DEK again -> v2 (re-encrypts all 3 secrets from v1 to tgk:v2:...)
        r2 = client.post(
            f"{API}/keys/rotate",
            json={"purpose": "secrets", "reencrypt": True},
            headers=admin,
        )
        assert r2.status_code == 200, r2.text
        body2 = r2.json()
        assert body2["previous_version"] == 1
        assert body2["new_version"] == 2
        assert body2["mfa_reencrypted"] == 1
        assert body2["collectors_reencrypted"] == 1
        assert body2["live_connections_reencrypted"] == 1

        # 5. Inspect DB: every stored secret is now tgk:v2:... and readable by box_for_session.
        with app.state.session_factory() as session:
            scope_session(session, None)
            mfa_row = session.scalar(select(UserMfaRecord))
            col_row = session.get(CollectorRecord, "col-1")
            live_row = session.get(LiveConnectionRecord, "live-1")
            assert mfa_row is not None
            assert col_row is not None
            assert col_row.credential_sealed is not None
            assert live_row is not None
            assert envelope_version(mfa_row.secret_encrypted) == 2
            assert envelope_version(col_row.credential_sealed) == 2
            assert envelope_version(live_row.credential_sealed) == 2

            box = box_for_session(session, app.state.settings)
            assert box.open(mfa_row.secret_encrypted) == totp_secret
            assert box.open(col_row.credential_sealed) == "okta-api-secret-value"
            assert box.open(live_row.credential_sealed) == '{"token":"live-okta-token"}'

            # v1 is no longer referenced, so it can be retired; v2 (active) cannot be retired.
            mgr = KeyManager(app.state.settings)
            retired = mgr.retire_key(session, "secrets", 1)
            assert retired.status == "retired"
            with pytest.raises(ConflictError):
                mgr.retire_key(session, "secrets", 2)

        # 6. User can still sign in with their authenticator app after two live rotations!
        challenge = client.post(
            f"{API}/auth/login", json={"email": "user@kms.test", "password": GOOD_PASSWORD}
        ).json()
        assert challenge["mfa_required"] is True
        verified = client.post(
            f"{API}/auth/mfa/verify",
            json={
                "challenge_token": challenge["challenge_token"],
                "code": code_at(totp_secret, step_of(time.time()) + 1),
            },
        )
        assert verified.status_code == 200, verified.text
        assert "access_token" in verified.json()


def test_fnd_21_t03_vault_and_aws_kms_providers_and_kek_rewrap(tmp_path: Path) -> None:
    """FND-21-T03: Vault Transit and AWS KMS wrap/unwrap DEKs, gate network calls, and rewrap."""
    vault_store: dict[str, str] = {}
    vault_calls: list[tuple[str, str, dict[str, str]]] = []

    def fake_vault(
        method: str, url: str, headers: dict[str, str], body: bytes, _timeout: float
    ) -> HttpResult:
        vault_calls.append((method, url, headers))
        assert headers["X-Vault-Token"] == "hvs.test-token"
        assert headers["X-Vault-Namespace"] == "secops"
        data = json.loads(body.decode())
        if "/encrypt/" in url:
            ct = f"vault:v1:{data['plaintext']}"
            vault_store[ct] = data["plaintext"]
            return HttpResult(200, json.dumps({"data": {"ciphertext": ct}}).encode())
        if "/decrypt/" in url:
            pt = vault_store[data["ciphertext"]]
            return HttpResult(200, json.dumps({"data": {"plaintext": pt}}).encode())
        return HttpResult(404, b"{}")

    # Vault provider refuses when allow_external_calls=False.
    blocked_settings = make_settings(
        allow_external_calls=False,
        kms_provider="vault",
        kms_vault_url="https://vault.internal:8200",
        kms_key_id="trustgrid-kek",
        kms_vault_token="hvs.test-token",
        kms_vault_namespace="secops",
    )
    blocked_vault = VaultTransitKeyProvider(blocked_settings, http_call=fake_vault)
    with pytest.raises(ExternalCallsDisabledError):
        blocked_vault.wrap_key(b"0" * 32)

    # With allow_external_calls=True: Vault wraps, unwraps, and rewraps a local DEK seamlessly!
    vault_settings = make_settings(
        allow_external_calls=True,
        kms_provider="vault",
        kms_vault_url="https://vault.internal:8200",
        kms_key_id="trustgrid-kek",
        kms_vault_token="hvs.test-token",
        kms_vault_namespace="secops",
    )
    vault_prov = VaultTransitKeyProvider(vault_settings, http_call=fake_vault)
    dek = b"A" * 32
    wrapped, ref = vault_prov.wrap_key(dek)
    assert ref == "vault:transit/trustgrid-kek"
    assert vault_prov.unwrap_key(wrapped, ref) == dek
    assert any("/v1/transit/encrypt/trustgrid-kek" in u for _, u, _ in vault_calls)

    # AWS KMS SigV4 round-trip.
    aws_calls: list[dict[str, str]] = []
    aws_store: dict[bytes, bytes] = {}

    def fake_aws(
        _method: str, _url: str, headers: dict[str, str], body: bytes, _timeout: float
    ) -> HttpResult:
        aws_calls.append(headers)
        assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIA")
        data = json.loads(body.decode())
        if headers["X-Amz-Target"] == "TrentService.Encrypt":
            raw = base64.b64decode(data["Plaintext"])
            blob = b"KMS:" + raw[::-1]
            aws_store[blob] = raw
            return HttpResult(
                200,
                json.dumps(
                    {"CiphertextBlob": base64.b64encode(blob).decode(), "KeyId": data["KeyId"]}
                ).encode(),
            )
        if headers["X-Amz-Target"] == "TrentService.Decrypt":
            blob = base64.b64decode(data["CiphertextBlob"])
            return HttpResult(
                200,
                json.dumps({"Plaintext": base64.b64encode(aws_store[blob]).decode()}).encode(),
            )
        return HttpResult(400, b"{}")

    aws_settings = make_settings(
        allow_external_calls=True,
        kms_provider="aws_kms",
        kms_key_id="arn:aws:kms:us-east-1:111122223333:key/abc",
        kms_aws_access_key_id="AKIATESTACCESSKEY",
        kms_aws_secret_access_key="test-secret-access-key-0123456789",
    )
    aws_prov = AwsKmsKeyProvider(aws_settings, http_call=fake_aws)
    aws_wrapped, aws_ref = aws_prov.wrap_key(dek)
    assert aws_ref == "aws_kms:arn:aws:kms:us-east-1:111122223333:key/abc"
    assert aws_prov.unwrap_key(aws_wrapped, aws_ref) == dek
    assert len(aws_calls) == 2

    # KEK migration (local -> vault) via rewrap_keys preserves the same DEK and ciphertext!
    app = make_app(db_url=f"sqlite:///{tmp_path / 'migrate_kek.db'}")
    with app.state.session_factory() as session:
        local_mgr = KeyManager(app.state.settings)
        local_box = local_mgr.secret_box(session)
        sealed = local_box.seal("stays-readable-after-rewrap")
        session.commit()

        vault_mgr = KeyManager(vault_settings, provider=vault_prov)
        rewrapped = vault_mgr.rewrap_keys(session, source_providers={"local": local_mgr.provider})
        session.commit()
        assert rewrapped == 1

        row = session.scalar(select(EncryptionKeyRecord))
        assert row is not None
        assert row.provider == "vault"
        assert row.kek_ref == "vault:transit/trustgrid-kek"
        assert vault_mgr.secret_box(session).open(sealed) == "stays-readable-after-rewrap"


def test_fnd_21_t04_local_kek_rotation_and_api_rbac_never_leaks_key_material(
    tmp_path: Path,
) -> None:
    """FND-21-T04: Local master KEK rotation via kms_previous_keys; RBAC & zero key leakage."""
    old_kek = Fernet.generate_key()
    new_kek = Fernet.generate_key()
    p_old = LocalKeyProvider(old_kek)
    wrapped, old_ref = p_old.wrap_key(b"Z" * 32)
    p_new = LocalKeyProvider(new_kek, previous_secrets=[old_kek])
    assert p_new.unwrap_key(wrapped, old_ref) == b"Z" * 32

    app = make_app(db_url=f"sqlite:///{tmp_path / 'rbac.db'}", jwt_secret=TEST_SECRET)
    with TestClient(app) as client:
        add_user(app, email="admin@rbac.test", role=Role.ADMIN)
        add_user(app, email="analyst@rbac.test", role=Role.ANALYST)
        admin = _login(client, "admin@rbac.test")
        analyst = _login(client, "analyst@rbac.test")

        assert client.get(f"{API}/keys", headers=analyst).status_code == 403
        assert client.post(f"{API}/keys/rotate", headers=analyst).status_code == 403
        assert client.post(f"{API}/keys/rewrap", headers=analyst).status_code == 403

        client.post(f"{API}/keys/rotate", headers=admin)
        listed = client.get(f"{API}/keys", headers=admin)
        assert listed.status_code == 200
        payload = listed.json()
        assert payload["provider"] == "local"
        assert len(payload["items"]) == 1
        assert "wrapped_key" not in listed.text
        assert TEST_SECRET not in listed.text
