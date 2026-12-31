"""FIDO2 / WebAuthn Level 2 cryptographic verifier and passkey lifecycle service (FND-23).

Verifies real WebAuthn registration and authentication responses without extra third-party
packages, using ``cryptography``:
  * Phishing-resistant origin check against ``settings.webauthn_origins``
  * RP ID hash check (``SHA-256(rp_id)``) in ``authenticatorData``
  * User Present (UP) flag check
  * Single-use, time-bounded challenge consumption (prevents replay)
  * Signature verification for ES256 (ECDSA P-256 / SHA-256, COSE -7), EdDSA (Ed25519, COSE -8),
    and RS256 (RSA PKCS#1v1.5 / SHA-256, COSE -257)
  * Monotonic ``sign_count`` verification to detect cloned authenticators
"""

import base64
import hashlib
import hmac
import json
import secrets
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor, record
from trustgrid.auth.service import ANONYMOUS, AuthService, TokenPair
from trustgrid.auth.users import normalize_email
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, NotFoundError, UnauthorizedError
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.models import (
    UserMfaRecord,
    UserPasskeyRecord,
    UserRecord,
    WebAuthnChallengeRecord,
)
from trustgrid.schemas.user import Portal, UserAccount

log = get_logger("trustgrid.auth.webauthn")

ALG_ES256 = -7
ALG_EDDSA = -8
ALG_RS256 = -257
SUPPORTED_ALGORITHMS = (ALG_ES256, ALG_EDDSA, ALG_RS256)

_FLAG_UP = 0x01
_FLAG_UV = 0x04
_FLAG_AT = 0x40
_MIN_AUTH_DATA = 37  # 32B rpIdHash + 1B flags + 4B signCount


class WebAuthnError(UnauthorizedError):
    """Raised when a WebAuthn registration or assertion fails cryptographic verification."""


@dataclass(frozen=True)
class ParsedAuthenticatorData:
    raw: bytes
    rp_id_hash: bytes
    flags: int
    sign_count: int
    aaguid: str | None = None
    credential_id: str | None = None

    @property
    def user_present(self) -> bool:
        return bool(self.flags & _FLAG_UP)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & _FLAG_UV)


@dataclass(frozen=True)
class PasskeyInfo:
    id: str
    credential_id: str
    name: str
    algorithm: int
    sign_count: int
    aaguid: str | None
    transports: list[str]
    created_at: datetime
    last_used_at: datetime | None


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    cleaned = value.strip()
    if not cleaned:
        raise WebAuthnError("Empty base64url value")
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + pad)
    except ValueError:
        raise WebAuthnError("Invalid base64url encoding") from None


def parse_client_data(
    client_data_b64: str,
    *,
    expected_type: Literal["webauthn.create", "webauthn.get"],
    expected_challenge: str,
    allowed_origins: Sequence[str],
) -> bytes:
    """Validate clientDataJSON and return its SHA-256 digest."""
    raw = b64url_decode(client_data_b64)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise WebAuthnError("Malformed clientDataJSON") from None
    if not isinstance(obj, dict):
        raise WebAuthnError("Malformed clientDataJSON")
    if obj.get("type") != expected_type:
        raise WebAuthnError("Unexpected WebAuthn ceremony type")
    challenge = obj.get("challenge")
    if not isinstance(challenge, str) or not hmac.compare_digest(challenge, expected_challenge):
        raise WebAuthnError("WebAuthn challenge mismatch")
    origin = obj.get("origin")
    if not isinstance(origin, str) or origin not in allowed_origins:
        raise WebAuthnError("WebAuthn origin is not allowed")
    return hashlib.sha256(raw).digest()


def parse_authenticator_data(
    auth_data_b64: str,
    *,
    expected_rp_id: str,
    require_uv: bool = False,
) -> ParsedAuthenticatorData:
    """Parse and verify WebAuthn authenticatorData (rpIdHash, flags, signCount, optional AT)."""
    raw = b64url_decode(auth_data_b64)
    if len(raw) < _MIN_AUTH_DATA:
        raise WebAuthnError("authenticatorData is truncated")
    rp_id_hash = raw[:32]
    expected_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_hash):
        raise WebAuthnError("WebAuthn RP ID hash mismatch")
    flags = raw[32]
    (sign_count,) = struct.unpack(">I", raw[33:37])
    if not (flags & _FLAG_UP):
        raise WebAuthnError("User presence flag not set")
    if require_uv and not (flags & _FLAG_UV):
        raise WebAuthnError("User verification flag not set")

    aaguid: str | None = None
    credential_id: str | None = None
    if flags & _FLAG_AT:
        if len(raw) < _MIN_AUTH_DATA + 18:
            raise WebAuthnError("Attested credential data is truncated")
        aaguid_bytes = raw[37:53]
        aaguid = str(UUID(bytes=aaguid_bytes))
        (cred_len,) = struct.unpack(">H", raw[53:55])
        if len(raw) < 55 + cred_len:
            raise WebAuthnError("Credential ID in authenticatorData is truncated")
        credential_id = b64url_encode(raw[55 : 55 + cred_len])

    return ParsedAuthenticatorData(
        raw=raw,
        rp_id_hash=rp_id_hash,
        flags=flags,
        sign_count=sign_count,
        aaguid=aaguid,
        credential_id=credential_id,
    )


def validate_public_key_pem(public_key_pem: str, algorithm: int) -> None:
    """Ensure the registered public key PEM parses and matches the declared COSE algorithm."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise WebAuthnError(f"Unsupported WebAuthn algorithm: {algorithm}")
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except ValueError:
        raise WebAuthnError("Invalid public key PEM") from None
    if algorithm == ALG_ES256 and not (
        isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    ):
        raise WebAuthnError("ES256 requires a P-256 ECDSA public key")
    if algorithm == ALG_EDDSA and not isinstance(key, ed25519.Ed25519PublicKey):
        raise WebAuthnError("EdDSA requires an Ed25519 public key")
    if algorithm == ALG_RS256 and not isinstance(key, rsa.RSAPublicKey):
        raise WebAuthnError("RS256 requires an RSA public key")


def verify_assertion_signature(
    *,
    public_key_pem: str,
    algorithm: int,
    auth_data_raw: bytes,
    client_data_hash: bytes,
    signature_b64: str,
) -> None:
    """Cryptographically verify a WebAuthn assertion signature."""
    sig = b64url_decode(signature_b64)
    message = auth_data_raw + client_data_hash
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except ValueError:
        raise WebAuthnError("Stored passkey public key is invalid") from None

    try:
        if algorithm == ALG_ES256 and isinstance(key, ec.EllipticCurvePublicKey):
            # Support both ASN.1 DER and raw 64-byte IEEE P1363 (r || s) signatures.
            if len(sig) == 64:
                r = int.from_bytes(sig[:32], "big")
                s = int.from_bytes(sig[32:], "big")
                sig = utils.encode_dss_signature(r, s)
            key.verify(sig, message, ec.ECDSA(hashes.SHA256()))
            return
        if algorithm == ALG_EDDSA and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, message)
            return
        if algorithm == ALG_RS256 and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
            return
    except InvalidSignature:
        raise WebAuthnError("Invalid passkey signature") from None
    raise WebAuthnError(f"Unsupported passkey algorithm: {algorithm}")


def _info(row: UserPasskeyRecord) -> PasskeyInfo:
    return PasskeyInfo(
        id=row.id,
        credential_id=row.credential_id,
        name=row.name,
        algorithm=row.algorithm,
        sign_count=row.sign_count,
        aaguid=row.aaguid,
        transports=list(row.transports or []),
        created_at=row.created_at,
        last_used_at=row.last_used_at,
    )


class WebAuthnService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._users = UserRepository(session)
        self._auth = AuthService(session, settings)

    def _prune_expired(self, now: datetime) -> None:
        self._session.execute(
            delete(WebAuthnChallengeRecord).where(WebAuthnChallengeRecord.expires_at <= now)
        )

    def _issue_challenge(
        self, kind: Literal["register", "authenticate"], user_id: str | None, now: datetime
    ) -> str:
        self._prune_expired(now)
        challenge = b64url_encode(secrets.token_bytes(32))
        self._session.add(
            WebAuthnChallengeRecord(
                id=str(uuid4()),
                user_id=user_id,
                kind=kind,
                challenge=challenge,
                rp_id=self._settings.webauthn_rp_id,
                expires_at=now + timedelta(seconds=self._settings.webauthn_challenge_seconds),
                used_at=None,
            )
        )
        self._session.flush()
        return challenge

    def _consume_challenge(
        self,
        challenge: str,
        *,
        kind: Literal["register", "authenticate"],
        user_id: str | None,
        now: datetime,
    ) -> WebAuthnChallengeRecord:
        row = self._session.scalar(
            select(WebAuthnChallengeRecord).where(
                WebAuthnChallengeRecord.challenge == challenge,
                WebAuthnChallengeRecord.kind == kind,
            )
        )
        if row is None or row.used_at is not None or row.expires_at <= now:
            raise WebAuthnError("WebAuthn challenge is invalid, expired, or already used")
        if user_id is not None and row.user_id is not None and row.user_id != user_id:
            raise WebAuthnError("WebAuthn challenge does not belong to this account")
        row.used_at = now
        self._session.flush()
        return row

    def list_passkeys(self, user_id: str) -> list[PasskeyInfo]:
        rows = self._session.scalars(
            select(UserPasskeyRecord)
            .where(UserPasskeyRecord.user_id == user_id)
            .order_by(UserPasskeyRecord.created_at.desc())
        ).all()
        return [_info(r) for r in rows]

    def begin_registration(self, user: UserAccount) -> dict[str, object]:
        now = datetime.now(UTC)
        challenge = self._issue_challenge("register", user.id, now)
        existing = self.list_passkeys(user.id)
        self._session.commit()
        return {
            "challenge": challenge,
            "rp": {"id": self._settings.webauthn_rp_id, "name": self._settings.webauthn_rp_name},
            "user": {
                "id": b64url_encode(user.id.encode("utf-8")),
                "name": user.email,
                "displayName": user.email,
            },
            "pubKeyCredParams": [
                {"type": "public-key", "alg": alg} for alg in SUPPORTED_ALGORITHMS
            ],
            "excludeCredentials": [
                {"type": "public-key", "id": pk.credential_id} for pk in existing
            ],
            "timeout": self._settings.webauthn_challenge_seconds * 1000,
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": "preferred",
            },
        }

    def finish_registration(
        self,
        user: UserAccount,
        *,
        name: str,
        credential_id: str,
        public_key_pem: str,
        algorithm: int,
        client_data_json: str,
        authenticator_data: str,
        transports: Sequence[str] = (),
    ) -> PasskeyInfo:
        now = datetime.now(UTC)
        validate_public_key_pem(public_key_pem, algorithm)
        # Extract challenge from clientDataJSON first, then consume it atomically.
        raw_client = b64url_decode(client_data_json)
        try:
            challenge_val = str(json.loads(raw_client.decode("utf-8"))["challenge"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError):
            raise WebAuthnError("Malformed clientDataJSON") from None

        stored = self._consume_challenge(challenge_val, kind="register", user_id=user.id, now=now)
        parse_client_data(
            client_data_json,
            expected_type="webauthn.create",
            expected_challenge=stored.challenge,
            allowed_origins=self._settings.webauthn_origins,
        )
        auth_data = parse_authenticator_data(authenticator_data, expected_rp_id=stored.rp_id)
        if auth_data.credential_id is not None and not hmac.compare_digest(
            auth_data.credential_id, credential_id
        ):
            raise WebAuthnError("Credential ID does not match authenticatorData")

        row = UserPasskeyRecord(
            id=str(uuid4()),
            user_id=user.id,
            credential_id=credential_id,
            public_key_pem=public_key_pem,
            algorithm=algorithm,
            sign_count=auth_data.sign_count,
            name=name.strip() or "Passkey",
            aaguid=auth_data.aaguid,
            transports=list(transports),
            created_at=now,
            last_used_at=None,
        )
        self._session.add(row)
        try:
            self._session.flush()
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("This passkey credential is already registered") from None

        # A registered passkey counts as phishing-resistant MFA (FND-23).
        user_row = self._session.get(UserRecord, user.id)
        if user_row is not None and not user_row.mfa_enabled:
            user_row.mfa_enabled = True
            user_row.updated_at = now
        record(
            self._session,
            "auth.passkey_registered",
            target_type="passkey",
            target_id=row.id,
            after={"name": row.name, "algorithm": row.algorithm},
            organization_id=user.organization_id,
            actor=AuditActor(user.id, user.email, user.role.value),
        )
        self._session.commit()
        log.info("passkey_registered", user_id=user.id, passkey_id=row.id)
        return _info(row)

    def delete_passkey(self, user: UserAccount, passkey_id: str) -> None:
        row = self._session.scalar(
            select(UserPasskeyRecord).where(
                UserPasskeyRecord.id == passkey_id,
                UserPasskeyRecord.user_id == user.id,
            )
        )
        if row is None:
            raise NotFoundError("Passkey not found")
        name = row.name
        self._session.delete(row)
        self._session.flush()

        # If no passkeys and no confirmed TOTP remain, mark mfa_enabled=False.
        remaining_passkeys = self._session.scalar(
            select(UserPasskeyRecord.id).where(UserPasskeyRecord.user_id == user.id).limit(1)
        )
        totp = self._session.scalar(
            select(UserMfaRecord.user_id).where(
                UserMfaRecord.user_id == user.id,
                UserMfaRecord.confirmed_at.is_not(None),
            )
        )
        if remaining_passkeys is None and totp is None:
            user_row = self._session.get(UserRecord, user.id)
            if user_row is not None:
                user_row.mfa_enabled = False
                user_row.updated_at = datetime.now(UTC)

        record(
            self._session,
            "auth.passkey_removed",
            target_type="passkey",
            target_id=passkey_id,
            before={"name": name},
            organization_id=user.organization_id,
            actor=AuditActor(user.id, user.email, user.role.value),
        )
        self._session.commit()

    def begin_authentication(self, email: str | None = None) -> dict[str, object]:
        now = datetime.now(UTC)
        user: UserAccount | None = None
        if email:
            try:
                user = self._users.get_by_email(normalize_email(email))
            except ValueError:
                user = None
        challenge = self._issue_challenge("authenticate", user.id if user else None, now)
        allow = (
            [{"type": "public-key", "id": pk.credential_id} for pk in self.list_passkeys(user.id)]
            if user is not None
            else []
        )
        self._session.commit()
        return {
            "challenge": challenge,
            "rpId": self._settings.webauthn_rp_id,
            "allowCredentials": allow,
            "timeout": self._settings.webauthn_challenge_seconds * 1000,
            "userVerification": "preferred",
        }

    def finish_authentication(
        self,
        *,
        credential_id: str,
        client_data_json: str,
        authenticator_data: str,
        signature: str,
        portal: Portal | None = None,
        client_ip: str | None = None,
    ) -> TokenPair:
        now = datetime.now(UTC)
        raw_client = b64url_decode(client_data_json)
        try:
            challenge_val = str(json.loads(raw_client.decode("utf-8"))["challenge"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError):
            raise WebAuthnError("Malformed clientDataJSON") from None

        stored_ch = self._consume_challenge(
            challenge_val, kind="authenticate", user_id=None, now=now
        )
        client_hash = parse_client_data(
            client_data_json,
            expected_type="webauthn.get",
            expected_challenge=stored_ch.challenge,
            allowed_origins=self._settings.webauthn_origins,
        )
        auth_data = parse_authenticator_data(authenticator_data, expected_rp_id=stored_ch.rp_id)

        pk = self._session.scalar(
            select(UserPasskeyRecord).where(UserPasskeyRecord.credential_id == credential_id)
        )
        if pk is None:
            self._session.commit()
            raise WebAuthnError("Unknown passkey credential")

        user = self._users.get(pk.user_id)
        if user is None or not user.is_active:
            self._session.commit()
            raise WebAuthnError("Account is not active")
        if stored_ch.user_id is not None and stored_ch.user_id != user.id:
            self._session.commit()
            raise WebAuthnError("Passkey does not match the requested account")

        try:
            verify_assertion_signature(
                public_key_pem=pk.public_key_pem,
                algorithm=pk.algorithm,
                auth_data_raw=auth_data.raw,
                client_data_hash=client_hash,
                signature_b64=signature,
            )
            # Monotonic signCount check (W3C WebAuthn §7.2 step 21) detects cloned authenticators.
            if (pk.sign_count > 0 or auth_data.sign_count > 0) and (
                auth_data.sign_count <= pk.sign_count
            ):
                raise WebAuthnError("Passkey counter did not advance (possible cloned key)")
        except WebAuthnError:
            record(
                self._session,
                "auth.failed_attempt",
                target_type="user",
                target_id=user.id,
                after={"reason": "passkey_failed", "locked": False},
                organization_id=user.organization_id,
                actor=ANONYMOUS,
            )
            self._session.commit()
            raise

        # Enforce organization IP allowlist (FND-24) and portal rule before issuing session.
        self._auth.enforce_login_policy(user, portal=portal, client_ip=client_ip)

        pk.sign_count = auth_data.sign_count
        pk.last_used_at = now
        self._session.flush()
        return self._auth.start_passkey_session(user, now)
