"""FND-23: Passkeys / FIDO2 WebAuthn phishing-resistant MFA and passwordless sign-in."""

import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.auth.webauthn import ALG_EDDSA, ALG_ES256, b64url_encode
from trustgrid.schemas.user import Role

API = "/api/v1"
ORIGIN = "http://localhost:5173"
RP_ID = "localhost"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _client_data(ceremony: str, challenge: str, origin: str = ORIGIN) -> tuple[str, bytes]:
    raw = json.dumps({"type": ceremony, "challenge": challenge, "origin": origin}).encode("utf-8")
    return b64url_encode(raw), hashlib.sha256(raw).digest()


def _auth_data(rp_id: str = RP_ID, *, flags: int = 0x05, sign_count: int = 0) -> tuple[str, bytes]:
    raw = (
        hashlib.sha256(rp_id.encode("utf-8")).digest()
        + bytes([flags])
        + struct.pack(">I", sign_count)
    )
    return b64url_encode(raw), raw


def _sign_es256(priv: ec.EllipticCurvePrivateKey, auth_raw: bytes, client_hash: bytes) -> str:
    sig = priv.sign(auth_raw + client_hash, ec.ECDSA(hashes.SHA256()))
    return b64url_encode(sig)


def test_fnd_23_t01_es256_passkey_registration_and_passwordless_login(tmp_path: Path) -> None:
    """FND-23-T01: Real ECDSA P-256 passkey registers and completes passwordless sign-in."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'pk.db'}")
    with TestClient(app) as client:
        add_user(app, email="alice@pk.test", role=Role.ANALYST)
        hdr = _login(client, "alice@pk.test")

        # 1. Start registration -> get single-use challenge.
        opts = client.post(f"{API}/auth/passkeys/register/options", headers=hdr).json()
        assert opts["rp"]["id"] == RP_ID
        challenge = opts["challenge"]

        priv = ec.generate_private_key(ec.SECP256R1())
        pub_pem = (
            priv.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("ascii")
        )
        cd_b64, _ = _client_data("webauthn.create", challenge)
        ad_b64, _ = _auth_data(sign_count=0)

        reg = client.post(
            f"{API}/auth/passkeys/register/verify",
            json={
                "name": "YubiKey 5",
                "credential_id": "cred-es256-1",
                "public_key_pem": pub_pem,
                "algorithm": ALG_ES256,
                "client_data_json": cd_b64,
                "authenticator_data": ad_b64,
                "transports": ["usb", "nfc"],
            },
            headers=hdr,
        )
        assert reg.status_code == 201, reg.text
        assert reg.json()["name"] == "YubiKey 5"
        assert len(client.get(f"{API}/auth/passkeys", headers=hdr).json()["items"]) == 1

        # 2. Passwordless sign-in with the registered passkey.
        login_opts = client.post(
            f"{API}/auth/passkeys/login/options", json={"email": "alice@pk.test"}
        ).json()
        assert login_opts["allowCredentials"] == [{"type": "public-key", "id": "cred-es256-1"}]

        l_cd_b64, l_cd_hash = _client_data("webauthn.get", login_opts["challenge"])
        l_ad_b64, l_ad_raw = _auth_data(sign_count=1)
        sig = _sign_es256(priv, l_ad_raw, l_cd_hash)

        signed_in = client.post(
            f"{API}/auth/passkeys/login/verify",
            json={
                "credential_id": "cred-es256-1",
                "client_data_json": l_cd_b64,
                "authenticator_data": l_ad_b64,
                "signature": sig,
            },
        )
        assert signed_in.status_code == 200, signed_in.text
        tok = signed_in.json()["access_token"]
        me = client.get(f"{API}/users/me", headers={"Authorization": f"Bearer {tok}"})
        assert me.status_code == 200
        assert me.json()["email"] == "alice@pk.test"


def test_fnd_23_t02_phishing_origin_replay_wrong_rp_and_bad_signature_rejected(
    tmp_path: Path,
) -> None:
    """FND-23-T02: Phishing origin, replayed challenge, wrong RP ID, and bad signature fail 401."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'sec.db'}")
    with TestClient(app) as client:
        add_user(app, email="bob@pk.test", role=Role.ANALYST)
        hdr = _login(client, "bob@pk.test")

        priv = ec.generate_private_key(ec.SECP256R1())
        pub_pem = (
            priv.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("ascii")
        )

        # Register valid passkey.
        reg_ch = client.post(f"{API}/auth/passkeys/register/options", headers=hdr).json()[
            "challenge"
        ]
        cd_b64, _ = _client_data("webauthn.create", reg_ch)
        ad_b64, _ = _auth_data(sign_count=0)
        assert (
            client.post(
                f"{API}/auth/passkeys/register/verify",
                json={
                    "name": "Key",
                    "credential_id": "cred-sec",
                    "public_key_pem": pub_pem,
                    "algorithm": ALG_ES256,
                    "client_data_json": cd_b64,
                    "authenticator_data": ad_b64,
                },
                headers=hdr,
            ).status_code
            == 201
        )

        # 1. Phishing origin (https://evil-trustgrid.test) is rejected.
        ch1 = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        evil_cd, evil_hash = _client_data("webauthn.get", ch1, origin="https://evil-trustgrid.test")
        ad1, ad1_raw = _auth_data(sign_count=1)
        assert (
            client.post(
                f"{API}/auth/passkeys/login/verify",
                json={
                    "credential_id": "cred-sec",
                    "client_data_json": evil_cd,
                    "authenticator_data": ad1,
                    "signature": _sign_es256(priv, ad1_raw, evil_hash),
                },
            ).status_code
            == 401
        )

        # 2. Wrong RP ID hash is rejected.
        ch2 = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        cd2, hash2 = _client_data("webauthn.get", ch2)
        bad_ad, bad_ad_raw = _auth_data(rp_id="evil.test", sign_count=1)
        assert (
            client.post(
                f"{API}/auth/passkeys/login/verify",
                json={
                    "credential_id": "cred-sec",
                    "client_data_json": cd2,
                    "authenticator_data": bad_ad,
                    "signature": _sign_es256(priv, bad_ad_raw, hash2),
                },
            ).status_code
            == 401
        )

        # 3. Valid assertion succeeds ONCE; replaying the exact same assertion fails 401!
        ch3 = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        cd3, hash3 = _client_data("webauthn.get", ch3)
        ad3, ad3_raw = _auth_data(sign_count=5)
        payload = {
            "credential_id": "cred-sec",
            "client_data_json": cd3,
            "authenticator_data": ad3,
            "signature": _sign_es256(priv, ad3_raw, hash3),
        }
        assert client.post(f"{API}/auth/passkeys/login/verify", json=payload).status_code == 200
        assert client.post(f"{API}/auth/passkeys/login/verify", json=payload).status_code == 401

        # 4. Wrong signing key fails 401.
        other_priv = ec.generate_private_key(ec.SECP256R1())
        ch4 = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        cd4, hash4 = _client_data("webauthn.get", ch4)
        ad4, ad4_raw = _auth_data(sign_count=6)
        assert (
            client.post(
                f"{API}/auth/passkeys/login/verify",
                json={
                    "credential_id": "cred-sec",
                    "client_data_json": cd4,
                    "authenticator_data": ad4,
                    "signature": _sign_es256(other_priv, ad4_raw, hash4),
                },
            ).status_code
            == 401
        )


def test_fnd_23_t03_sign_count_clone_detection_and_ed25519_mfa_integration(tmp_path: Path) -> None:
    """FND-23-T03: Cloned sign_count fails; Ed25519 passkey satisfies org require_mfa & IP."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'clone.db'}", require_mfa_for=[])
    with TestClient(app, client=("198.51.100.5", 50000)) as client:
        add_user(app, email="admin@cl.test", role=Role.ADMIN)
        admin = _login(client, "admin@cl.test")
        org = client.post(f"{API}/organizations", json={"name": "PkOrg"}, headers=admin).json()[
            "id"
        ]
        add_user(app, email="carol@pkorg.test", role=Role.CUSTOMER, organization_id=org)

        # Org requires MFA AND enforces IP allowlist.
        client.put(
            f"{API}/organizations/{org}/policy",
            json={"ip_allowlist": ["198.51.100.0/24"], "require_mfa": True},
            headers=admin,
        )
        carol = _login(client, "carol@pkorg.test")
        assert client.get(f"{API}/identities", headers=carol).status_code == 403

        # Carol registers an Ed25519 passkey -> satisfies require_mfa!
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        ed_pub_pem = (
            ed_priv.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("ascii")
        )
        ch = client.post(f"{API}/auth/passkeys/register/options", headers=carol).json()["challenge"]
        cd_b64, _ = _client_data("webauthn.create", ch)
        ad_b64, _ = _auth_data(sign_count=10)
        reg = client.post(
            f"{API}/auth/passkeys/register/verify",
            json={
                "name": "Touch ID",
                "credential_id": "cred-ed25519",
                "public_key_pem": ed_pub_pem,
                "algorithm": ALG_EDDSA,
                "client_data_json": cd_b64,
                "authenticator_data": ad_b64,
            },
            headers=carol,
        )
        assert reg.status_code == 201
        pk_id = reg.json()["id"]
        assert client.get(f"{API}/identities", headers=carol).status_code == 200

        # Sign-in with advancing counter (11 > 10) succeeds.
        ch_ok = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        cd_ok, h_ok = _client_data("webauthn.get", ch_ok)
        ad_ok, ad_ok_raw = _auth_data(sign_count=11)
        assert (
            client.post(
                f"{API}/auth/passkeys/login/verify",
                json={
                    "credential_id": "cred-ed25519",
                    "client_data_json": cd_ok,
                    "authenticator_data": ad_ok,
                    "signature": b64url_encode(ed_priv.sign(ad_ok_raw + h_ok)),
                },
            ).status_code
            == 200
        )

        # Sign-in with frozen/rolled-back counter (11 <= 11) is rejected as cloned authenticator!
        ch_clone = client.post(f"{API}/auth/passkeys/login/options").json()["challenge"]
        cd_cl, h_cl = _client_data("webauthn.get", ch_clone)
        ad_cl, ad_cl_raw = _auth_data(sign_count=11)
        assert (
            client.post(
                f"{API}/auth/passkeys/login/verify",
                json={
                    "credential_id": "cred-ed25519",
                    "client_data_json": cd_cl,
                    "authenticator_data": ad_cl,
                    "signature": b64url_encode(ed_priv.sign(ad_cl_raw + h_cl)),
                },
            ).status_code
            == 401
        )

        # Deleting the last passkey clears mfa_enabled and re-applies mfa_enrolment_required.
        assert client.delete(f"{API}/auth/passkeys/{pk_id}", headers=carol).status_code == 204
        assert client.get(f"{API}/identities", headers=carol).status_code == 403
