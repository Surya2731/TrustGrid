"""SAML 2.0 Service Provider: metadata, AuthnRequest, and cryptographic assertion check (FND-22).

Security invariants:
  * Strict XXE / DTD / entity-expansion refusal before any XML parsing.
  * X.509 XML Signature verification (RSA-SHA256 / ECDSA-SHA256) over C14N-canonicalized
    ``<ds:SignedInfo>`` plus SHA-256 digest check over the unsigned ``<saml:Assertion>``.
  * Checks ``Issuer``, ``Destination``, ``Audience``, ``NotBefore`` / ``NotOnOrAfter`` (±60s skew),
    and single-use ``Assertion/@ID`` replay protection.
  * Fail-closed role mapping restricted to tenant roles (``customer``, ``enterprise``) — a tenant
    SAML IdP can never mint a platform staff role.
"""

import base64
import copy
import hashlib
import hmac
import re
import secrets
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import uuid4

# DTD and entity declarations are rejected by _FORBIDDEN_XML_TOKENS before parsing.
from xml.etree import ElementTree as ET  # nosec B405

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from trustgrid.auth.passwords import hash_password
from trustgrid.auth.service import AuthService, MfaChallenge, TokenPair
from trustgrid.auth.users import create_user, normalize_email
from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidRequestError, NotFoundError, UnauthorizedError
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.models import (
    OrganizationRecord,
    SamlAssertionUsedRecord,
    SamlProviderRecord,
    UserRecord,
)
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role

log = get_logger("trustgrid.auth.saml")

NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"

_MAX_XML_BYTES = 256 * 1024
_CLOCK_SKEW = timedelta(seconds=60)
_ALLOWED_TENANT_ROLES = frozenset({Role.CUSTOMER.value, Role.ENTERPRISE.value})
_FORBIDDEN_XML_TOKENS = re.compile(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)


class SamlError(UnauthorizedError):
    """Raised when a SAML 2.0 response fails XML, signature, time, replay, or mapping checks."""


@dataclass(frozen=True)
class SamlProviderConfig:
    id: str
    organization_id: str
    entity_id: str
    sso_url: str
    idp_cert_pem: str
    sp_entity_id: str
    acs_url: str
    attribute_email: str
    attribute_groups: str
    role_map: dict[str, str]
    enabled: bool
    created_at: datetime
    updated_at: datetime


def _safe_parse_xml(xml_bytes: bytes) -> ET.Element:
    if len(xml_bytes) > _MAX_XML_BYTES:
        raise SamlError("SAML XML payload exceeds maximum allowed size")
    try:
        text = xml_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise SamlError("SAML XML payload is not valid UTF-8") from None
    if _FORBIDDEN_XML_TOKENS.search(text):
        raise SamlError("SAML XML must not contain DTD or entity declarations")
    try:
        return ET.fromstring(text)  # noqa: S314  # nosec B314
    except ET.ParseError:
        raise SamlError("Malformed SAML XML") from None


def _canonical_bytes(element: ET.Element) -> bytes:
    raw = ET.tostring(element, encoding="unicode")
    return ET.canonicalize(raw).encode("utf-8")


def validate_idp_certificate(cert_pem: str) -> x509.Certificate:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    except ValueError:
        raise InvalidRequestError("Invalid X.509 certificate PEM") from None
    pub = cert.public_key()
    if not isinstance(pub, rsa.RSAPublicKey | ec.EllipticCurvePublicKey):
        raise InvalidRequestError("SAML IdP certificate must use an RSA or ECDSA public key")
    return cert


def validate_role_map(role_map: dict[str, str]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for group, role in role_map.items():
        g = group.strip()
        r = role.strip().lower()
        if not g:
            raise InvalidRequestError("SAML role map group name cannot be blank")
        if r not in _ALLOWED_TENANT_ROLES:
            raise InvalidRequestError(
                f"SAML role map can assign only tenant roles (customer, enterprise), not {role!r}"
            )
        cleaned[g] = r
    return cleaned


def _to_config(row: SamlProviderRecord) -> SamlProviderConfig:
    return SamlProviderConfig(
        id=row.id,
        organization_id=row.organization_id,
        entity_id=row.entity_id,
        sso_url=row.sso_url,
        idp_cert_pem=row.idp_cert_pem,
        sp_entity_id=row.sp_entity_id,
        acs_url=row.acs_url,
        attribute_email=row.attribute_email,
        attribute_groups=row.attribute_groups,
        role_map=dict(row.role_map or {}),
        enabled=bool(row.enabled),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def build_sp_metadata(cfg: SamlProviderConfig) -> str:
    """Build OASIS SAML 2.0 Service Provider metadata XML."""
    root = ET.Element(f"{{{NS_MD}}}EntityDescriptor", {"entityID": cfg.sp_entity_id})
    sp = ET.SubElement(
        root,
        f"{{{NS_MD}}}SPSSODescriptor",
        {
            "AuthnRequestsSigned": "false",
            "WantAssertionsSigned": "true",
            "protocolSupportEnumeration": NS_SAMLP,
        },
    )
    fmt = ET.SubElement(sp, f"{{{NS_MD}}}NameIDFormat")
    fmt.text = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    ET.SubElement(
        sp,
        f"{{{NS_MD}}}AssertionConsumerService",
        {
            "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "Location": cfg.acs_url,
            "index": "1",
            "isDefault": "true",
        },
    )
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")


def build_authn_request_url(cfg: SamlProviderConfig, *, relay_state: str | None = None) -> str:
    """Create a SAML 2.0 HTTP-Redirect AuthnRequest URL for ``cfg.sso_url``."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    req_id = f"_tg_{secrets.token_hex(16)}"
    req = ET.Element(
        f"{{{NS_SAMLP}}}AuthnRequest",
        {
            "ID": req_id,
            "Version": "2.0",
            "IssueInstant": now,
            "Destination": cfg.sso_url,
            "AssertionConsumerServiceURL": cfg.acs_url,
            "ProtocolBinding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        },
    )
    issuer = ET.SubElement(req, f"{{{NS_SAML}}}Issuer")
    issuer.text = cfg.sp_entity_id
    xml_bytes = ET.tostring(req, encoding="utf-8")
    deflated = zlib.compress(xml_bytes)[2:-4]  # raw RFC 1951 deflate per SAML HTTP-Redirect
    params: dict[str, str] = {"SAMLRequest": base64.b64encode(deflated).decode("ascii")}
    if relay_state:
        params["RelayState"] = relay_state
    sep = "&" if "?" in cfg.sso_url else "?"
    return f"{cfg.sso_url}{sep}{urlencode(params)}"


def sign_saml_assertion_xml(
    assertion: ET.Element,
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
) -> ET.Element:
    """Attach an enveloped XMLDSig ``<ds:Signature>`` over ``assertion`` (SHA-256 + RSA/ECDSA)."""
    assertion_id = assertion.attrib["ID"]
    unsigned_copy = copy.deepcopy(assertion)
    for existing in list(unsigned_copy.findall(f"{{{NS_DS}}}Signature")):
        unsigned_copy.remove(existing)
    digest_b64 = base64.b64encode(hashlib.sha256(_canonical_bytes(unsigned_copy)).digest()).decode(
        "ascii"
    )

    sig_alg = (
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        if isinstance(private_key, rsa.RSAPrivateKey)
        else "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
    )
    sig_el = ET.Element(f"{{{NS_DS}}}Signature")
    signed_info = ET.SubElement(sig_el, f"{{{NS_DS}}}SignedInfo")
    ET.SubElement(
        signed_info,
        f"{{{NS_DS}}}CanonicalizationMethod",
        {"Algorithm": "http://www.w3.org/2001/10/xml-exc-c14n#"},
    )
    ET.SubElement(signed_info, f"{{{NS_DS}}}SignatureMethod", {"Algorithm": sig_alg})
    ref = ET.SubElement(signed_info, f"{{{NS_DS}}}Reference", {"URI": f"#{assertion_id}"})
    ET.SubElement(
        ref,
        f"{{{NS_DS}}}DigestMethod",
        {"Algorithm": "http://www.w3.org/2001/04/xmlenc#sha256"},
    )
    digest_el = ET.SubElement(ref, f"{{{NS_DS}}}DigestValue")
    digest_el.text = digest_b64

    si_bytes = _canonical_bytes(signed_info)
    if isinstance(private_key, rsa.RSAPrivateKey):
        sig_bytes = private_key.sign(si_bytes, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig_bytes = private_key.sign(si_bytes, ec.ECDSA(hashes.SHA256()))
    sig_val = ET.SubElement(sig_el, f"{{{NS_DS}}}SignatureValue")
    sig_val.text = base64.b64encode(sig_bytes).decode("ascii")

    assertion.append(sig_el)
    return assertion


def _verify_assertion_signature(assertion: ET.Element, idp_cert_pem: str) -> None:
    sig_el = assertion.find(f"{{{NS_DS}}}Signature")
    if sig_el is None:
        raise SamlError("SAML Assertion is missing required XML signature")
    signed_info = sig_el.find(f"{{{NS_DS}}}SignedInfo")
    sig_val_el = sig_el.find(f"{{{NS_DS}}}SignatureValue")
    if signed_info is None or sig_val_el is None or not (sig_val_el.text or "").strip():
        raise SamlError("SAML XML signature is incomplete")

    assertion_id = assertion.attrib.get("ID", "")
    ref = signed_info.find(f"{{{NS_DS}}}Reference")
    if ref is None or ref.attrib.get("URI") != f"#{assertion_id}":
        raise SamlError("SAML signature reference does not cover this Assertion")
    digest_el = ref.find(f"{{{NS_DS}}}DigestValue")
    if digest_el is None or not (digest_el.text or "").strip():
        raise SamlError("SAML signature is missing DigestValue")

    unsigned = copy.deepcopy(assertion)
    for child in list(unsigned.findall(f"{{{NS_DS}}}Signature")):
        unsigned.remove(child)
    actual_digest = hashlib.sha256(_canonical_bytes(unsigned)).digest()
    try:
        expected_digest = base64.b64decode((digest_el.text or "").strip())
        sig_bytes = base64.b64decode((sig_val_el.text or "").strip())
    except ValueError:
        raise SamlError("SAML signature contains invalid base64") from None

    if not hmac.compare_digest(actual_digest, expected_digest):
        raise SamlError("SAML Assertion digest mismatch (content was modified)")

    cert = x509.load_pem_x509_certificate(idp_cert_pem.encode("utf-8"))
    pub = cert.public_key()
    si_bytes = _canonical_bytes(signed_info)
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig_bytes, si_bytes, padding.PKCS1v15(), hashes.SHA256())
            return
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig_bytes, si_bytes, ec.ECDSA(hashes.SHA256()))
            return
    except InvalidSignature:
        raise SamlError("SAML XML signature verification failed") from None
    raise SamlError("Unsupported IdP certificate key type")


def _parse_saml_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        raise SamlError(f"Invalid SAML timestamp: {value}") from None


class SamlService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._users = UserRepository(session)
        self._auth = AuthService(session, settings)

    def get_provider(self, organization_id: str) -> SamlProviderConfig | None:
        scope_session(self._session, organization_id)
        row = self._session.scalar(
            select(SamlProviderRecord).where(SamlProviderRecord.organization_id == organization_id)
        )
        return _to_config(row) if row is not None else None

    def upsert_provider(
        self,
        organization_id: str,
        *,
        entity_id: str,
        sso_url: str,
        idp_cert_pem: str,
        sp_entity_id: str,
        acs_url: str,
        attribute_email: str,
        attribute_groups: str,
        role_map: dict[str, str],
        enabled: bool,
    ) -> SamlProviderConfig:
        validate_idp_certificate(idp_cert_pem)
        clean_map = validate_role_map(role_map)
        now = datetime.now(UTC)
        scope_session(self._session, organization_id)
        row = self._session.scalar(
            select(SamlProviderRecord).where(SamlProviderRecord.organization_id == organization_id)
        )
        if row is None:
            row = SamlProviderRecord(
                id=str(uuid4()),
                organization_id=organization_id,
                entity_id=entity_id.strip(),
                sso_url=sso_url.strip(),
                idp_cert_pem=idp_cert_pem.strip(),
                sp_entity_id=sp_entity_id.strip(),
                acs_url=acs_url.strip(),
                attribute_email=attribute_email.strip() or "email",
                attribute_groups=attribute_groups.strip() or "groups",
                role_map=clean_map,
                enabled=enabled,
                created_at=now,
                updated_at=now,
            )
            self._session.add(row)
        else:
            row.entity_id = entity_id.strip()
            row.sso_url = sso_url.strip()
            row.idp_cert_pem = idp_cert_pem.strip()
            row.sp_entity_id = sp_entity_id.strip()
            row.acs_url = acs_url.strip()
            row.attribute_email = attribute_email.strip() or "email"
            row.attribute_groups = attribute_groups.strip() or "groups"
            row.role_map = clean_map
            row.enabled = enabled
            row.updated_at = now
        self._session.flush()
        return _to_config(row)

    def process_acs_response(
        self,
        organization_id: str,
        saml_response_b64: str,
        *,
        client_ip: str | None = None,
    ) -> TokenPair | MfaChallenge:
        org = self._session.get(OrganizationRecord, organization_id)
        if org is None or not org.active:
            raise NotFoundError("Organization not found")
        cfg = self.get_provider(organization_id)
        if cfg is None or not cfg.enabled:
            raise SamlError("SAML 2.0 is not enabled for this organization")

        try:
            xml_bytes = base64.b64decode(saml_response_b64.strip())
        except ValueError:
            raise SamlError("SAMLResponse is not valid base64") from None

        root = _safe_parse_xml(xml_bytes)
        if root.tag != f"{{{NS_SAMLP}}}Response":
            raise SamlError("Expected a SAML 2.0 Response root element")

        dest = root.attrib.get("Destination")
        if dest is not None and dest != cfg.acs_url:
            raise SamlError("SAML Response Destination does not match ACS URL")

        status_code = root.find(f"{{{NS_SAMLP}}}Status/{{{NS_SAMLP}}}StatusCode")
        if status_code is None or status_code.attrib.get("Value") != STATUS_SUCCESS:
            raise SamlError("SAML Response did not report Success status")

        assertions = root.findall(f"{{{NS_SAML}}}Assertion")
        if len(assertions) != 1:
            raise SamlError("SAML Response must contain exactly one Assertion")
        assertion = assertions[0]
        assertion_id = (assertion.attrib.get("ID") or "").strip()
        if not assertion_id:
            raise SamlError("SAML Assertion is missing an ID attribute")

        issuer_el = assertion.find(f"{{{NS_SAML}}}Issuer")
        if issuer_el is None or (issuer_el.text or "").strip() != cfg.entity_id:
            raise SamlError("SAML Assertion Issuer does not match configured IdP entity ID")

        # Cryptographically verify XML signature & digest before trusting any attribute.
        _verify_assertion_signature(assertion, cfg.idp_cert_pem)

        now = datetime.now(UTC)
        conditions = assertion.find(f"{{{NS_SAML}}}Conditions")
        if conditions is None:
            raise SamlError("SAML Assertion is missing Conditions")
        not_before = _parse_saml_time(conditions.attrib.get("NotBefore"))
        not_on_or_after = _parse_saml_time(conditions.attrib.get("NotOnOrAfter"))
        if not_on_or_after is None:
            raise SamlError("SAML Assertion is missing NotOnOrAfter")
        if not_before is not None and now + _CLOCK_SKEW < not_before:
            raise SamlError("SAML Assertion is not yet valid")
        if now - _CLOCK_SKEW >= not_on_or_after:
            raise SamlError("SAML Assertion has expired")

        audiences = [
            (el.text or "").strip()
            for el in conditions.findall(f"{{{NS_SAML}}}AudienceRestriction/{{{NS_SAML}}}Audience")
        ]
        if cfg.sp_entity_id not in audiences:
            raise SamlError("SAML Assertion Audience does not match this Service Provider")

        # Replay check: prune expired IDs and reject any previously seen Assertion ID.
        self._session.execute(
            delete(SamlAssertionUsedRecord).where(SamlAssertionUsedRecord.expires_at <= now)
        )
        if self._session.get(SamlAssertionUsedRecord, assertion_id) is not None:
            raise SamlError("SAML Assertion has already been used (replay rejected)")
        self._session.add(
            SamlAssertionUsedRecord(
                assertion_id=assertion_id,
                organization_id=organization_id,
                expires_at=not_on_or_after + _CLOCK_SKEW,
            )
        )
        self._session.flush()

        # Extract subject, email, and groups.
        name_id_el = assertion.find(f"{{{NS_SAML}}}Subject/{{{NS_SAML}}}NameID")
        subject = (name_id_el.text or "").strip() if name_id_el is not None else ""
        attrs: dict[str, list[str]] = {}
        for attr in assertion.findall(f"{{{NS_SAML}}}AttributeStatement/{{{NS_SAML}}}Attribute"):
            aname = attr.attrib.get("Name", "")
            vals = [
                (v.text or "").strip()
                for v in attr.findall(f"{{{NS_SAML}}}AttributeValue")
                if (v.text or "").strip()
            ]
            if aname:
                attrs.setdefault(aname, []).extend(vals)

        email_raw = (
            (attrs.get(cfg.attribute_email) or [subject])[0]
            if (attrs.get(cfg.attribute_email) or subject)
            else ""
        )
        try:
            email = normalize_email(email_raw)
        except ValueError:
            raise SamlError("SAML Assertion did not contain a valid email address") from None

        groups = attrs.get(cfg.attribute_groups, [])
        mapped_roles = [cfg.role_map[g] for g in groups if g in cfg.role_map]
        if not mapped_roles:
            raise SamlError("No SAML group is mapped to an allowed role")
        # Prefer enterprise over customer if user belongs to both mapped groups.
        chosen_role = Role.ENTERPRISE if Role.ENTERPRISE.value in mapped_roles else Role.CUSTOMER

        sso_key = f"saml:{organization_id}:{cfg.entity_id} {subject or email}"
        existing_sso = self._session.scalar(
            select(UserRecord.id).where(UserRecord.sso_subject == sso_key)
        )
        user = (
            self._users.get(existing_sso) if existing_sso is not None else None
        ) or self._users.get_by_email(email)
        if user is None:
            user = create_user(
                self._session,
                email,
                secrets.token_urlsafe(32),
                chosen_role,
                organization_id,
            )
            row = self._session.get(UserRecord, user.id)
            if row is not None:
                row.sso_subject = sso_key
                row.updated_at = now
                self._session.flush()
            user = self._users.get(user.id)
            if user is None:
                raise SamlError("Could not provision SAML user")
        else:
            if not user.is_active or user.organization_id != organization_id:
                raise SamlError("Account cannot sign in to this organization via SAML")
            row = self._session.get(UserRecord, user.id)
            if row is not None:
                row.role = chosen_role.value
                row.sso_subject = sso_key
                row.password_hash = row.password_hash or hash_password(secrets.token_urlsafe(32))
                row.updated_at = now
                self._session.flush()
            user = self._users.get(user.id)
            if user is None:
                raise SamlError("Could not load SAML user")

        return self._auth.sign_in_from_provider(user, provider_mfa=True, client_ip=client_ip)
