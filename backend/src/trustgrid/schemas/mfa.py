"""A multi-factor method an identity has enrolled (IDN-07).

Only the kind of method is held (fido2, totp, sms ...), never a secret, a phone number or a key.
The method "none" is an explicit statement that the source knows of no MFA for the identity.
"""

from typing import Literal
from uuid import uuid4

from pydantic import Field

from trustgrid.schemas.common import FrozenModel

MfaMethodName = Literal[
    "fido2", "passkey", "certificate", "hardware_otp", "totp", "other", "push", "voice", "email",
    "sms", "none",
]  # fmt: skip
# Strongest first. "other" is MFA whose kind the source does not report.
METHOD_ORDER: tuple[str, ...] = (
    "fido2", "passkey", "certificate", "hardware_otp", "totp", "other", "push", "voice", "email",
    "sms",
)  # fmt: skip
MFA_METHODS: tuple[str, ...] = (*METHOD_ORDER, "none")
# Accounts that cannot do MFA: service accounts, workloads and AI agents.
MFA_EXEMPT_CLASSES: tuple[str, ...] = ("machine", "ai_agent")


class MfaMethod(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    identity_id: str = Field(min_length=1, max_length=36)
    method: MfaMethodName
    active: bool = Field(default=True, description="False: enrolled once, turned off since")
    synthetic: bool = False
