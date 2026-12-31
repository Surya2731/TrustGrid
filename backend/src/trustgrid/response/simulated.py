"""The simulated systems' actions (RSP-02). Pure code: each one works out a new state from the
present one, and the engine stores it in SimulatedTargetRecord. Nothing real is behind any of them.

The states: account {enabled, sessions, must_change_password, mfa_enrolled}, grant {active, app,
account}, key {version, rotated_at, account}, host {isolated, role}, address {blocked}.
"""

from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from trustgrid.detect.names import address_kind
from trustgrid.response.adapters import State, Target, TargetKind, put_back

# A key rotated this recently is not rotated again: a second run would only break what was just
# given the new one.
FRESH_KEY = timedelta(hours=1)


class SimulatedAdapter:
    """What they share. A subclass says what it changes."""

    live: ClassVar[bool] = False

    action: str
    title: str
    noun: str
    target_kind: TargetKind
    cannot_undo: str | None = None

    @property
    def reversible(self) -> bool:
        return self.cannot_undo is None

    @property
    def holds(self) -> tuple[str, ...]:
        return ()

    def refuses(self, target: Target) -> str | None:
        return None

    def preview(self, target: Target, now: datetime) -> State:
        raise NotImplementedError

    def unchanged(self, target: Target) -> str:
        return "It was so already"

    def apply(self, target: Target, now: datetime) -> State:
        return self.preview(target, now)

    def undo(self, target: Target, before: State, after: State) -> State:
        return put_back(target.state, before, after)


@dataclass
class _Set(SimulatedAdapter):
    """Sets fields to fixed values."""

    action: str
    title: str
    noun: str
    target_kind: TargetKind
    values: State
    already: str
    cannot_undo: str | None = None

    @property
    def holds(self) -> tuple[str, ...]:
        return tuple(self.values)

    def preview(self, target: Target, now: datetime) -> State:
        return {**deepcopy(target.state), **deepcopy(self.values)}

    def unchanged(self, target: Target) -> str:
        return self.already


class IsolateHost(_Set):
    def refuses(self, target: Target) -> str | None:
        if target.state.get("role") == "hypervisor":
            return (
                "This is a hypervisor: cutting it off stops every virtual machine on it. "
                "Block the address and decide by hand"
            )
        return None


class BlockAddress(_Set):
    def refuses(self, target: Target) -> str | None:
        kind = address_kind(target.ref)
        if kind is None:
            return "This is not an IP address"
        if kind == "internal":
            return "This is an internal address: isolate the host instead"
        return None


class RotateKey(SimulatedAdapter):
    action = "rotate_key"
    title = "Rotate the key"
    noun = "keys"
    target_kind: TargetKind = "key"
    cannot_undo = "The old key no longer exists: a rotated key cannot be put back"

    def _fresh(self, state: State, now: datetime) -> bool:
        try:
            rotated = datetime.fromisoformat(str(state.get("rotated_at")))
        except ValueError:
            return False
        if rotated.tzinfo is None:
            rotated = rotated.replace(tzinfo=UTC)
        return now - rotated < FRESH_KEY

    def preview(self, target: Target, now: datetime) -> State:
        state = deepcopy(target.state)
        if not self._fresh(state, now):
            version = state.get("version")
            state["version"] = (version if isinstance(version, int) else 1) + 1
            state["rotated_at"] = now.astimezone(UTC).isoformat(timespec="seconds")
        return state

    def unchanged(self, target: Target) -> str:
        return "It was rotated less than an hour ago"


class Notify(SimulatedAdapter):
    """A message to a channel. The engine writes it on the incident, where the team reads it."""

    action = "notify"
    title = "Tell the team"
    noun = "a channel"
    target_kind: TargetKind = "none"
    cannot_undo = "A message that was sent cannot be taken back"

    def preview(self, target: Target, now: datetime) -> State:
        return {**target.state, "sent_to": target.ref}


DISABLE_ACCOUNT = _Set(
    "disable_account", "Disable the account", "accounts", "account",
    {"enabled": False}, "The account was disabled already",
)  # fmt: skip
ENABLE_ACCOUNT = _Set(
    "enable_account", "Enable the account", "accounts", "account",
    {"enabled": True}, "The account was enabled already",
)  # fmt: skip
REVOKE_SESSIONS = _Set(
    "revoke_sessions", "End all sessions", "accounts", "account",
    {"sessions": 0}, "There was no open session",
    cannot_undo="An ended session cannot be opened again: the person signs in again",
)  # fmt: skip
RESET_PASSWORD = _Set(
    "reset_password", "Reset the password", "accounts", "account",
    {"must_change_password": True},  # nosec B105
    "A new password was asked for already",
    cannot_undo="The old password no longer exists",
)  # fmt: skip
RESET_MFA = _Set(
    "reset_mfa", "Reset MFA", "accounts", "account",
    {"mfa_enrolled": False}, "No MFA method was enrolled",
    cannot_undo="The person has to enrol a method again",
)  # fmt: skip
REVOKE_GRANT = _Set(
    "revoke_oauth_grants", "Revoke the OAuth grant", "OAuth grants", "grant",
    {"active": False}, "The grant was revoked already",
)  # fmt: skip
ISOLATE_HOST = IsolateHost(
    "isolate_host", "Isolate the host", "hosts", "host",
    {"isolated": True}, "The host was isolated already",
)  # fmt: skip
RELEASE_HOST = _Set(
    "release_host", "Release the host", "hosts", "host",
    {"isolated": False}, "The host was not isolated",
)  # fmt: skip
BLOCK_ADDRESS = BlockAddress(
    "block_address", "Block the address", "addresses", "address",
    {"blocked": True}, "The address was blocked already",
)  # fmt: skip
UNBLOCK_ADDRESS = _Set(
    "unblock_address", "Unblock the address", "addresses", "address",
    {"blocked": False}, "The address was not blocked",
)  # fmt: skip

ADAPTERS: tuple[SimulatedAdapter, ...] = (
    DISABLE_ACCOUNT, ENABLE_ACCOUNT, REVOKE_SESSIONS, RESET_PASSWORD, RESET_MFA, REVOKE_GRANT,
    RotateKey(), ISOLATE_HOST, RELEASE_HOST, BLOCK_ADDRESS, UNBLOCK_ADDRESS, Notify(),
)  # fmt: skip
