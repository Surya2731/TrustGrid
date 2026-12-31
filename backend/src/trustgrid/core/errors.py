"""Application error types. FND-07 extends these with the HTTP error envelope."""


class TrustGridError(Exception):
    """Base class for errors raised on purpose by TRUSTGRID code."""


class ConfigError(TrustGridError):
    """Configuration is missing or invalid. The message names the variable, never its value."""


class ExternalCallsDisabledError(TrustGridError):
    """Code tried to reach the network while outbound calls are switched off."""

    def __init__(self, purpose: str) -> None:
        super().__init__(
            f"Outbound call refused ({purpose}): external calls are disabled. "
            "Set TRUSTGRID_ALLOW_EXTERNAL_CALLS=true to allow them."
        )


class AppError(TrustGridError):
    """An error that maps to an HTTP response with a stable code (see the error envelope).

    Subclasses set ``status_code`` and ``code``. Messages must be safe to show to the caller.
    """

    status_code = 400
    code = "bad_request"

    def __init__(
        self,
        message: str,
        *,
        details: object | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details
        self.headers = headers


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"


class ConflictError(AppError):
    status_code = 409
    code = "conflict"


class DatabaseUnavailableError(AppError):
    status_code = 503
    code = "database_unavailable"


class DatabaseBusyError(DatabaseUnavailableError):
    code = "database_busy"


class UnauthorizedError(AppError):
    """Missing, invalid or expired credentials."""

    status_code = 401
    code = "unauthorized"

    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message, headers={"WWW-Authenticate": "Bearer"})


class InvalidCredentialsError(AppError):
    """Wrong email or password. The message is identical for both, on purpose."""

    status_code = 401
    code = "invalid_credentials"

    def __init__(self) -> None:
        super().__init__("Invalid email or password")


class IpNotAllowedError(AppError):
    """Client address is outside the organization's configured IP allowlist (FND-24)."""

    status_code = 403
    code = "ip_not_allowed"

    def __init__(self) -> None:
        super().__init__(
            "Access from this network address is not allowed by your organization's policy"
        )


class InvalidCodeError(InvalidCredentialsError):
    """A wrong, expired or already used one-time or recovery code. Says nothing about which."""

    def __init__(self) -> None:
        AppError.__init__(self, "Invalid or expired code")


class AccessRestrictedError(AppError):
    """The user is signed in but must first finish something (a new password, MFA enrolment).
    The code says which, so a client can send them to the right screen."""

    status_code = 403

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class WrongPortalError(AppError):
    """The password was right but this account signs in somewhere else (FND-18). Says where: only
    someone who knows the password is ever told."""

    status_code = 403
    code = "wrong_portal"

    def __init__(self, portal: str) -> None:
        super().__init__(
            f"This account does not sign in here. Use the {portal} sign-in.",
            details={"portal": portal},
        )


class AccountLockedError(AppError):
    status_code = 429
    code = "account_locked"

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            "Too many failed attempts. Try again later.",
            headers={"Retry-After": str(retry_after_seconds)},
        )


class ForbiddenError(AppError):
    """The caller is signed in but their role does not allow this. The message names no rule."""

    status_code = 403
    code = "forbidden"

    def __init__(self) -> None:
        super().__init__("You do not have permission to perform this action")


class PayloadTooLargeError(AppError):
    status_code = 413
    code = "payload_too_large"

    def __init__(self, limit_bytes: int) -> None:
        super().__init__(
            f"The upload is larger than the {limit_bytes} byte limit",
            details={"limit_bytes": limit_bytes},
        )


class UnsupportedMediaTypeError(AppError):
    status_code = 415
    code = "unsupported_media_type"


class InvalidRequestError(AppError):
    """The request's options do not make sense together (as opposed to a bad file)."""

    status_code = 422
    code = "invalid_request"


class InvalidFileError(AppError):
    """The whole file is unusable (as opposed to single bad rows). `details.reason` says why."""

    status_code = 422
    code = "invalid_file"

    def __init__(self, reason: str, message: str, **details: object) -> None:
        super().__init__(message, details={"reason": reason, **details})
