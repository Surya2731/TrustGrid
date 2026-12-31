"""What can go wrong in a single sign-on (FND-16). The person sees one plain sentence; `reason` is a
fixed word for our own log. Neither ever holds a code, a token or anything the provider sent."""

from trustgrid.core.errors import AppError, ConflictError


class SsoOffError(AppError):
    status_code = 409
    code = "sso_off"

    def __init__(self) -> None:
        super().__init__("Single sign-on is switched off")


class SsoFailedError(AppError):
    """The sign-in was not started here, is old, was used before, or its proof is not genuine."""

    status_code = 400
    code = "sso_failed"

    def __init__(self, reason: str) -> None:
        super().__init__("The sign-in could not be completed. Please start it again.")
        self.reason = reason


class SsoUnavailableError(AppError):
    status_code = 503
    code = "sso_unavailable"

    def __init__(self, reason: str) -> None:
        super().__init__("The identity provider cannot be used right now. Try again in a moment.")
        self.reason = reason


class SsoNoAccessError(AppError):
    """The provider knows this person, but they may not come in. One answer for every reason."""

    status_code = 403
    code = "sso_no_access"

    def __init__(self) -> None:
        super().__init__("You have no access to TRUSTGRID. Ask an administrator.")


class PasswordSignInOffError(AppError):
    """With single sign-on enforced, said without looking at the account, so it is the same for an
    address nobody has. Said about one account only to somebody who gave its right password."""

    status_code = 403
    code = "password_sign_in_off"

    def __init__(
        self, message: str = "Passwords are switched off here. Use single sign-on."
    ) -> None:
        super().__init__(message)


class UsesSingleSignOnError(ConflictError):
    code = "uses_single_sign_on"

    def __init__(self) -> None:
        super().__init__(
            "This person signs in with single sign-on, so a new password would not work. "
            "Their password is managed at the identity provider."
        )


class NoSsoLinkError(ConflictError):
    code = "no_sso_link"

    def __init__(self) -> None:
        super().__init__("This account is not linked to single sign-on")
