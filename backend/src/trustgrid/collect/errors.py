"""Why a collection did not work. The words are shown to people and stored in the run history, so
they are always our own: never a vendor's response, a URL with a query, or a credential."""


class CollectError(Exception):
    def __init__(self, code: str, message: str, *, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after = retry_after  # seconds, when the vendor said how long to wait
