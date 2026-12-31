"""Does a note about a check hold a password, a one-time code or a key? (RSP-08) Pure code.

People write down what was checked, and the easy mistake is to write down the secret itself. A wrong
refusal costs somebody a sentence, but too many of them teach people to write nothing. So a number
counts only next to a word that says it is a code, a word only next to one that says it is a
password, and ticket, staff and phone numbers pass. What nothing gives away, such as "she said
bluebird", is not recognised.

Anybody can send text here, and one slow pattern stops the whole server while it runs. So what
stands between a word and a number is walked over word by word, each only once, and no pattern
repeats something that itself repeats.
"""

import re
import unicodedata

READ_CHARS = 2000  # a note has 500; normalising can make one character into eighteen

_KEY_SHAPES = (
    re.compile(r"-----BEGIN [A-Z ]{0,40}(?:PRIVATE KEY|CERTIFICATE)"),
    re.compile(
        r"\b(?:(?:AKIA|ASIA)[A-Z0-9]{12}|gh[pousr]_\w{16}|github_pat_\w{16}|glpat-[\w-]{12}"
        r"|xox[a-z]-[\w-]{10}|sk[-_][\w-]{16}|AIza[\w-]{20}|eyJ[\w-]{8})"
    ),
    re.compile(r"otpauth://", re.I),
    re.compile(r"://[^\s/@:]{1,200}:[^\s/@]{1,200}@"),  # https://user:password@host
)
_LABELLED = re.compile(  # "the password is X", "token=X", "secret -> X"
    r"\b(?:pass(?:word|phrase|wd)|pwd|secret|(?:api|access|private|secret|recovery|session)[ _-]?"
    r"(?:key|token)|token|seed)\b"
    r"(?: (?:is|was|to|as)\b| ?[:=]{1,3}>?| ?->) ?(?:now |set to )?[\"'`(]{0,3}"
    r"(?P<value>[^\s\"'`)]{4,200})",
    re.I,
)
_REFERENCE = re.compile(r"[A-Za-z]{2,10}[-_/#]\d+|\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\S*", re.A)
_STRANGE = set("!#$%^&*?~=|<>{}[]\\")

_TOKEN = re.compile(r"\w+|[^\w\s]")
_CODE_WORDS = frozenset({"code", "codes", "token", "tokens"})
_ONE_TIME_WORDS = frozenset({"otp", "otps", "totp", "passcode", "passcodes"})
_PIN_WORDS = frozenset({"pin", "pincode"})
# A code with one of these before it is no secret.
_OTHER_CODES = frozenset(
    {
        "zip", "post", "postal", "area", "country", "dial", "dialling", "cost", "staff", "employee",
        "project", "error", "reason", "branch", "sort", "department", "ticket", "vendor",
        "supplier", "customer", "product",
    }
)  # fmt: skip
# What may stand between "code" and the code itself. Any other word means another kind of number.
_MARKS = frozenset(":=\"'(>-`–—")
_BETWEEN = _MARKS | frozenset(
    {
        "is", "was", "they", "he", "she", "we", "i", "read", "back", "gave", "got", "sent", "said",
        "told", "to", "me", "us", "by", "via", "from", "on", "the", "their", "his", "her", "my",
        "sms", "text", "app", "phone", "of", "received", "entered", "shown",
    }
)  # fmt: skip
_AFTER_PIN = _MARKS | {"is", "was", "to", "as", "now", "code"}
_AFTER_NUMBER = _MARKS | {",", "is", "was", "as", "the", "his", "her", "their", "my", "one", "time"}


class _Words:
    """The text as words, numbers and marks, and what touches what."""

    def __init__(self, text: str) -> None:
        found = list(_TOKEN.finditer(text))
        self.words = [m[0].lower() for m in found]
        self._spans = [m.span() for m in found]

    def _is_number(self, at: int) -> bool:
        return at < len(self.words) and self.words[at].isdecimal()

    def _touch(self, at: int) -> bool:
        """Whether this one and the next have nothing between them."""
        return 0 <= at < len(self.words) - 1 and self._spans[at][1] == self._spans[at + 1][0]

    def _numbers_from(self, at: int) -> tuple[list[int], int]:
        """The lengths of the groups of one number, such as 482 913 or 1234-5678, and where it
        ends. Five groups are enough to know that it is no code."""
        lengths, last = [len(self.words[at])], at
        while len(lengths) < 5:
            if lengths[0] < 6 and self._is_number(last + 1):
                last += 1
            elif (
                self._touch(last)
                and self.words[last + 1] == "-"
                and self._touch(last + 1)
                and self._is_number(last + 2)
            ):
                last += 2
            else:
                break
            lengths.append(len(self.words[last]))
        return lengths, last

    def _code_from(self, at: int) -> int | None:
        """Where the one-time code that starts here ends. None: it is another kind of number."""
        lengths, last = self._numbers_from(at)
        if not (lengths in ([3, 3], [4, 4]) or (len(lengths) == 1 and 6 <= lengths[0] <= 8)):
            return None
        goes_on = self._touch(last) and self.words[last + 1] == "-" and self._touch(last + 1)
        return None if goes_on else last

    def _skip(self, at: int, over: frozenset[str]) -> int:
        while at < len(self.words) and self.words[at] in over:
            at += 1
        return at

    def _one_time(self, at: int) -> bool:
        """Whether "one-time" stands before this."""
        return [w for w in self.words[max(0, at - 3) : at] if w != "-"][-2:] == ["one", "time"]

    def _names_a_code(self, at: int) -> bool:
        word = self.words[at]
        if word in _ONE_TIME_WORDS or (word == "password" and self._one_time(at)):
            return True
        return word in _CODE_WORDS and (at == 0 or self.words[at - 1] not in _OTHER_CODES)

    def hold_a_code(self) -> bool:
        # A word that names a code is never one of those that are skipped, except after "pin", and
        # neither is a number. So no word is looked at more than a few times.
        at = 0
        while at < len(self.words):
            if self._names_a_code(at):
                number = self._skip(at + 1, _BETWEEN)
                if self._is_number(number) and self._code_from(number) is not None:
                    return True
            if self.words[at] in _PIN_WORDS:
                number = self._skip(at + 1, _AFTER_PIN)
                if self._is_number(number) and 4 <= len(self.words[number]) <= 8:
                    return True
            if self._is_number(at):
                part = self._touch(at - 1) and self.words[at - 1] == "-"
                last = None if part else self._code_from(at)
                if last is not None and self._is_said_to_be_one(last + 1):
                    return True
                at = self._numbers_from(at)[1]  # its later groups are no numbers of their own
            at += 1
        return False

    def _is_said_to_be_one(self, after: int) -> bool:
        """482913 (OTP), 482913 was the code from the app, 482913 is his one-time code."""
        at = self._skip(after, _AFTER_NUMBER)
        if at >= len(self.words):
            return False
        word = self.words[at]
        if word in _ONE_TIME_WORDS:
            return True
        if word in ("code", "password") and self._one_time(at):
            return True
        return word == "code" and self.words[at + 1 : at + 2] == ["from"]


def _password_like(word: str) -> bool:
    """Capitals, small letters, digits and a sign no name or reference has, all in one word."""
    word = word.strip(".,;:!?()\"'`")
    return (
        len(word) >= 8
        and "://" not in word
        and any(c.islower() for c in word)
        and any(c.isupper() for c in word)
        and any(c.isdigit() for c in word)
        and not _STRANGE.isdisjoint(word)
    )


def _long_key(word: str) -> bool:
    word = word.strip(".,;:!?()\"'`")
    return (
        re.fullmatch(r"[A-Za-z0-9+/_=-]{32,}", word) is not None
        and any(c.islower() for c in word)
        and any(c.isupper() for c in word)
        and sum(c.isdigit() for c in word) >= 3
    )


def holds_a_secret(text: str) -> bool:
    text = " ".join(unicodedata.normalize("NFKC", text[:READ_CHARS])[:READ_CHARS].split())
    if any(shape.search(text) for shape in _KEY_SHAPES):
        return True
    for found in _LABELLED.finditer(text):
        value = found["value"].strip(".,;:!?")
        mixed = len(value) >= 4 and any(c.isdigit() or c in _STRANGE for c in value)
        readable = any(c.isalnum() for c in value)  # not a line of = or *
        if mixed and readable and not _REFERENCE.fullmatch(value):
            return True
    if _Words(text).hold_a_code():
        return True
    return any(_password_like(word) or _long_key(word) for word in text.split())
