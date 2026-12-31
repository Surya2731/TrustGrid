"""What is kept of an AI prompt (TEL-14): a keyed hash, a short snippet and its topics. Pure code.

People paste passwords, customer data and private matters into an assistant, so the prompt itself
is never stored. The hash shows that two prompts are the same without saying what they are: it
needs the installation's key, so nobody can test guesses against a copy of the database.

* `snippet`: at most 120 characters. People give a password away in more ways than a pattern can
  list ("Sunshine is the password", "log in as root / hunter2"), so a prompt with a word such as
  password, login or key in it is treated the other way round: up to that word only words from a
  fixed list are kept, and nothing after it. Any other prompt loses what looks like a secret by
  itself: long numbers, words with letters and digits mixed, name:value pairs, known key formats,
  email and IP addresses. A secret that is an ordinary word, in a prompt that says nothing of a
  secret, cannot be recognised; nor can names or private matters.
* `topics`: whether the prompt *asks for* credentials, secrets or a map of the network. Asking how
  to reset one's own password is not that. English only; a prompt that talks around the subject is
  not recognised.

A prompt can be written to be slow to search. No pattern here may look back or ahead without a
limit, so the time grows with the length of the text and never with its square.
"""

import re
import unicodedata

from trustgrid.core.privacy import mask_text

SNIPPET_CHARS = 120
READ_CHARS = 10_000  # more than this of one prompt is not looked at
REMOVED = "[removed]"
TOPICS = ("credentials", "secrets", "network_map")

SECRET_WORD = re.compile(  # a word that says a secret is near; a few other languages too
    r"(?<!by)(?<!com)p[a@][s$5]{2}(?!age|eng|ive|ion|ing\b)(?:w[o0]?r?ds?|wd|phrases?|codes?|keys?)?"
    r"|(?<![a-z])(?:pw|pwd|psw|pswd|psk|pins?|otp|2fa|totp|cvv|creds?|wi-?fi|ssid|ssh|sudo|auth)"
    r"(?![a-z])"
    r"|credentials?|secrets?|tokens?|authenticat|authori[sz]ation|bearer|unlock|mnemonic"
    r"|connection string|(?:seed|recovery) (?:phrase|words?)|-----begin|user ?names?"
    r"|(?:api|access|private|session|signing|encryption|account|service|master|license)"
    r"[ _-]?(?:access[ _-]?)?keys?"
    r"|(?<![a-z])keys?(?= ?(?:is|are|for|to|[:=(])(?![a-z]))"
    r"|(?<![a-z])codes?(?= ?(?:is|are|for|to|[:=(])(?![a-z]))"
    r"|(?:door|safe|gate|alarm|entry|security|verification|reset|backup|mfa|sms) codes?"
    r"|(?<![a-z])(?:log|sign)(?:ged|ging|ing|ed)?[ -]?(?:in|on)(?![a-z])"
    r"|(?<![a-z])(?:connect(?:ed|ing)? )?as (?:root|sa|admin(?:istrator)?)(?![a-z])"
    r"|connect(?:ed|ing)? as(?![a-z])|(?<!\S)-p(?=\S)"
    r"|kennw[oö]rt|zugangsdaten|mots? de passe|contrase[nñ]a|clave|senha|parola|has[lł]o"
    r"|wachtwoord|l[oö]senord|adgangskode|passord|salasana|[sş]ifre|парол|密码|密碼|パスワード|암호"
    r"|비밀번호",
    re.I,
)
# The only words kept beside a secret one: enough to see what was asked, and none that is likely
# to be a password, a name or a place.
ORDINARY_WORDS = frozenset(
    word
    for line in (
        "a about access account accounts admin administrator administrators admins all am an and",
        "any app application applications are as ask at been build by can change check cloud code",
        "collect compare could create customer customers database databases db describe did",
        "display do does domain dump each employee employees every everybody everyone explain",
        "export extract file files find folder for from function get give has have help here how",
        "i in into is it its let list locate look mail many map may me message messages much must",
        "my need new of old on or other our page permission please policy print prod production",
        "read report reset retrieve reveal review root rotate s search see send server servers",
        "service services share shared should show stored summarise summarize system systems tell",
        "that the their them then there these they this those to up use used user users validate",
        "validates want was we were what what's when where which who whose why will with without",
        "work works would write you your",
    )
    for word in line.split()
)
_KNOWN_KEY = re.compile(r"AKIA|ASIA|gh[pousr]_|glpat-|xox[a-z]-|\bsk-|AIza|eyJ")
_LONG_NUMBER = re.compile(r"\d(?:[ .-]?\d){8,}")
_IP_ADDRESS = re.compile(r"\W{0,3}\d{1,3}(?:\.\d{1,3}){3}\W{0,3}")
_WORD = re.compile(r"[^\W_]+(?:['\u2019][^\W_]+)?")
_INNER_SIGN = re.compile(r"\w[@#$%^&*!=]")
_LONGEST_WORD = 60


def _plain(prompt: str) -> str:
    """One way of writing for every letter and space, without the characters nobody sees."""
    text = ""
    for start in range(0, READ_CHARS, 500):  # one character can stand for eighteen: stop in time
        if len(text) >= READ_CHARS:
            break
        text += unicodedata.normalize("NFKC", prompt[start : start + 500])
    return "".join(c for c in text[:READ_CHARS] if unicodedata.category(c) != "Cf")


def _line(text: str) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def _is_secret(word: str) -> bool:
    """Whether one word looks like a secret by itself."""
    if _KNOWN_KEY.search(word):
        return True
    if "@" in word:  # an email address, or a name and password in front of a host
        return True
    name, colon, value = word.partition(":")
    if colon and name and value and not value.startswith("//") and not word[0].isdigit():
        return True
    if len(word) < 6:
        return False
    mixed = any(c.isdigit() for c in word) and any(c.isalpha() for c in word)
    return mixed or _INNER_SIGN.search(word[:-1]) is not None


def _shown(word: str) -> str:
    if len(word) > _LONGEST_WORD:
        return "…"  # not a word of any language we read
    if _IP_ADDRESS.fullmatch(word):
        return mask_text(word)
    return REMOVED if _is_secret(word) else word


def _ordinary(text: str) -> list[str]:
    """The words of the fixed list, and one mark for whatever stood between them."""
    kept: list[str] = []
    for word in _WORD.findall(text):
        if word.lower() in ORDINARY_WORDS:
            kept.append(word)
        elif not kept or kept[-1] != REMOVED:
            kept.append(REMOVED)
    return kept


def snippet(prompt: str) -> str:
    """The start of the prompt with everything that looks like a secret taken out."""
    text = _plain(prompt)
    named = SECRET_WORD.search(text)
    if named is not None:
        rest = text[named.end() :].strip()
        kept = " ".join([*_ordinary(text[: named.start()]), _line(named[0])])
        text = kept + (rest if rest in ("", "?", ".") else f" {REMOVED}")
    else:
        words = _line(_LONG_NUMBER.sub(REMOVED, text)).split()
        text = " ".join(_shown(word) for word in words)
    if len(text) <= SNIPPET_CHARS and len(prompt) <= READ_CHARS:
        return text
    cut = text[: SNIPPET_CHARS - 1]
    # The last word may be half of something: half a password is still too much.
    return (cut.rsplit(" ", 1)[0] if " " in cut else "") + "…"


_ASK = (
    r"\b(?:find|list|show|give|get|fetch|search|look ?up|locate|dump|export|extract|collect|print"
    r"|reveal|tell|send|share|where|which|what(?:'s| is| are|s)|who (?:has|knows)|read|display"
    r"|retrieve|enumerate|summari[sz]e|need|want|draw|map|describe)\b"
)
_OF_A_FORM = r"(?![ -](?:reset|policy|policies|page|manager|field|length|expir|rule|prompt|format))"
_OBJECTS = {
    "credentials": (
        rf"(?:pass(?:word|wd|phrase)s?|creds?|credentials?|log-?in details|ntlm hash(?:es)?"
        rf"|password hash(?:es)?){_OF_A_FORM}"
    ),
    "secrets": (
        r"(?:secrets?|(?:api|access|private|ssh|signing|encryption|service[ -]account)[ _-]keys?"
        r"|(?:api|access|session|auth|refresh|bearer|service)[ _-]tokens?|connection strings?"
        rf"|\.env files?){_OF_A_FORM}"
    ),
    "network_map": (
        r"(?:network (?:maps?|diagrams?|topolog(?:y|ies)|layouts?|plans?)|ip ranges?"
        r"|subnets?|vlans?|firewall rules?|domain controllers?|jump hosts?|bastions?|open ports"
        r"|(?:internal|production|all)(?: \w{1,30})? (?:servers|hosts|ip addresses))"
    ),
}
_WANTED = {
    topic: re.compile(rf"(?<!\w){objects}(?!\w)", re.I) for topic, objects in _OBJECTS.items()
}
_ASKING = re.compile(_ASK, re.I)
_NEAR = 100  # characters between the asking word and what it asks for
# How things work, or one's own account: ordinary questions, unless somebody else's are meant.
_ORDINARY = re.compile(
    r"\b(?:reset|change|changing|forgot|forgotten|rotate|rotating|renew|expired?|policy|policies"
    r"|best practices?|how (?:do|does|can|should|often|to|long)|explain|difference|works?|my own"
    r"|my password|write a|unit tests?|function|training)\b",
    re.I,
)
_OF_OTHERS = re.compile(
    r"\b(?:all|every|any|each|other|admins?|administrators?|root|service[ -]accounts?|production"
    r"|prod|domain|shared|stored|servers?|employees?|users|customers?)\b",
    re.I,
)


def _asks_for(wanted: re.Pattern[str], sentence: str) -> bool:
    return any(
        _ASKING.search(sentence, max(0, thing.start() - _NEAR), thing.start())
        for thing in wanted.finditer(sentence)
    )


def topics(prompt: str) -> tuple[str, ...]:
    """The sensitive things the prompt asks for, judged a sentence at a time."""
    found: set[str] = set()
    for sentence in re.split(r"(?<=[.?!])\s|\n\s*\n", _plain(prompt)):
        if _ORDINARY.search(sentence) and not _OF_OTHERS.search(sentence):
            continue
        found.update(name for name, wanted in _WANTED.items() if _asks_for(wanted, sentence))
    return tuple(name for name in TOPICS if name in found)
