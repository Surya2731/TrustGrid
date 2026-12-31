"""What a command line does, however it is written (TEL-05). Pure code.

    sc  stop "WinDefend"      C:\\Windows\\System32\\sc.exe STOP windefend      s^c stop WinDefend

are one command. `tidy` gives all three the same text: quotes, the marks that shells ignore and
repeated blanks are gone, a program is only its name, and everything is in lower case. The rules
look for words in that text (the field `command`). Where words are not enough (which switch a
value belongs to, whether something downloaded is run as well) a function here gives the answer.

This is not a shell: a command that is put together from variables, or a script with another name,
is not understood and gives no answer. Commands are data from a log and are never run.
"""

import base64
import re
from collections.abc import Iterable, Sequence
from functools import lru_cache

from trustgrid.detect.names import address_kind, file_name

MAX_COMMAND = 8192  # Windows allows no longer one in cmd.exe; what is behind that is not read
_QUOTED_PROGRAM = re.compile(r"""(["'])[^"'\n]{0,400}[\\/]([^"'\\/]{1,100})\.exe\1""", re.I)
_WORD = re.compile(r"[^\s;|&(){}]+")
_IGNORED = re.compile(r"[\"'`^]")
_BLANKS = re.compile(r"\s+")
_BETWEEN = re.compile(r"\$?\(|[;|&){}\n]+")
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_POWERSHELLS = frozenset({"powershell", "pwsh"})
_NOTHING = frozenset({"sudo", "nohup", "start", "call", "@echo", "exec", "time", "env", "."})


def _plain(command: str) -> str:
    return _BLANKS.sub(" ", _IGNORED.sub("", command[:MAX_COMMAND])).strip().lower()


def _program(word: re.Match[str]) -> str:
    text = word[0]
    if not text.endswith(".exe") or "://" in text or text.startswith("\\\\"):
        return text
    return text[:-4].replace("\\", "/").rsplit("/", 1)[-1]


@lru_cache(maxsize=8192)
def tidy(command: str) -> str:
    return _WORD.sub(_program, _plain(_QUOTED_PROGRAM.sub(r" \2 ", command[:MAX_COMMAND])))


def _starts(word: str, whole: str, least: int = 2) -> bool:
    """Whether it is that switch, or the start of it: PowerShell takes -enc for -encodedcommand."""
    return len(word) >= least and word[0] in "-/" and whole.startswith(word[1:])


def _inside(words: list[str]) -> list[str]:
    """The command that a shell was given; the words themselves when it was not a shell."""
    for _ in range(4):  # cmd /c powershell -c ...
        while words and words[0] in _NOTHING:
            words = words[1:]
        if not words:
            return []
        program = words[0].rsplit("/", 1)[-1]
        rest = words[1:]
        if program == "cmd":
            while rest and rest[0].startswith("/"):
                rest = rest[1:]
        elif program in _SHELLS and rest and re.fullmatch(r"-[a-z]*c", rest[0]):
            rest = rest[1:]
        elif program in _POWERSHELLS:
            while rest and rest[0][0] in "-/":
                switch = rest[0]
                rest = rest[1:]
                if _starts(switch, "command"):
                    break
                if any(_starts(switch, s) for s in ("windowstyle", "version")) or (
                    switch[1:] in ("ep", "ex", "exec", "executionpolicy", "inputformat", "of")
                ):
                    rest = rest[1:]
        else:
            return [program, *rest]
        words = rest
    return words


@lru_cache(maxsize=8192)
def simple_commands(command: str) -> tuple[tuple[str, ...], ...]:
    """The commands in the line, each as its words; the first is the program."""
    parts = (part.split() for part in _BETWEEN.split(tidy(command)))
    return tuple(tuple(found) for words in parts if words and (found := _inside(words)))


_TAR_CREATES = re.compile(r"-?(?![a-z]*[xt])[a-z]*c[a-z]*")
_PACKS = {
    "7z": ("a",), "7za": ("a",), "7zr": ("a",), "7zz": ("a",),
    "rar": ("a", "m"), "winrar": ("a", "m"),
}  # fmt: skip
_TAR_LATER = re.compile(r"-(?![a-z]*[xt])[a-z]*c[a-z]*f")


@lru_cache(maxsize=8192)
def makes_archive(command: str) -> str | None:
    """The program that packs files with this command."""
    for program, *rest in simple_commands(command):
        if program == "compress-archive":
            return program
        if program in ("tar", "bsdtar", "gtar") and rest:
            # Only the first word may leave out the dash. -C is a folder, and in lower case it looks
            # like -c, so behind the first word only a group with the f of the file counts.
            later = any(_TAR_LATER.fullmatch(word) for word in rest[1:])
            if later or "--create" in rest or _TAR_CREATES.fullmatch(rest[0]):
                return program
        packs = _PACKS.get(program)  # its first word that is not a switch says what it does
        if packs and next((w for w in rest if not w.startswith("-")), "") in packs:
            return program
        if program == "zip" and any(not w.startswith("-") for w in rest):
            return program
    return None


_PROTECTION = frozenset(
    {
        "windefend", "wdnissvc", "sense", "mpssvc", "eventlog", "sysmon", "sysmon64", "sysmondrv",
        "csfalconservice", "sentinelagent",
    }
)  # fmt: skip
_PROTECTION_PROGRAMS = frozenset({"msmpeng", "mssense", "sysmon", "sysmon64", "sentinelagent"})


# As the list of services shows them, which is what `net stop` and -DisplayName take.
_SHOWN = {
    "windows event log": "eventlog",
    "windows defender antivirus service": "windefend",
    "microsoft defender antivirus service": "windefend",
    "windows defender antivirus network inspection service": "wdnissvc",
    "microsoft defender antivirus network inspection service": "wdnissvc",
    "windows defender advanced threat protection service": "sense",
    "windows defender firewall": "mpssvc",
}
# The settings of Defender without which it does not see an attack. There are many more that begin
# with "disable" and only spare the computer some work: a missed scan is not caught up on, say.
_SETTINGS = (
    "disablerealtimemonitoring", "disablebehaviormonitoring", "disableblockatfirstseen",
    "disableioavprotection", "disablescriptscanning", "disableintrusionpreventionsystem",
)  # fmt: skip
_POLICIES = frozenset({*_SETTINGS, "disableantispyware", "disableantivirus"})
_LEAST = len("disable") + 3  # PowerShell takes the start of a switch, as long as it fits only one
_ON = frozenset({"$true", "true", "1", "0x1"})
_SETS_REGISTRY = frozenset({"reg", "set-itemproperty", "new-itemproperty", "sp"})


def _names(words: Iterable[str]) -> set[str]:
    return {name for word in words for name in word.split(",") if name}


def _services(words: Sequence[str]) -> set[str]:
    text = f" {' '.join(words)} "
    shown = {name for title, name in _SHOWN.items() if f" {title} " in text}
    return shown | (_names(words) & _PROTECTION)


def _switched(words: Sequence[str]) -> str | None:
    """The setting of Defender that `Set-MpPreference` with these words switches off."""
    for n, word in enumerate(words):
        switch, _, value = word.partition(":")
        if (value or "".join(words[n + 1 : n + 2])) in _ON and len(switch) > _LEAST:
            found = next((s for s in _SETTINGS if s.startswith(switch[1:])), None)
            if switch[0] == "-" and found is not None:
                return found
    return None


def _by_policy(program: str, words: Sequence[str]) -> str | None:
    """The same for a value that is written to the registry."""
    if program == "reg" and words[:1] != ["add"]:
        return None
    for n, word in enumerate(words[:-1]):
        if word in ("/d", "-value") and words[n + 1] in _ON:
            return min(_POLICIES.intersection(words), default=None)
    return None


def _stopped_through_a_pipe(command: str) -> str | None:
    """Get-Service WinDefend | Stop-Service: the service is named in front of the pipe."""
    text = tidy(command)
    if "|" not in text:
        return None
    for line in _STATEMENT.split(text.translate(_NO_BRACES)):
        services: set[str] = set()
        for part in line.split("|"):
            words = _inside(part.replace("(", " ").replace(")", " ").split())
            if words[:1] in (["get-service"], ["gsv"]):
                services = _services(words)
                continue
            halts = "set-service" in words and not _HALTED.isdisjoint(words)
            if services and (halts or not _STOPS.isdisjoint(words)):
                return min(services)
    return None


_STOPS = frozenset({"stop-service", "spsv", "remove-service"})
_HALTED = frozenset({"disabled", "stopped"})


@lru_cache(maxsize=8192)
def stops_protection(command: str) -> str | None:
    """The security service or setting that is switched off. Switching it on is not that."""
    for program, *words in simple_commands(command):
        verb = next((w for w in words if not w.startswith("\\\\")), "")
        services = _services(words)
        off = False
        if program == "sc":
            off = verb in ("stop", "delete") or (verb == "config" and "disabled" in " ".join(words))
        elif program in ("net", "net1"):
            off = verb == "stop"
        elif program in _STOPS:
            off = True
        elif program == "set-service":
            off = not _HALTED.isdisjoint(words)
        elif program == "fltmc":
            off = verb == "unload"
        elif program in ("taskkill", "stop-process", "spps", "kill"):
            services = _names(words) & _PROTECTION_PROGRAMS
            off = program != "taskkill" or "/im" in words
        else:
            setting = None
            if program == "set-mppreference":
                setting = _switched(words)
            elif program in _SETS_REGISTRY:
                setting = _by_policy(program, words)
            if setting is not None:
                return setting
        if off and services:
            return min(services)
    return _stopped_through_a_pipe(command)


# Something is fetched -----------------------------------------------------------------------------
_FETCH = re.compile(
    r"\b(downloadstring|downloadfile|downloaddata|openread|invoke-webrequest|invoke-restmethod|"
    r"iwr|irm|curl|wget|start-bitstransfer|bitsadmin|certutil(?= .{0,200}urlcache))\b"
)
# ... and what was fetched is run. A line that fetches one thing and runs another is ordinary work.
_STATEMENT = re.compile(r"[;\n]|\|\||&&?")
_NO_BRACES = str.maketrans("{}", "  ")
_IN_A_QUERY = re.compile(r"(?<=[^\s&])&(?=[a-z0-9_.%-]{1,60}=)")  # https://host/?a=1&b=2
_RUNS_TEXT = re.compile(r"\b(?:iex|invoke-expression|scriptblock\]?::create|assembly\]?::load)\b")
_SHELL = r"(?:ba|z|da|k)?sh"
_PIPED_INTO = re.compile(
    rf"\s*(?:(?:sudo|nohup|env|exec)(?: -\S+)* )?(?:/\S*/)?"
    rf"(?:(?:{_SHELL}|powershell|pwsh|cmd)\b|(?:python[\d.]*|perl|node|ruby)(?: -)?\s*$)"
)
# `sh -c $(`, `source <(`: with nothing between them, or it is only a value for something else.
_RUNS_OUTPUT = re.compile(rf"(?:^|[\s/(])(?:{_SHELL}|eval|source|\.)(?: -\S+)* ?(?:[$<]\(\s*)")
_KEEPS = re.compile(r"(?:^|[\s(])\$?([a-z_]\w{0,60}) ?=(?!=)")
_SAVES = re.compile(r"-(?:[a-z]*o|outf[a-z]*|dest[a-z]*|-output(?:-document)?)")
_TAKE_A_NAME = frozenset({"certutil", "bitsadmin", "downloadfile", "start-bitstransfer"})
_STARTERS = frozenset({"start-process", "saps", "invoke-item", "ii"}) | {
    "msiexec", "rundll32", "regsvr32", "mshta"
}  # fmt: skip
_INTERPRETERS = _SHELLS | {"python", "python3", "perl", "node", "ruby", "wscript", "cscript"} | {
    "source"
}  # fmt: skip
_OPENED = (  # a document that is opened is shown, not run
    ".html", ".htm", ".pdf", ".txt", ".csv", ".json", ".xml", ".md", ".log", ".png", ".jpg",
    ".gif", ".svg", ".docx", ".xlsx", ".pptx", ".yaml", ".yml", ".zip",
)  # fmt: skip
# Programs that run what an address gives, with no other word about it.
_RUNS_ADDRESS = frozenset({"mshta", "msiexec", "regsvr32", "rundll32", "wscript", "cscript"})
_WITH_ITS_WORDS = re.compile(
    r"(?<![\w-])(?:mshta|msiexec|regsvr32|rundll32|wscript|cscript)(?:\.exe)?(?![\w.-])[^&|]*"
)
_ADDRESS = re.compile(r"(?:https?:/+|\\\\|/i:)([^\s/\\,;|)<>]+)")
_BARE_ADDRESS = re.compile(
    r"\b(?:iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)((?: -\S+)*)"
    r" ([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?=[/\s|;:)]|$)"
)
_ENCODED = re.compile(r"\s[-/](e[a-z]*)[\s:]+([a-z0-9+/=]{8,})", re.I)
_DECODED_AND_RUN = re.compile(r"base64 (-d|--decode|-di)\b.*\|\s*(/\S*/)?(ba|z|da|k)?sh\b")


def _hidden(command: str) -> bool:
    """Whether PowerShell is given its command encoded: base64 of text of two bytes a letter."""
    for switch, text in _ENCODED.findall(_IGNORED.sub("", command[:MAX_COMMAND])):
        if switch.lower() == "ec" or "encodedcommand".startswith(switch.lower()):
            whole = text.rstrip("=")
            try:
                found = base64.b64decode(whole[: len(whole) // 4 * 4])
            except ValueError:
                continue
            if found and 2 * found[1::2].count(0) >= len(found[1::2]):
                return True
    return False


def _number(text: str) -> int | None:
    base = 16 if text.startswith("0x") else 8 if len(text) > 1 and text[0] == "0" else 10
    try:
        return int(text, base) if text.isalnum() and len(text) <= 14 else None
    except ValueError:
        return None


def _numeric(host: str) -> str:
    """203.0.113.9 for 3405803785, 0xcb007109 and 0313.0.0161.011: a computer takes all of them."""
    parts = host.split(".")
    numbers = [n for part in parts if (n := _number(part)) is not None]
    if len(numbers) != len(parts) or len(parts) > 4:
        return host
    *first, last = numbers
    if any(n > 255 for n in first) or last >= 256 ** (4 - len(first)):
        return host
    whole = last + sum(n << (24 - 8 * i) for i, n in enumerate(first))
    return ".".join(str(whole >> shift & 255) for shift in (24, 16, 8, 0))


def _host(address: str) -> str:
    host = address.rsplit("@", 1)[-1]
    if host.startswith("["):  # [2001:db8::1]:8443
        return host[1:].partition("]")[0]
    return _numeric(host.split(":")[0])


def _outside(host: str) -> bool:
    """A name without a dot, or an internal address, is only there in the office network."""
    kind = address_kind(host)
    return "." in host if kind is None else kind == "external"


def _base(word: str) -> str:
    """The name of a program or file without its folder, and without .exe, which may be left out."""
    return word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].removesuffix(".exe")


def _saved(statement: str) -> set[str]:
    """The names of the files that a command puts what it fetched in."""
    words = re.sub(r"[(),]", " ", statement).split()
    found: set[str] = set()
    fetching = [_base(w).rsplit(".", 1)[-1] for w in words]
    named = False
    for n, word in enumerate(words):
        switch, _, value = word.partition("=" if word.startswith("--") else ":")
        if switch.strip(">12") == "" and ">" in switch:
            value = "".join(words[n + 1 : n + 2])
        elif word[0] == ">":
            value = word.lstrip(">")
        elif _SAVES.fullmatch(switch):
            value = value or "".join(words[n + 1 : n + 2])
        elif switch != "--remote-name":
            continue
        else:
            value = next((w for w in words if "://" in w), "")
        named = True
        found.add(_base(value.split("?")[0]))
    if not _TAKE_A_NAME.isdisjoint(fetching):
        found |= {_base(w) for w in words if w[0] not in "-/" and "://" not in w}
    if "wget" in fetching and not named:
        found |= {_base(w.split("?")[0]) for w in words if "://" in w}
    return found - {"", "-"}


def _started(statement: str) -> set[str]:
    """The files that a command runs, as it names them."""
    words = _inside(re.sub(r"[(),]", " ", statement).split())
    if not words:
        return set()
    program, rest = _base(words[0]), words[1:]
    if program in _STARTERS:  # -filepath:a.exe
        given = [w.partition(":")[2] if w[0] in "-/" and ":" in w else w for w in rest]
        return {w for w in given if w and not w.endswith(_OPENED)}
    if program in _INTERPRETERS:
        return {next((w for w in rest if w[0] not in "-<"), "")}
    return set() if words[0].endswith(_OPENED) else {words[0]}


def _path(word: str) -> str:
    return word.replace("\\", "/").removeprefix("./").rstrip("/")


def _unpacked(statement: str, saved: set[str]) -> str | None:
    """The folder that Expand-Archive puts a file in that was fetched; empty for the current one."""
    words = _inside(re.sub(r"[(),]", " ", statement).split())
    if words[:1] != ["expand-archive"]:
        return None
    given: dict[str, str] = {}
    name = ""
    for word in words[1:]:
        if word[0] == "-":
            switch, _, value = word.partition(":")
            name = "to" if switch.startswith("-d") else "from" if switch[1:2] in "pl" else ""
            if not value:
                continue
            word = value
        given.setdefault(name or ("to" if "from" in given else "from"), word)
        name = ""
    archive = _base(given.get("from", ""))
    if archive not in saved:
        return None
    return _path(given.get("to", archive.removesuffix(".zip"))).removeprefix(".")


def _is_in(folder: str, word: str) -> bool:
    if not folder:  # PowerShell runs nothing from the current folder without .\\ in front
        return word.startswith((".\\", "./"))
    return _path(word).startswith(f"{folder}/")


def _use_of(name: str, statement: str) -> re.Match[str] | None:
    return re.search(rf"\$\{{?{name}\b", statement)


def _runs_kept(statement: str, name: str, after: str) -> bool:
    """Whether it runs the text in that variable."""
    used = _use_of(name, statement)
    if used is None:
        return False
    before = statement[: used.start()]
    return bool(
        _RUNS_TEXT.search(before)
        or (not before.strip(" (") and after.endswith("&"))
        or re.search(rf"(?:^|[\s/])(?:{_SHELL}|eval)(?: -\S+)*(?: ?<<<)? ?$", before)
        or any(_PIPED_INTO.match(p) or _RUNS_TEXT.search(p)
               for p in statement[used.end() :].split("|")[1:])
    )  # fmt: skip


MAX_KEPT = 8  # variables and folders with something fetched that are followed in one command


def _runs_what_it_fetches(text: str) -> bool:
    """`text` is plain. What is run must be what was fetched: through a pipe, as the argument of
    what runs it, from a variable, or from the file it was saved in."""
    text = _IN_A_QUERY.sub("", text)
    flat = text.replace("${", "$").translate(_NO_BRACES)
    kept: set[str] = set()
    ends = [m[0] for m in _STATEMENT.finditer(flat)]
    for n, statement in enumerate(_STATEMENT.split(flat)):
        after = ends[n - 1] if n else ""
        if any(_runs_kept(statement, name, after) for name in kept):
            return True
        fetched = False
        for part in statement.split("|"):
            if fetched and (_RUNS_TEXT.search(part) or _PIPED_INTO.match(part)):
                return True
            fetches = [m.start() for m in _FETCH.finditer(part)]
            if not fetches:
                continue
            fetched = True
            runs = _RUNS_TEXT.search(part)
            if runs is not None and runs.start() < fetches[-1]:
                return True
            if any(_FETCH.match(part, m.end()) for m in _RUNS_OUTPUT.finditer(part)):
                return True
        if len(kept) < MAX_KEPT:  # what holds it, or a part of what holds it: $t=$r.content
            uses = [_FETCH.search(statement) if fetched else None]
            uses += [_use_of(name, statement) for name in kept]
            for used in uses:
                if used is not None:
                    names = [m[1] for m in _KEEPS.finditer(statement, 0, used.start())]
                    kept.update(names[-1:])
    saved: set[str] = set()
    folders: set[str] = set()
    for statement in _STATEMENT.split(text.replace("{", ";").replace("}", ";")):
        if saved:
            started = _started(statement)
            if not saved.isdisjoint(map(_base, started)):
                return True
            if any(_is_in(folder, word) for folder in folders for word in started):
                return True
            if len(folders) < MAX_KEPT and (to := _unpacked(statement, saved)) is not None:
                folders.add(to)
        if _FETCH.search(statement):
            saved |= _saved(statement)
    return False


def _given_an_address(command: str) -> bool:
    """mshta https://...: a program that runs what an address gives, and one from outside."""
    if _RUNS_ADDRESS.isdisjoint(words[0] for words in simple_commands(command)):
        return False
    text = _plain(command)
    return any(any(map(_outside, _addresses(found[0]))) for found in _WITH_ITS_WORDS.finditer(text))


@lru_cache(maxsize=8192)
def runs_unseen(command: str) -> str | None:
    """`encoded` for a command that hides what it does, `download` for one that fetches something
    from outside and runs that. None for one that only fetches, that runs something else, or that
    fetches only from the office network."""
    if _hidden(command):
        return "encoded"
    text = _plain(command.replace("\n", ";"))
    if _DECODED_AND_RUN.search(text) or "frombase64string" in text:
        return "encoded"
    hosts = _addresses(text)
    if hosts and not any(map(_outside, hosts)):
        return None
    found = _runs_what_it_fetches(text) if _FETCH.search(text) else False
    return "download" if found or _given_an_address(command) else None


def _addresses(text: str) -> list[str]:
    found = [_host(a) for a in _ADDRESS.findall(text)]
    found += [_host(a) for _, a in _BARE_ADDRESS.findall(text)]
    return [host for host in dict.fromkeys(found) if host]


@lru_cache(maxsize=8192)
def outside_hosts(command: str) -> tuple[str, ...]:
    """The hosts outside the office network that the command names."""
    return tuple(host for host in _addresses(_plain(command)) if _outside(host))


# A program or a script ------------------------------------------------------------------------
_SCRIPT_ENDINGS = {
    "powershell": "ps1", "pwsh": "ps1", "wscript": "vbs|vbe|js|jse|wsf",
    "cscript": "vbs|vbe|js|jse|wsf", "mshta": "hta", "cmd": "bat|cmd", "msiexec": "msi|msix",
    "bash": "sh", "sh": "sh", "zsh": "sh",
}  # fmt: skip


@lru_cache(maxsize=8192)
def runs_file(image: str | None, command: str | None) -> str | None:
    """The file that is run, with its path and in lower case: the script for a program that runs
    scripts, otherwise the program. A script that is only named, to be read or copied, is not it."""
    program = file_name(image).removesuffix(".exe") if image else ""
    endings = _SCRIPT_ENDINGS.get(program)
    if endings is None or not command:
        return image.lower() if image else None
    text = _BLANKS.sub(" ", command[:MAX_COMMAND]).lower()
    path = rf"""(?:"([^"]+\.(?:{endings}))"|'([^']+\.(?:{endings}))'|([^\s"']+\.(?:{endings})))"""
    before = r"(?:-f(?:i|il|ile)? |-c(?:ommand)? \"?|& ?|\. )" if endings == "ps1" else r"[ ]\"?"
    found = re.search(before + path + r"(?=$|[\s\"',;)])", text)
    if found is None:
        return image.lower() if image else None
    return next(part for part in found.groups() if part)


_AT_THE_TOP = r"""(?:"([d-z]:\\[^\\/"]+)"|([d-z]:\\[^\\/"\s,]+))(?=["\s,]|$)"""
_FIRST_WORD = re.compile(r"""^\s*(?:"[^"]*"|\S+)\s+(?:[/-]\S+\s+)*""" + _AT_THE_TOP)
# Programs of Windows that run a file for somebody, and where that file stands in their command.
_RUN_FOR = {
    "cmd": re.compile(
        r"""\s/[ck]\s*"?\s*(?:(?:start|call)\s+(?:""\s+)?(?:/\S+\s+)*)?""" + _AT_THE_TOP
    ),
    "msiexec": re.compile(r"""\s[/-](?:i|p|a|package|update)\s*""" + _AT_THE_TOP),
    "powershell": re.compile(r"""(?:\s-(?:f|c)[a-z]*\s+"?|&\s*|\.\s+)""" + _AT_THE_TOP),
    "rundll32": _FIRST_WORD, "regsvr32": _FIRST_WORD, "mshta": _FIRST_WORD,
    "wscript": _FIRST_WORD, "cscript": _FIRST_WORD,
}  # fmt: skip
_RUN_FOR["pwsh"] = _RUN_FOR["powershell"]


@lru_cache(maxsize=8192)
def drive_top(image: str | None, command: str | None = None) -> str | None:
    """The program, script or package that is run, when it is not in a folder and not on the
    system's own drive."""
    found = re.fullmatch(r"[d-z]:\\[^\\/]+", image or "", re.IGNORECASE)
    if found:
        return found[0].lower()
    where = _RUN_FOR.get(file_name(image).removesuffix(".exe")) if image else None
    if where is None or not command:
        return None
    ran = where.search(_BLANKS.sub(" ", command[:MAX_COMMAND]).lower())
    return next(part for part in ran.groups() if part) if ran else None
