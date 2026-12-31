"""What to do next, from the rules that fired (RSP-09). Pure code.

One piece of advice can answer several rules, and it always names the ones it answers. A rule that
somebody added has no advice here, and the report says so instead of inventing some. A test holds
this list to the built-in rules.
"""

from collections.abc import Iterable
from typing import Protocol

from trustgrid.incidents.exfil import EXFILTRATION

_TAKEN = (
    "Find out which files and records were taken and whose data is in them, and ask your legal and "
    "privacy people today whether anybody must be told. Deadlines may already be running."
)
# In the order they are worth doing: stop it, find out what was done, then keep it from happening.
_ADVICE: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Take the affected devices off the network but leave them switched on, so that their memory "
     "can be examined. Restore only after the way in is closed.",
     ("DR-014B", "DR-031", "DR-031B", "DR-031C")),
    ("Ask each person, on a number you already have, which sign-ins were theirs. End all sessions "
     "and set a new password for every account that somebody else used.",
     ("DR-001", "DR-002", "DR-003", "DR-003B", "DR-006", "DR-007", "DR-008")),
    ("Revoke the app's access and its tokens, and look at what it read with them.",
     ("DR-004",)),
    ("Revoke the integration's tokens, ask the vendor whether it was broken into, and issue new "
     "ones with only the access it needs.",
     ("DR-005", "DR-005B", "DR-030")),
    ("Disable the new administrator account until somebody shows an approved change for it.",
     ("DR-010", "DR-010B")),
    ("Take back the rights that were given, and look at what was done with them in the meantime.",
     ("DR-009", "DR-010", "DR-010B", "DR-026B")),
    ("Replace the keys and secrets of the machine account, and do not let it sign in the way a "
     "person does.",
     ("DR-011", "DR-026")),
    ("Replace this key now, and set a limit on how old a privileged key may get.",
     ("DR-012",)),
    ("Block the addresses the attempts came from, and look for a sign-in that worked after them.",
     ("DR-007", "DR-007B")),
    ("Take the device off the network and set it up again. Change every password and end every "
     "session that was used on it.",
     ("DR-021", "DR-022", "DR-022B")),
    ("Find out who installed the remote-access tool and what it was used for. Remove it, or put it "
     "on the list of approved tools.",
     ("DR-018",)),
    ("Look at every device that was reached, the first one first, and do not let administrators "
     "sign in from one workstation to another.",
     ("DR-028",)),
    ("Block the outside address, and look for software on the hypervisor that does not belong "
     "there.",
     ("DR-020",)),
    ("Go through every change made on the hypervisor since then, and allow its management only "
     "from a few known machines with a strong sign-in.",
     ("DR-016B", "DR-019", "DR-020")),
    ("Remove the package, build again on a clean machine, and replace every secret the build could "
     "read.",
     ("DR-023", "DR-024")),
    (_TAKEN, ("DR-013B", "DR-014", "DR-029")),
    ("Ask the owner whether the data was meant to be read. If not, treat it as taken.",
     ("DR-005", "DR-013")),
    ("Keep the note as evidence. Do not answer it before management, your lawyers and your insurer "
     "have decided how, and think about telling the police.",
     ("DR-014B",)),
    ("Read the script that diskshadow was given, and find out whether it deletes shadow copies. If "
     "it is your own backup job, put its account or machine on the list of maintenance windows.",
     ("DR-015B",)),
    ("Check that there is still a backup nobody can change and that it can be restored. Keep "
     "backups out of reach of everyday administrator accounts.",
     ("DR-015", "DR-015B", "DR-031", "DR-031B", "DR-031C")),
    ("Switch logging and detection back on, and look for other traces of the time in between: "
     "what is missing from the logs may still have happened.",
     ("DR-016", "DR-017")),
    ("Ask the person what the prompts were for, and replace every password or key that was typed "
     "into the assistant or came out of it.",
     ("DR-025",)),
    ("Check who these people are again, with their documents and on a live video call, before they "
     "get or keep access.",
     ("DR-027", "DR-027B", "DR-027C", "DR-027D")),
    ("Use sign-in that cannot be phished, such as security keys or passkeys, and switch off "
     "prompts that can be approved with one tap.",
     ("DR-001", "DR-002", "DR-003", "DR-003B", "DR-006", "DR-008")),
    ("Let the help desk reset a password or MFA only after it called back on a number on file.",
     ("DR-006",)),
    ("Let only administrators approve apps that ask for wide access.",
     ("DR-004",)),
    ("Switch off integrations that nobody uses, and give every other one an owner.",
     ("DR-030",)),
    ("Send logs to a place where the administrators of the system cannot delete them.",
     ("DR-016", "DR-017")),
    ("Block the site it came from, and tell people that no real page asks them to paste a command "
     "or to switch off a warning.",
     ("DR-021", "DR-022", "DR-022B")),
    ("Allow only the package registries you chose, pin versions, and switch off install scripts "
     "where you can.",
     ("DR-023", "DR-024")),
    ("Set a limit on what one account can spend on AI services, and an alert on it.",
     ("DR-026", "DR-026B")),
    ("Data left faster than people can react. Decide now who may approve containment at any hour, "
     "and practise it.",
     ("DR-029",)),
)  # fmt: skip
KNOWN = frozenset(rule for _, rules in _ADVICE for rule in rules)


class Fired(Protocol):
    @property
    def rule_id(self) -> str: ...
    @property
    def rule_name(self) -> str: ...
    @property
    def tactic(self) -> str | None: ...


def advice_for(alerts: Iterable[Fired]) -> list[tuple[str, list[str]]]:
    """(what to do, the rules it answers), each said once."""
    names: dict[str, str] = {}
    theft: set[str] = set()
    for a in alerts:
        names.setdefault(a.rule_id, f"{a.rule_id} {a.rule_name}")
        if a.tactic == EXFILTRATION:
            theft.add(a.rule_id)
    found = []
    for text, rules in _ADVICE:
        wanted = {*rules, *theft} if text == _TAKEN else set(rules)
        if because := [name for rule, name in names.items() if rule in wanted]:
            found.append((text, because))
    for rule, name in names.items():
        if rule not in KNOWN:
            found.append(
                ("Look at what this rule found and decide whether it was expected. TRUSTGRID has "
                 "no advice of its own for it.", [name])
            )  # fmt: skip
    return found
