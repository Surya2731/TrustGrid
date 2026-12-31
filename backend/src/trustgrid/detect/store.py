"""Where the rules come from, and picking up edits without a restart (TEL-05).

Rules are YAML files in two folders: the ones that ship with the product (read-only) and an
optional folder of your own. A file of your own with the same rule id replaces the built-in one.
Every call checks the files' modification times and sizes (a stat of a few dozen files) and
re-reads only what changed, so an edited rule is live on the next request.

A file that stops being valid after an edit does not take its rule down: the last good version
stays in force and the problem is reported with its line number, until the file is fixed.
"""

import threading
from dataclasses import dataclass
from pathlib import Path

from trustgrid.detect.loader import MAX_RULE_BYTES, AnyRule, LoadedRule, RuleError, load_rule_text

MAX_FILES = 500
_SUFFIXES = {".yaml", ".yml"}


@dataclass(frozen=True)
class RuleEntry:
    rule: AnyRule
    text: str
    version: str
    source: str  # "builtin" or "custom"
    file: str  # the file name


@dataclass(frozen=True)
class FileProblem:
    file: str
    source: str
    errors: tuple[RuleError, ...]
    still_using_previous: bool  # the last good version of this file is still in force


@dataclass
class _Seen:
    stamp: tuple[int, int]
    loaded: LoadedRule | None
    errors: tuple[RuleError, ...]


class RuleStore:
    def __init__(self, builtin_dir: Path, custom_dir: Path | None = None) -> None:
        self._dirs = [("builtin", builtin_dir)] + ([("custom", custom_dir)] if custom_dir else [])
        self._lock = threading.Lock()
        self._seen: dict[Path, _Seen] = {}
        self._entries: list[RuleEntry] = []
        self._problems: list[FileProblem] = []
        self._fingerprint: tuple[object, ...] | None = None

    def _files(self) -> list[tuple[str, Path, tuple[int, int]]]:
        found: list[tuple[str, Path, tuple[int, int]]] = []
        for source, folder in self._dirs:
            try:
                names = sorted(folder.iterdir())
            except OSError:
                continue
            for path in names:
                if path.suffix.lower() not in _SUFFIXES or path.is_symlink():
                    continue
                try:
                    info = path.stat()
                except OSError:
                    continue
                if path.is_file():
                    found.append((source, path, (info.st_mtime_ns, info.st_size)))
        return found[:MAX_FILES]

    def current(self) -> tuple[list[RuleEntry], list[FileProblem]]:
        """The rules in force and the files with problems. Re-reads only what changed."""
        with self._lock:
            files = self._files()
            fingerprint = tuple((s, p, st) for s, p, st in files)
            if fingerprint != self._fingerprint:
                self._refresh(files)
                self._fingerprint = fingerprint
            return list(self._entries), list(self._problems)

    def reload(self) -> tuple[list[RuleEntry], list[FileProblem]]:
        """Read every file again, whether or not it looks changed."""
        with self._lock:
            self._seen.clear()
            files = self._files()
            self._refresh(files)
            self._fingerprint = tuple((s, p, st) for s, p, st in files)
            return list(self._entries), list(self._problems)

    def _refresh(self, files: list[tuple[str, Path, tuple[int, int]]]) -> None:
        present = {path for _, path, _ in files}
        for gone in [p for p in self._seen if p not in present]:
            del self._seen[gone]
        for _, path, stamp in files:
            seen = self._seen.get(path)
            if seen is not None and seen.stamp == stamp:
                continue
            loaded, errors = self._read(path, stamp)
            previous = seen.loaded if seen is not None else None
            self._seen[path] = _Seen(stamp, loaded if loaded else previous, errors)
        entries: dict[str, RuleEntry] = {}
        problems: list[FileProblem] = []
        for source, path, _ in files:
            seen = self._seen[path]
            if seen.errors:
                problems.append(
                    FileProblem(path.name, source, seen.errors, seen.loaded is not None)
                )
            if seen.loaded is None:
                continue
            rule = seen.loaded.rule
            if rule.id in entries and entries[rule.id].source == source:
                problems.append(
                    FileProblem(
                        path.name,
                        source,
                        (RuleError(1, "id", f"another file already defines the rule {rule.id}"),),
                        False,
                    )
                )
                continue
            entries[rule.id] = RuleEntry(
                rule, seen.loaded.text, seen.loaded.version, source, path.name
            )
        self._entries = sorted(entries.values(), key=lambda e: e.rule.id)
        self._problems = problems

    @staticmethod
    def _read(
        path: Path, stamp: tuple[int, int]
    ) -> tuple[LoadedRule | None, tuple[RuleError, ...]]:
        if stamp[1] > MAX_RULE_BYTES:
            return None, (RuleError(0, "", f"a rule file is at most {MAX_RULE_BYTES} bytes"),)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None, (RuleError(0, "", "the file cannot be read as UTF-8 text"),)
        result = load_rule_text(text)
        return result.loaded, tuple(result.errors)
