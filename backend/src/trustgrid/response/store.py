"""Where the playbooks come from, and picking up edits without a restart (RSP-01).

YAML files in two folders: those that ship with the product, and one of your own. A file of your
own with the id of a built-in one takes its place. Every call looks at the files' times and sizes
and reads again only what changed, so nothing is parsed twice.

Unlike a detection rule, a playbook whose file is broken does not go on in its last good version:
it cannot run until the file is fixed. And a broken file of your own that takes the place of a
built-in playbook keeps that place, because you had a reason not to want the built-in one. When it
cannot even be read which playbook a file of yours is, it could be the place of any: then no
built-in playbook starts by itself until that is cleared up.
"""

import threading
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Literal

from trustgrid.core.config import Settings
from trustgrid.response.playbook import MAX_BYTES, Loaded, Playbook, load

MAX_FILES = 50  # of your own: a hostile one takes most of a second to read
_SUFFIXES = {".yaml", ".yml"}
BUILT_IN = Path(__file__).resolve().parent / "playbooks"
Source = Literal["built_in", "yours"]
Stamp = tuple[int, int, int]


@dataclass(frozen=True)
class Entry:
    id: str  # of a broken file that names none: its file name
    source: Source
    file: str
    version: str
    playbook: Playbook | None
    problem: str | None
    unknown: bool = False  # which playbook it is cannot be read


_HELD_BACK = "Until this is cleared up, no built-in playbook starts by itself"


@dataclass(frozen=True)
class _File:
    source: Source
    path: Path
    stamp: Stamp
    problem: str | None = None  # why it is not even opened


class PlaybookStore:
    def __init__(self, yours: Path | None = None, built_in: Path = BUILT_IN) -> None:
        self._folders: list[tuple[Source, Path]] = [("built_in", built_in)]
        if yours is not None:
            self._folders.append(("yours", yours))
        self._lock = threading.Lock()  # held while files are read
        self._read: dict[Path, tuple[Stamp, Loaded]] = {}
        self._seen: tuple[object, ...] | None = None
        self._entries: tuple[Entry, ...] = ()
        self._watchers = 0

    @classmethod
    def of(cls, settings: Settings) -> "PlaybookStore":
        """The one for these folders; asking again gives the same one, with what it has read."""
        return _store(settings.playbooks_dir or settings.data_dir / "playbooks")

    def _files(self) -> list[_File]:
        found: list[_File] = []
        for source, folder in self._folders:
            none = (0, 0, 0)
            try:
                paths = sorted(folder.iterdir())
            except FileNotFoundError:
                continue  # your own folder need not exist
            except OSError:
                found.append(_File(source, folder, none, "this folder cannot be read"))
                continue
            paths = [p for p in paths if p.suffix.lower() in _SUFFIXES]
            for path in paths[:MAX_FILES]:
                try:
                    if path.is_symlink():
                        why = "a link is not followed: put the file itself here"
                        found.append(_File(source, path, none, why))
                    elif path.is_file():
                        info = path.stat()
                        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
                        found.append(_File(source, path, stamp))
                    else:
                        found.append(_File(source, path, none, "this is not a file"))
                except OSError:
                    found.append(_File(source, path, none, "the file cannot be read"))
            if (more := len(paths) - MAX_FILES) > 0:
                why = f"{more} more files were not read: at most {MAX_FILES} are"
                found.append(_File(source, folder, none, why))
        return found

    def entries(self) -> list[Entry]:
        """As the files are now."""
        with self._lock:
            files = self._files()
            if (seen := tuple(files)) != self._seen:
                self._refresh(files)
                self._seen = seen
            return list(self._entries)

    def get(self, playbook_id: str) -> Entry | None:
        return next((e for e in self.entries() if e.id == playbook_id), None)

    # For detection, which holds the database's only lock and may not wait for files to be read --
    def watch(self, on: bool) -> None:
        """Somebody calls `look` all the time, so that `automatic` need not read anything."""
        if on:
            self.entries()
        self._watchers += 1 if on else -1

    def look(self) -> None:
        """Read what changed, unless somebody is at it."""
        if self._lock.acquire(blocking=False):
            self._lock.release()
            self.entries()

    def automatic(self) -> list[Entry]:
        """The playbooks that start by themselves; as of the last look when somebody is looking."""
        entries = list(self._entries) if self._watchers > 0 else self.entries()
        unknown = any(e.unknown for e in entries)
        return [
            e
            for e in entries
            if e.playbook is not None
            and e.playbook.mode == "auto"
            and not (unknown and e.source == "built_in")
        ]

    def _refresh(self, files: Iterable[_File]) -> None:
        read: dict[Path, tuple[Stamp, Loaded]] = {}
        entries: dict[str, Entry] = {}
        for file in files:
            before = self._read.get(file.path)
            if file.problem is not None:
                loaded = Loaded(None, "", problem=file.problem)
            elif before is not None and before[0] == file.stamp:
                loaded = before[1]
            else:
                loaded = _load(file.path, file.stamp)
            if loaded.id is None and before is not None:  # it is still that playbook's file
                loaded = replace(loaded, id=before[1].id)
            read[file.path] = (file.stamp, loaded)
            entry = _entry(file, loaded)
            held = entries.get(entry.id)
            if held is not None and held.source == file.source:
                entry = replace(
                    entry,
                    id=file.path.name[:40],
                    playbook=None,
                    problem=f"{held.file} already defines the playbook {held.id}",
                )
            entries[entry.id] = entry
        self._read = read
        self._entries = tuple(entries[i] for i in sorted(entries))


def _entry(file: _File, loaded: Loaded) -> Entry:
    unknown = loaded.id is None and file.source == "yours"
    problem = loaded.problem
    if unknown:
        problem = f"{problem}. {_HELD_BACK}"[:500]
    # A file that names no playbook is listed by its file name, which is never an id.
    name = (loaded.id or (file.path.name if unknown else file.path.stem))[:40]
    return Entry(
        name, file.source, file.path.name, loaded.version, loaded.playbook, problem, unknown
    )


def _load(path: Path, stamp: Stamp) -> Loaded:
    if stamp[1] > MAX_BYTES:
        return Loaded(None, "", problem=f"a playbook file is at most {MAX_BYTES} bytes")
    try:
        with path.open("rb") as file:  # it may have grown since we looked
            text = file.read(MAX_BYTES + 1).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return Loaded(None, "", problem="the file cannot be read as UTF-8 text")
    return load(text)


@lru_cache(maxsize=16)
def _store(yours: Path) -> PlaybookStore:
    return PlaybookStore(yours)
