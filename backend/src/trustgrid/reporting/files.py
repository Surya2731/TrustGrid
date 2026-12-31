"""Files to keep: where they are while they are sent, and the headers every one of them has."""

import re
import unicodedata
from collections.abc import Iterator
from tempfile import SpooledTemporaryFile
from typing import IO, cast

# Bytes; a longer file is on the disk instead, until it is sent. Kept small, because any number of
# files can be on their way to clients that read slowly.
IN_MEMORY = 1024 * 1024
_PIECE = 64 * 1024


def new_file() -> IO[bytes]:
    """Without a name on the disk, so it is gone as soon as it is closed, whatever happens."""
    return cast(IO[bytes], SpooledTemporaryFile(max_size=IN_MEMORY))


def file_of(content: bytes) -> IO[bytes]:
    file = new_file()
    try:
        file.write(content)
        file.seek(0)
    except BaseException:  # a full disk
        file.close()
        raise
    return file


def pieces(file: IO[bytes]) -> Iterator[bytes]:
    try:
        while piece := file.read(_PIECE):
            yield piece
    finally:
        file.close()


def as_download(filename: str) -> dict[str, str]:
    """`filename` has only letters, digits, dots and dashes; see `in_a_filename` for a name."""
    return {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",  # it can hold names
    }


def in_a_filename(name: str) -> str:
    """What of a name is safe in a header and on any disk: letters a to z, digits and dashes."""
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain)[:60].strip("-")
