"""Read a manifest, a lockfile or an SBOM (TRM-07).

Everything here works on the bytes it is given and nothing else: no network, no file access, and
nothing is ever installed or run. A file that cannot be used raises InvalidFileError with a reason
a person can act on; a line that cannot be used is left out and listed as a problem.
"""

from collections.abc import Callable
from typing import Any

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest, ManifestKind
from trustgrid.supply.parsers.common import decode, load_object
from trustgrid.supply.parsers.cyclonedx import parse_cyclonedx
from trustgrid.supply.parsers.npm import parse_package_json, parse_package_lock
from trustgrid.supply.parsers.requirements import parse_requirements

_JSON: dict[ManifestKind, Callable[[dict[str, Any]], Manifest]] = {
    "package_lock": parse_package_lock,
    "package_json": parse_package_json,
    "cyclonedx": parse_cyclonedx,
}
_KNOWN = "requirements.txt, package-lock.json, package.json or a CycloneDX SBOM in JSON"
_OTHERS = ("yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "pipfile", "pyproject.toml")


def _json_kind(document: dict[str, Any], filename: str) -> ManifestKind:
    if str(document.get("bomFormat", "")).lower() == "cyclonedx":
        return "cyclonedx"
    if "lockfileVersion" in document:
        return "package_lock"
    if "spdxVersion" in document or "SPDXID" in document:
        raise InvalidFileError(
            "unsupported_kind", "This is an SPDX SBOM, which is not supported. Send CycloneDX JSON"
        )
    names = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    if filename.lower() == "package.json" or any(name in document for name in names):
        return "package_json"
    raise InvalidFileError("unknown_kind", f"This JSON is not a dependency list. Send {_KNOWN}")


def parse_manifest(data: bytes, filename: str, kind: ManifestKind | None = None) -> Manifest:
    """Read one file. Without `kind` it is worked out from the content, then from the name."""
    text = decode(data)
    if not text.strip():
        raise InvalidFileError("empty", "The file is empty")
    if kind is None:
        lowered = filename.lower()
        if lowered.startswith(_OTHERS):
            raise InvalidFileError(
                "unsupported_kind", f"{filename} is not supported. Send {_KNOWN}"
            )
        if text.lstrip().startswith(("{", "[")) or lowered.endswith(".json"):
            document = load_object(text)
            return _filled(_JSON[_json_kind(document, filename)](document))
        if not (lowered.endswith((".txt", ".in")) or "requirements" in lowered):
            raise InvalidFileError(
                "unknown_kind", f"Cannot tell what kind of file {filename} is. Send {_KNOWN}"
            )
        kind = "requirements"
    if kind == "requirements":
        return _filled(parse_requirements(text))
    return _filled(_JSON[kind](load_object(text)))


def _filled(manifest: Manifest) -> Manifest:
    """A wrong file must not wipe a good list: refuse one with nothing usable in it. A valid
    package.json or SBOM that really lists nothing is fine."""
    if (
        manifest.packages
        or manifest.own
        or (manifest.kind != "requirements" and not manifest.problems)
    ):
        return manifest
    first = manifest.problems[0] if manifest.problems else None
    where = f" (line {first.line})" if first and first.line else ""
    why = f". The first problem{where}: {first.message}" if first else ""
    raise InvalidFileError(
        "no_packages",
        f"No package could be read from this file{why}",
        problems=[{"line": p.line, "message": p.message} for p in manifest.problems[:20]],
    )
