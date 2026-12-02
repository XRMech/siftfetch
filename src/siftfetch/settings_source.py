"""Which settings source SiftFetch reads: its own policy folder, or the product's.

Two-source settings, version 1. A module reads exactly one source at a time.
When SiftFetch is installed together with the product, the product's manifest
at ``<home>/.agent-security-suite/manifest.json`` lists it. No environment
variable moves that file: a launch environment must not be able to switch the
mode. This version cannot read a product settings section yet, so a manifest
that lists SiftFetch, or that cannot be read, puts SiftFetch in ``blocked``
mode. Blocked never falls back to the policy folder: that would ignore the
owner's product settings. The policy engine turns it into a ``PolicyError``,
which refuses checked web access like a malformed policy does.

The manifest is untrusted input. It is read only when present, capped at
1 MiB before parsing, refused when it or its folder is a link or junction, and
type-checked strictly. Nothing read from it is ever returned or echoed: callers
get fixed mode and reason words only.

Stdlib only; the policy engine calls ``mode()`` on every settings load, so the
absent case costs one ``lstat``.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

MODULE_NAME = "siftfetch"
SUPPORTED_SCHEMA = 1
MAX_MANIFEST_BYTES = 1024 * 1024

UNREADABLE = "suite-manifest-unreadable"
UNSUPPORTED = "suite-settings-unsupported"

# Fixed words only: the manifest's path is shown in its ~ form so no user name
# appears, and nothing from inside the file is ever included.
MESSAGES = {
    UNSUPPORTED: ("product settings: the product manifest lists SiftFetch, and this SiftFetch "
                  "version can't read product settings; update SiftFetch (suite-settings-unsupported)"),
    UNREADABLE: ("product settings: the product manifest ~/.agent-security-suite/manifest.json "
                 "can't be read; fix the manifest file (suite-manifest-unreadable)"),
}


_last: tuple | None = None  # (stat signature, reason) of the last manifest read


class _Unreadable(Exception):
    """The manifest exists but cannot be trusted or parsed."""


def _home() -> Path:
    return Path.home()


def manifest_path() -> Path:
    """The product manifest for this account. Never moved by an environment variable."""
    return _home() / ".agent-security-suite" / "manifest.json"


def mode() -> dict:
    """``{"mode": standalone|suite|blocked, "reason": code or None, "manifest": absent|present}``.

    ``manifest`` is ``absent`` only when absence was confirmed. This version
    never reports ``suite``: it cannot read its section, so a manifest listing
    it is ``blocked`` with ``suite-settings-unsupported``. Never raises.
    """
    global _last
    try:
        path = manifest_path()
        try:
            checked = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return {"mode": "standalone", "reason": None, "manifest": "absent"}
        from siftfetch import saving
        if saving.is_link(path) or saving.is_link(path.parent) or not stat.S_ISREG(checked.st_mode):
            raise _Unreadable
        # Opening a file costs far more than a stat on Windows, and the policy
        # engine asks several times per request: reuse the verdict while the
        # file's identity, size and mtime are unchanged, as the policy cache does.
        signature = (os.fspath(path), checked.st_dev, checked.st_ino, checked.st_size,
                     checked.st_mtime_ns, checked.st_ctime_ns)
        cached = _last
        if cached is not None and cached[0] == signature:
            reason = cached[1]
        else:
            reason = _classify(_load(path, checked))
            _last = (signature, reason)
    except Exception:
        reason = UNREADABLE
    if reason is None:
        return {"mode": "standalone", "reason": None, "manifest": "present"}
    return {"mode": "blocked", "reason": reason, "manifest": "present"}


def _load(path: Path, checked: os.stat_result) -> object:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        # The file opened must be the one checked: a swap between lstat and
        # open (to a link target, say) is refused.
        if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino) \
                or not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_MANIFEST_BYTES:
            raise _Unreadable
        raw = bytearray()
        # Read at most one byte past the cap whatever the size said: a file
        # that grew after fstat is still refused without being read to the end.
        while len(raw) <= MAX_MANIFEST_BYTES:
            chunk = os.read(fd, MAX_MANIFEST_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise _Unreadable
    return json.loads(bytes(raw).decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_constant)


def _unique(pairs: list) -> dict:
    # A repeated key could be read either way by two parsers; refuse it.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _Unreadable
    return result


def _constant(name: str) -> object:
    raise _Unreadable


def _classify(data: object) -> str | None:
    """None for standalone, else the blocked reason."""
    if not isinstance(data, dict):
        return UNREADABLE
    schema = data.get("schema")
    if type(schema) is not int or schema < 1:
        return UNREADABLE
    if schema > SUPPORTED_SCHEMA:
        # A newer layout may list SiftFetch in a way this version can't see.
        return UNSUPPORTED
    modules = data.get("modules")
    if not isinstance(modules, dict) or not all(isinstance(entry, dict) for entry in modules.values()):
        return UNREADABLE
    if any(not isinstance(data.get(key, {}), dict) for key in ("settings", "sources")):
        return UNREADABLE
    if any(name.casefold() == MODULE_NAME for name in modules):
        return UNSUPPORTED
    return None
