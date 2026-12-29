"""When a palace was last scanned and what that found, for a line of ``mempalace status``.

The record is a file of the config folder and not of the palace, which the scan does not write to.
It holds numbers, and the rules as a fingerprint: a rule or a setting that changed since can hide
more than the scan counted.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict

from .. import paths, redact, redact_gates
from ..config import MempalaceConfig
from ..fsio import atomic_write_json
from ..timeutil import localize, parse_iso, utc_now_iso
from ..version import __version__

FILENAME = "privacy_scans.json"


def _rules() -> str:
    """A name for the rules and the settings that decide what is hidden."""
    found = hashlib.sha256(__version__.encode())
    for module in (redact, redact_gates):
        try:
            found.update(Path(module.__file__).read_bytes())
        except (OSError, TypeError):
            pass  # no source beside the package: its version has to do
    settings = MempalaceConfig()._file_config
    secret = {key: settings[key] for key in sorted(settings) if str(key).startswith("secret_")}
    found.update(json.dumps(secret, sort_keys=True, default=str).encode())
    return found.hexdigest()[:8]


def _read() -> Dict[str, Any]:
    try:
        records = json.loads((paths.config_dir() / FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return records if isinstance(records, dict) else {}


def save(palace: str, report: Dict[str, Any]) -> None:
    """Record the scan that gave ``report``. The config folder is not made for it: the hooks take
    a folder that is there for an install that is in use. Raises ``OSError``."""
    folder = paths.config_dir()
    if not folder.is_dir():
        return
    record = {
        "at": utc_now_iso(),
        "rules": _rules(),
        "rows": sum(row["rows"] for row in report["stores"]),
        "found": sum(row["with"] for row in report["stores"]) + report["cut"]["alone"],
        "incomplete": report["incomplete"],
    }
    atomic_write_json(folder / FILENAME, {**_read(), paths.palace_key(palace): record})


def line(palace: str) -> str:
    """The line of ``mempalace status``."""
    record = _read().get(paths.palace_key(palace))
    try:
        day = localize(parse_iso(record["at"])).astimezone().date().isoformat()
        rows, found = int(record["rows"]), int(record["found"])
        text = (
            f"Last privacy scan: {day}, rules {record['rules']}: {found:,} of {rows:,} rows "
            "held something that a write would hide"
        )
    except (KeyError, TypeError, ValueError):
        return (
            "Privacy scan: never run on this palace. `mempalace privacy scan` counts the secrets "
            "that were stored before redaction"
        )
    if record.get("incomplete"):
        text += "; it was not complete"
    if record["rules"] != _rules():
        text += "; the rules changed since, so scan again"
    return text
