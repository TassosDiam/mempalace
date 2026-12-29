"""Project config file resolution, shared by the miner and ``mempalace init``.

Kept free of heavy imports: ``room_detector_local`` uses it at import time,
and the miner pulls in the storage backends.
"""

import sys
from pathlib import Path
from typing import Optional, Tuple

# Project config filenames, in resolution order. The first regular
# file wins; ``mempal.*`` is the legacy name. ``mempalace init`` writes the
# first one when none exists.
PROJECT_CONFIG_FILENAMES = (
    "mempalace.yaml",
    "mempalace.yml",
    "mempal.yaml",
    "mempal.yml",
)

# The confirmed-entities record ``mempalace init`` writes beside the config.
ENTITIES_FILENAME = "entities.json"

# Every file MemPalace itself writes into a project. The miner never files
# them, entity and corpus-origin detection never sample them, and
# ``mempalace init`` keeps them out of git.
MEMPALACE_PROJECT_FILES = PROJECT_CONFIG_FILENAMES + (ENTITIES_FILENAME,)


# Larger than any real one. The file can come with a downloaded repository, and a session reads it as
# it starts.
_WING_READ_MAX = 64 * 1024


def _configs_in(folder: Path) -> list:
    return [folder / name for name in PROJECT_CONFIG_FILENAMES if (folder / name).is_file()]


def wing_named(raw) -> Optional[str]:
    """The wing that ``raw``, the ``wing:`` of a config, is filed as: the name as written when it is
    a valid one, else its slug. None when nothing of it can be used."""
    from .config import normalize_wing_name, sanitize_name

    try:
        return sanitize_name(raw, "wing")
    except ValueError:
        # Only scalars, because yaml aliases can build a small value whose text is exponentially large.
        return normalize_wing_name(str(raw)) or None if isinstance(raw, (str, int, float)) else None


def configured_wing(folder) -> Tuple[bool, Optional[str]]:
    """Whether ``folder`` has a project config, and the wing it names. A config that cannot be read,
    or is no mapping, names none; nothing is raised or printed."""
    try:
        found = _configs_in(Path(folder))
        if not found:
            return False, None
        return True, wing_named(_scalar(_top_level(found[0], "wing")))
    except Exception:  # noqa: BLE001 - the file is anybody's, and yaml has many ways to refuse one
        return True, None


def configured_excludes(folder) -> list:
    """The ``exclude_patterns`` of the project config in ``folder``. Like the wing, what cannot be read
    counts as not there."""
    import yaml

    try:
        found = _configs_in(Path(folder))
        node = _top_level(found[0], "exclude_patterns") if found else None
        entries = node.value if isinstance(node, yaml.SequenceNode) else [node]
        return [str(entry) for entry in map(_scalar, entries) if entry is not None]
    except Exception:  # noqa: BLE001 - as above
        return []


def _top_level(config: Path, name: str):
    """The yaml node of the setting ``name`` in ``config``, or None."""
    import yaml

    with open(config, "rb") as f:
        text = f.read(_WING_READ_MAX + 1)
    # Composed, not loaded: merge keys can make a small file take forever to load.
    root = yaml.compose(text, Loader=yaml.SafeLoader) if len(text) <= _WING_READ_MAX else None
    found = None
    for key, value in root.value if isinstance(root, yaml.MappingNode) else ():
        if isinstance(key, yaml.ScalarNode) and key.value == name:
            found = value
    return found


def _scalar(node):
    import yaml

    if not isinstance(node, yaml.ScalarNode):
        return None
    return yaml.constructor.SafeConstructor().construct_object(node)


def find_project_config(project_dir) -> Optional[Path]:
    """Return the project config file for ``project_dir``, or None.

    Checks :data:`PROJECT_CONFIG_FILENAMES` in order. ``is_file()`` rather
    than ``exists()``: the latter is true for a FIFO, and opening one would
    block in the kernel until a writer appears, so a config that is not a
    regular file is treated as absent. When more than one candidate exists,
    the first one is used and the rest are named on stderr so the shadowed
    file does not go silently unread.
    """
    resolved_project_dir = Path(project_dir).expanduser().resolve()
    found = _configs_in(resolved_project_dir)
    if not found:
        return None
    if len(found) > 1:
        ignored = ", ".join(p.name for p in found[1:])
        print(
            f"  Multiple project configs in {resolved_project_dir}: using "
            f"{found[0].name}, ignoring {ignored}.",
            file=sys.stderr,
        )
    return found[0]
