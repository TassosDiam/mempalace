"""Storage backends and source adapters of other packages, which entry points declare.

Such a package opens its own connections, and MemPalace does not see where they go. So outside
``ask`` its code is not loaded, and a class of it that is loaded already is not used.
"""

from __future__ import annotations

from typing import Collection, Optional

from . import egress


def may_load(entry_point) -> bool:
    """Whether the code that ``entry_point`` names may run at this level."""
    return egress.policy().level == egress.ASK or _is_own(entry_point.value.partition(":")[0])


def check(kind: str, name: str, cls: Optional[type], left_out: Collection[str]) -> None:
    """Raise ``EgressRefused`` when the level does not allow the ``kind`` that is called ``name``.

    ``cls`` is what is registered under the name, if anything is, and ``left_out`` the names that
    :func:`may_load` said no to. A name that is in neither is unknown, which is for the caller."""
    if (name in left_out) if cls is None else not _is_own(cls.__module__):
        egress.refuse_outside_ask(
            f'the {kind} "{name}" of another package',
            "The package opens its own connections, and MemPalace does not see where they go.",
        )


def _is_own(module: str) -> bool:
    return module.partition(".")[0] == __name__.partition(".")[0]
