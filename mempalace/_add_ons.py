"""Storage backends and source adapters of other packages, which entry points declare.

Such a package opens its own connections, and MemPalace does not see where they go. So its code
runs only when the user selects it, and outside ``ask`` it is used only when it says where it
connects, with ``egress_targets()``, and the network gate allows each of the addresses. Nothing
checks that what it says is true, but for the audit hook in MemPalace's own processes, which sees
what goes through Python.
"""

from __future__ import annotations

from typing import Optional

from . import egress


def is_own(entry_point) -> bool:
    """Whether ``entry_point`` names code of this package."""
    return _of_this_package(entry_point.value.partition(":")[0])


def check(kind: str, name: str, cls: Optional[type]) -> None:
    """Raise ``EgressRefused`` when the level does not allow the ``kind`` that is called ``name``.

    ``cls`` is what is registered under the name; ``None``, for nothing, is for the caller."""
    if cls is None or _of_this_package(cls.__module__) or egress.policy().level == egress.ASK:
        return
    targets = cls.egress_targets()
    if targets is None:
        egress.refuse_outside_ask(
            f'the {kind} "{name}" of another package',
            "The package does not say where it connects.",
        )
        return
    for url in targets:
        # The package looks the name up itself.
        egress.admit(url, f'the {kind} "{name}" of another package, connecting', pinned=False)


def _of_this_package(module: str) -> bool:
    return module.partition(".")[0] == __name__.partition(".")[0]
