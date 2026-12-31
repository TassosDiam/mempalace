"""Storage backends and source adapters of other packages, which entry points declare.

Such a package opens its own connections, and MemPalace does not see where they go. So its code
runs only when the user selects it, and it is used only when it says where it connects, with
``egress_targets()``, and the network gate allows each of the addresses for a palace. In ``ask``
the user can allow it by its name instead, ``backend:<name>`` or ``source:<name>`` in
``egress_hosts``. Nothing checks that what it says is true, but for the audit hook in MemPalace's
own processes, which sees what goes through Python.
"""

from __future__ import annotations

from typing import Optional

from . import egress


def is_own(entry_point) -> bool:
    """Whether ``entry_point`` names code of this package."""
    return _of_this_package(entry_point.value.partition(":")[0])


def is_own_class(cls: type) -> bool:
    """Whether ``cls`` is of this package."""
    return _of_this_package(cls.__module__)


def check(kind: str, name: str, cls: Optional[type]) -> None:
    """Raise ``EgressRefused`` when the network settings do not allow the ``kind`` (``backend`` or
    ``source adapter``) that is called ``name``.

    ``cls`` is what is registered under the name; ``None``, for nothing, is for the caller."""
    if cls is None or is_own_class(cls):
        return
    entry = f"{kind.partition(' ')[0]}:{name}"
    if egress.policy().level == egress.ASK and egress.add_on_listed(entry):
        return
    what, targets = f'the {kind} "{name}" of another package', cls.egress_targets()
    if targets is None:
        silent = "The package does not say where it connects."
        egress.refuse_outside_ask(what, silent)
        raise egress.EgressRefused(
            f"{what} (only the user can allow it)", f"{silent} {egress.to_allow(entry)}"
        )
    # The package looks a name up itself.
    egress.ask_about_each(
        targets, lambda url: egress.admit_content(url, f"{what}, connecting", pinned=False)
    )


def _of_this_package(module: str) -> bool:
    return module.partition(".")[0] == __name__.partition(".")[0]
