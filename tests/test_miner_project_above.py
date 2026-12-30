"""A mine of a folder into the wing of the project it is in goes by the config of that project.

``mempalace mine shop/docs --wing shop``, and what the server of an agent's session sends for a mine
of ``docs``. The rooms and the ``exclude_patterns`` are in the ``mempalace.yaml`` of ``shop``, which
was not read, so the files went to ``general``, with those the project leaves out.
"""

import os
from pathlib import Path

import pytest

from mempalace import format_miner, miner, session_wings

ROOMS = "rooms:\n- name: docs\n- name: plans\n- name: general\n"
TEXT = "The heron counted nine boats before the tide went out again. " * 10


def _write(path, text=TEXT):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def shop(tmp_path, monkeypatch):
    """``~/work/shop``, the wing ``store``, with two files in ``docs``."""
    home = (tmp_path / "home").resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    shop = home / "work/shop"
    _write(shop / "docs/guide.md")
    _write(shop / "docs/plans/next.md")
    _write(shop / "mempalace.yaml", f"wing: store\n{ROOMS}")
    return shop


@pytest.fixture
def mined(monkeypatch, tmp_path):
    """Mines without storing, and gives the room of each file, by its path from ``shop``."""
    found = {}
    real = miner.process_file

    def process_file(filepath, **kwargs):
        done = real(filepath, **kwargs)
        found[filepath.as_posix().split("/shop/")[-1]] = done[1]
        return done

    monkeypatch.setattr(miner, "process_file", process_file)

    def mine(folder, wing=None, **more):
        found.clear()
        miner.mine(str(folder), str(tmp_path / "palace"), wing_override=wing, dry_run=True, **more)
        return dict(found)

    return mine


# ── the rooms ───────────────────────────────────────────────────────────


def test_the_rooms_are_those_of_a_mine_of_the_project(shop, mined):
    whole = mined(shop)
    assert whole == {"docs/guide.md": "docs", "docs/plans/next.md": "docs"}
    assert mined(shop / "docs", "store") == whole
    assert mined(shop / "docs/plans", "store") == {"docs/plans/next.md": "docs"}


@pytest.mark.parametrize("wing", ["Store", "wing_store", " store"])
def test_any_spelling_of_the_wing_will_do(shop, mined, wing):
    assert mined(shop / "docs", wing)["docs/guide.md"] == "docs"


def test_a_project_named_by_its_folder(shop, mined):
    assert mined(shop / "docs", "shop")["docs/guide.md"] == "general"  # the config says "store"
    _write(shop / "mempalace.yaml", ROOMS)
    assert mined(shop / "docs", "shop")["docs/guide.md"] == "docs"
    assert mined(shop / "docs", "store")["docs/guide.md"] == "general"


@pytest.mark.parametrize("wing", [None, "", "ideas", "docs"])
def test_into_another_wing_it_is_a_project_of_its_own(shop, mined, wing):
    assert set(mined(shop / "docs", wing).values()) == {"general"}


def test_a_config_of_its_own_comes_first(shop, mined):
    _write(shop / "docs/mempalace.yaml", "wing: manual\nrooms:\n- name: guide\n- name: general\n")
    assert mined(shop / "docs", "store")["docs/guide.md"] == "guide"


def test_the_nearest_project_of_that_wing(shop, mined):
    _write(shop.parent / "mempalace.yaml", "wing: store\nrooms:\n- name: shop\n")
    _write(shop / "docs/mempalace.yaml", "wing: manual\nrooms:\n- name: plans\n")
    assert mined(shop / "docs/plans", "store") == {"docs/plans/next.md": "docs"}


def test_the_config_can_be_outside_the_checkout(shop, mined):
    (shop / "docs/.git").mkdir()
    assert mined(shop / "docs", "store")["docs/guide.md"] == "docs"
    assert mined(shop / "docs/plans", "store") == {"docs/plans/next.md": "docs"}


def test_a_project_with_no_config_has_no_rooms(shop, mined):
    (shop / "mempalace.yaml").unlink()
    assert set(mined(shop / "docs", "shop").values()) == {"general"}


def test_no_wing_is_not_the_name_of_a_project(shop):
    _write(shop.parent / "+++/mempalace.yaml", ROOMS)
    folder = shop.parent / "+++/docs"
    assert session_wings.config_folder(folder, None) == (folder, folder)


def test_the_home_folder_is_no_project(shop):
    home = Path(os.path.expanduser("~"))
    _write(home / "mempalace.yaml", "wing: mine\n")
    _write(shop.parent / "mempalace.yaml", "wing: work\n")
    assert session_wings.config_folder(shop / "docs", "mine") == (shop / "docs",) * 2
    assert session_wings.config_folder(shop / "docs", "work") == (shop.parent,) * 2


def test_the_output_says_whose_rooms_they_are(shop, mined, capsys):
    mined(shop / "docs/plans", "store")
    out = capsys.readouterr().out
    assert f"  Config:  {os.path.join('..', '..', 'mempalace.yaml')}\n" in out
    mined(shop)
    mined(shop / "docs")
    assert "Config:" not in capsys.readouterr().out


# ── what the project leaves out ─────────────────────────────────────────


@pytest.mark.parametrize("scanned", [False, True], ids=["", "already scanned"])
@pytest.mark.parametrize(
    "pattern, left",
    [
        ("docs/plans/", {"docs/guide.md"}),
        ("/docs/guide.md", {"docs/plans/next.md"}),
        ("next.md", {"docs/guide.md"}),
        ("/guide.md", {"docs/guide.md", "docs/plans/next.md"}),  # from the project, not from docs
        ("docs/", set()),
        ("docs/*", set()),
    ],
)
def test_what_the_project_leaves_out_stays_out(shop, mined, pattern, left, scanned):
    _write(shop / "mempalace.yaml", f"wing: store\n{ROOMS}exclude_patterns: ['{pattern}']\n")
    more = {"files": miner.scan_project(str(shop / "docs"))} if scanned else {}
    assert set(mined(shop / "docs", "store", **more)) == left


@pytest.mark.parametrize("scanned", [False, True], ids=["", "already scanned"])
@pytest.mark.parametrize("pattern", ["docs/plans/", "plans", "docs/"])
def test_so_does_a_folder_it_leaves_out(shop, mined, pattern, scanned):
    _write(shop / "mempalace.yaml", f"wing: store\n{ROOMS}exclude_patterns: ['{pattern}']\n")
    more = {"files": miner.scan_project(str(shop / "docs/plans"))} if scanned else {}
    assert mined(shop / "docs/plans", "store", **more) == {}
    # But what someone asks for by name.
    more["include_ignored"] = ["next.md"]
    assert set(mined(shop / "docs/plans", "store", **more)) == {"docs/plans/next.md"}


# ── office documents ────────────────────────────────────────────────────


def test_the_rooms_of_documents_too(shop, monkeypatch, tmp_path):
    (shop / "docs/offer.pdf").write_bytes(b"%PDF-1.4 stub")
    monkeypatch.setattr(format_miner, "_extract_via_markitdown", lambda *a, **k: TEXT)
    rooms = []
    real = format_miner.detect_room

    def detect_room(*args):
        rooms.append(real(*args))
        return rooms[-1]

    monkeypatch.setattr(format_miner, "detect_room", detect_room)
    for folder, wing in ((shop, None), (shop / "docs", "store"), (shop / "docs", None)):
        format_miner.mine_formats(str(folder), str(tmp_path / "palace"), wing=wing, dry_run=True)
    assert rooms == ["docs", "docs", "general"]
