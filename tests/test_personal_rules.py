"""Personal data that is known by its form: e-mail addresses, IPs, MACs, phone numbers with a country
code, IBANs and cards. Every value here is invented or published."""

from __future__ import annotations

import json
import random
import re
import time

import pytest

from mempalace import redact
from mempalace.personal import contact, entries, given, mask, numbers, phones, rules
from mempalace.personal.listed import STAND_IN, Listed
from mempalace.redact import PersonalListUnavailable

MAIL = "maria.k@firm-x.gr"
IP, IP6 = "85.72.14.9", "2a02:587:4c1f:9900::17"
MAC = "d8:bb:c1:0a:7e:52"
PHONE = "+30 694 123 7850"
IBAN = "GR16 0110 1250 0000 0001 2300 695"
CARD = "4539 1488 0343 6467"
ONE_OF_EACH = {"email": MAIL, "ip": IP, "mac": MAC, "phone": PHONE, "iban": IBAN, "card": CARD}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, home = tmp_path / "config", tmp_path / "home" / "zoeuser"
    for made in (folder, home):
        made.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return folder


def over(entries=None, off=()):
    entries = entries or {}
    return mask.Mask(mask.Known(entries, Listed(entries), (), frozenset(off)))


def kinds(text, entries=None, **how):
    """``text`` as it is shown, with the kind of a stand-in alone: ``[EMAIL]``."""
    return re.sub(r"\[([A-Z]+)_[0-9a-f]{8}\]", r"[\1]", over(entries).text(text, **how))


# ── What is hidden ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, out",
    [
        ("write to maria.k@firm-x.gr today", "write to [EMAIL] today"),
        ("Maria <maria.k+shop@firm-x.gr>", "Maria <[EMAIL]>"),
        ("maria77@gmail.com:hunter2", "[EMAIL]:hunter2"),
        ("_maria@firm.gr_ and **maria@firm.gr**", "[EMAIL]_ and **[EMAIL]**"),
        ("maria@firm.gr_old.pdf, maria@firm.gr-old.pdf", "[EMAIL]_old.pdf, [EMAIL]"),
        ("maria@firm.gr.zip, maria@firm.com.json", "[EMAIL].zip, [EMAIL].json"),
        ("mailto:maria@firm.gr?subject=a", "mailto:[EMAIL]?subject=a"),
        ("https://maria@firm.gr/a", "https://[EMAIL]/a"),
        ("rsync a root@db7.firm.gr:/srv", "rsync a [EMAIL]:/srv"),
        ("to=maria%40firm.gr&a=1", "to=[EMAIL]&a=1"),
        (r"{\"to\": \"a\nmaria@firm.gr\"}", r"{\"to\": \"a\n[EMAIL]\"}"),
        ("μαιλ:maria@firm.grκαι", "μαιλ:[EMAIL]και"),
        ("ssh root@85.72.14.9", "ssh root@[IP]"),
        ("http://85.72.14.9:9650/ext", "http://[IP]:9650/ext"),
        ("exec 3<>/dev/tcp/85.72.14.9/9650", "exec 3<>/dev/tcp/[IP]/9650"),
        ("srv: 85.72.14.9, env=85.72.14.9", "srv: [IP], env=[IP]"),
        ("curl -v 85.72.14.9", "curl -v [IP]"),
        ('if ip == "85.72.14.9":', 'if ip == "[IP]":'),
        ("backup/85.72.14.9/a, vm-85.72.14.9", "backup/[IP]/a, vm-[IP]"),
        ("the host...85.72.14.9...", "the host...[IP]..."),
        ("net 85.72.14.0/24", "net [IP]/24"),
        ("ssh root@5.9.12.7, http://5.9.12.7/a, 5.9.12.7:9650", "ssh root@[IP], http://[IP]/a, [IP]:9650"),
        ("::ffff:85.72.14.9", "::ffff:[IP]"),
        ("dig AAAA: 2a02:587:4c1f:9900::17.", "dig AAAA: [IP]."),
        ("http://[2a02:587:4c1f:9900::17]:443/", "http://[[IP]]:443/"),
        ("addr:2a02:587:4c1f:9900::17/64", "addr:[IP]/64"),
        ("from mail.firm.gr ([IPv6:2a02:587:4c1f:9900::17]) by", "from mail.firm.gr ([IPv6:[IP]]) by"),
        ("v=spf1 ip4:85.72.14.9 ip6:2a02:587:4c1f:9900::17 -all", "v=spf1 ip4:[IP] ip6:[IP] -all"),
        ("inet6:2a02:587:4c1f:9900::17/64, v6:2a02:587:4c1f:9900::17", "inet6:[IP]/64, v6:[IP]"),
        ("AAAA:2a02:587:4c1f:9900::17, aaaa:2a02:587:4c1f:9900::17", "AAAA:[IP], aaaa:[IP]"),
        ("link/ether d8:bb:c1:0a:7e:52 brd", "link/ether [MAC] brd"),
        ("D8-BB-C1-0A-7E-52", "[MAC]"),
        ("mac:d8:bb:c1:0a:7e:52, id:d8:bb:c1:0a:7e:52", "mac:[MAC], id:[MAC]"),
        ("d8:bb:c1:0a:7e:52: up, d8-bb-c1-0a-7e-52-added", "[MAC]: up, [MAC]-added"),
        ("τηλ +30 694 123 7850.", "τηλ [PHONE]."),
        ("(+30 694 123 7850)", "([PHONE])"),
        ("(+30) 210 7654 981", "[PHONE]"),
        ("+30-210-765-49-81", "[PHONE]"),
        ("+306941237850, 00306941237850", "[PHONE], [PHONE]"),
        ("tel=%2B306941237850", "tel=[PHONE]"),
        ("Tel.+44 20 7946 0958, M.+30 694 123 7850", "Tel.[PHONE], M.[PHONE]"),
        ("(Maria)+44 20 7946 0958, [m]+44 20 7946 0958", "(Maria)[PHONE], [m][PHONE]"),
        ("Tel.0044 20 7946 0958, Fax-0044 20 7946 0958", "Tel.[PHONE], Fax-[PHONE]"),
        ("τηλ.0030 694 123 7850, Κιν-0030 694 123 7850", "τηλ.[PHONE], Κιν-[PHONE]"),
        ("GR16 0110 1250 0000 0001 2300 695.", "[IBAN]."),
        ("IBAN:DE89370400440532013000", "IBAN:[IBAN]"),
        ("de89 3704 0044 0532 0130 00, gr1601101250000000012300695", "[IBAN], [IBAN]"),
        ("GR16_0110_1250_0000_0001_2300_695", "[IBAN]"),
        ("card 4539 1488 0343 6467, 4539-1488-0343-6467", "card [CARD], [CARD]"),
        ("pan=4539148803436467", "pan=[CARD]"),
        ("in 2027 4539 1488 0343 6467, 4539 1488 0343 6467 2027", "in 2027 [CARD], [CARD] 2027"),
        ("amex 3782 822463 10005", "amex [CARD]"),
    ],
)  # fmt: skip
def test_a_value_is_known_by_its_form(text, out):
    assert kinds(text) == out


@pytest.mark.parametrize(
    "text",
    [
        # e-mail: nobody's, or none
        "git@github.com:org/repo.git",
        "ssh://git@forge.firm.gr/org/repo",
        "1234+x@users.noreply.github.com, no-reply@firm.gr",
        "alice@example.com, bob@mail.example.org, eve@shop.test, a@b.invalid",
        "user@1000.service, jquery@3.6.0.min.js, root@localhost, me@nas.local, me@nas.lan",
        "lodash@4.17.21, icon@2x.png, a@next.js, @dataclass, a @ b.gr, @firm.gr",
        # IP: not public, or a version
        "10.0.0.7 192.168.1.20 172.16.4.4 127.0.0.1 0.0.0.0 169.254.169.254 255.255.255.0",
        "100.101.7.8 is on Tailscale, and so is fd7a:115c:a1e0::1234",
        "fd00:aaaa:2a02:587:4c1f:9900::17, ip6:fe80::1, IPv6:2001:db8::1:2:3, AAAA:fd00:1:2::3",
        "8.8.8.8 1.1.1.1 203.0.113.9 198.51.100.7 224.0.0.1",
        "Chrome/85.75.33.121 Safari/537.36, v85.75.33.121, package==85.75.33.121",
        '{"version": "85.75.33.121"}, version 85.75.33.121, "^85.75.33.121"',
        '"Chromium";v="120.0.0.0", lib-85.75.33.121.so, tool_85.75.33.121.tar.gz',
        "chrome 12.4.25.6, 1.2.3.4.5, 300.1.2.3, 120.0.6099.109, 120.0.0.0",
        "12:34:56, std::string, abc::def, fe80::1, ::1, 2001:db8::1:2:3, 2026:01:02",
        # MAC: no maker's
        "02:42:ac:11:00:02, ff:ff:ff:ff:ff:ff, 00:00:00:00:00:00, 01:00:5e:00:00:fb",
        "SHA256 16:27:ac:a5:76:28:2d:36",
        "2a02::1, a::b",  # as often code
        # a number without its country, a word is needed beside it
        "694 123 7850, 306941237850, +30 694 000 0000, +30 6912345678",
        "+30 694 123 78501, 5+30, +999 199 004 713",
        "1.+30 694 123 7850, 2)+44 20 7946 0958, x[1]+44 20 7946 0958, 1e+442079460958",
        "3fba-0049-4123-8123, abcd-00442079460958, scan-00442079460958.pdf, v.00442079460958",
        "hotel-00442079460958, hotel.00442079460958",
        # IBAN: wrong digits, length or country
        "GR16 0110 1250 0000 0001 2300 696, GR16 0110 1250, AB12CD34EF56",
        "FFGR1601101250000000012300695, GR1601101250000000012300695A",
        # and the right ones by chance: a hash, a piece of a UUID, and a secret
        "ad94489456bbb4b2d5126182, de74-26ef-d4c5-6116-0876e0, GR694nySHFUAurNfu0KT8Rl941Y",
        "0a-DE90-1726-015F-AB9C-7BB429, DE90-1726-015F-AB9C-7BB429-0a",
        # card: wrong digits, no issuer, or a part of something
        "4539 1488 0343 6468, 1767225600000008, 9439148803436467",
        "0.4539148803436467, id_4539148803436467, a/4539148803436467, 4539148803436467-1",
    ],
)
def test_what_is_no_personal_data_stays(text):
    assert over().text(text) is text


def test_the_check_digits_of_published_numbers():
    for iban in ("GB82WEST12345698765432", "NL91ABNA0417164300", "CY17002001280000001200527600"):
        assert kinds(iban) == "[IBAN]", iban
        assert kinds(iban[:-1] + str((int(iban[-1]) + 1) % 10)) != "[IBAN]", iban
    for card in ("4111111111111111", "5555555555554444", "378282246310005", "6011111111111117"):
        assert numbers.luhn(card) and kinds(card) == "[CARD]", card


# ── In the name of a wing, an entity, an id ──────────────────────────────


@pytest.mark.parametrize(
    "name, out",
    [
        ("Maria.K@Firm-x.gr", "[EMAIL]"),
        ("t_maria.k@firm-x.gr_knows_bob_0123456789ab", "t_[EMAIL]_knows_bob_0123456789ab"),
        ("notes-85.72.14.9", "notes-[IP]"),
        ("t_85.72.14.9_runs_nginx_0123456789ab", "t_[IP]_runs_nginx_0123456789ab"),
        ("gr16_0110_1250_0000_0001_2300_695", "[IBAN]"),
        ("gr16 0110 1250 0000 0001 2300 695", "[IBAN]"),
        ("30_694_123_7850", "[PHONE]"),
        ("+30_694_123_7850", "[PHONE]"),
        ("d8_bb_c1_0a_7e_52", "[MAC]"),
        ("mac_d8_bb_c1_0a_7e_52", "mac_[MAC]"),
        ("drawer_the_d8_bb_c1_0a_7e_52_ab_0123456789ab", "drawer_the_[MAC]_ab_0123456789ab"),
        ("4539_1488_0343_6467", "[CARD]"),
        ("card_4539148803436467_old", "card_[CARD]_old"),
    ],
)
def test_a_name_is_read_as_the_tools_write_it(name, out):
    assert kinds(name, names=True) == out


@pytest.mark.parametrize(
    "name",
    [
        *("shop", "release-2026.12.31", "0123456789abcdef", "drawer_shop_general_0123456789ab"),
        "take-30-100-200-3000",
    ],
)
def test_an_ordinary_name_stays(name):
    assert over().text(name, names=True) is name


# ── A phone number of any country ────────────────────────────────────────


@pytest.mark.parametrize("code", sorted(phones._USUAL))
def test_a_number_of_every_country_is_hidden(code):
    """In every length that it has there, but for the few that are as short as much else."""
    for size in phones._USUAL[code]:
        number = f"+{code} " + "7294183650274"[:size]
        out = f"call {number}." if len(code) + size < 8 else "call [PHONE]."
        assert kinds(f"call {number}.") == out


def test_no_country_code_begins_another():
    codes = sorted(phones._USUAL)
    assert len(codes) == sum(len(row.split()) for row in phones._LENGTHS.values())
    assert not [(a, b) for a in codes for b in codes if a != b and b.startswith(a)]


@pytest.mark.parametrize(
    "text, out",
    [
        ("+49 30 23125 047", "[PHONE]"),
        ("tel:+493023125047", "tel:[PHONE]"),
        ("+49 (30) 23125-047, +49 30 / 23125 047", "[PHONE], [PHONE]"),
        ("+44 (0)20 7946 0958, +44 20 7946 0958", "[PHONE], [PHONE]"),
        ("+30 697 727 7772, +1 999 337 7377", "[PHONE], [PHONE]"),  # few digits, and real
        ("0049 30 23125 047 or 0033199004713", "[PHONE] or [PHONE]"),
        ("+1 (999) 867-4302", "[PHONE]"),
        ("+33.1.99.00.47.13", "[PHONE]"),
        ("call+33199004713", "call[PHONE]"),
        ("τηλ+33199004713", "τηλ[PHONE]"),
        ("+30 210 - 765 49 81, +30 800 765 4981", "[PHONE], [PHONE]"),
        # it ends where the numbers of its country do
        ("+33 1 99 00 47 13 2027", "[PHONE] 2027"),
        ("+33 1 99 00 47 13 +33 1 99 00 47 14", "[PHONE] [PHONE]"),
        # where that can be in more than one place it takes nothing from what is behind it
        ("+39 9912804 85.72.14.9", "[PHONE] [IP]"),
        ("+39 736062 4539 1488 0343 6467", "[PHONE] [CARD]"),
    ],
)
def test_a_phone_is_found_as_people_write_it(text, out):
    assert kinds(text) == out


@pytest.mark.parametrize(
    "text",
    [
        "+33 1 99 00 47, +33 1 99 00 47 133",  # too short and too long for its country
        "+999 199 004 713, +210 199 004 713",  # no such code
        "+33.199004713, by +49.3023125047, +12.345698217",  # a decimal
        "3.5+33199004713, x[2]+33199004713, (4)+33199004713, 7+33199004713, ++33199004713",
        "1e+33199004713, 2.5E+33199004713",
        "a9-0033-199-004-713, 0033-199-004-713-a9, 0033-199-004-713a, /0033199004713",
        "00451990-0471-3000-8000-0123456789ab",  # a UUID
        "+1 212 555 0147",  # kept for films
        "+33 1 11 11 11 11, +33 1 12 34 56 78, +33 1 21 21 21 21, +33 1 87 65 43 21",
        "49 30 23125 047, (030) 23125 047",  # without its code
    ],
)
def test_what_only_looks_like_a_phone_stays(text):
    assert over().text(text) is text


# ── The stand-in ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", ONE_OF_EACH)
def test_one_value_has_one_stand_in_and_another_has_another(kind):
    value = ONE_OF_EACH[kind]
    shown = over().text(f"a {value} b {value}")
    first, second = STAND_IN.findall(shown)
    assert first == second and first.startswith(f"{kind.upper()}_")
    assert over().text(value) == f"[{first}]"
    assert over().text("bob@firm-x.gr") != over().text(MAIL) != over().text(MAIL.title())


def test_the_digits_are_of_the_kind_too():
    called = rules.caller()
    assert called("IP", "a")[-8:] != called("MAC", "a")[-8:]


def test_another_machine_gives_another(cfg):
    before = over().text(MAIL)
    (cfg / redact.KEY_FILE).unlink()
    assert over().text(MAIL) not in (before, MAIL)


def test_without_a_key_it_says_the_kind_alone(cfg):
    (cfg / redact.KEY_FILE).write_text("no key")
    assert over().text(f"{MAIL} at {IP}") == "[EMAIL] at [IP]"


def test_a_stand_in_is_not_read_again():
    once = over().text(f"{MAIL} {IP} {IBAN}")
    assert over().text(once) is once
    # Not even by a list with one of its words in it.
    assert over({"PERSON_1": ("email", "ip")}).text(once) == once


@pytest.mark.parametrize("kind", ONE_OF_EACH)
def test_each_kind_can_be_turned_off(kind):
    text = " and ".join(ONE_OF_EACH.values())
    shown = over(off=[kind]).text(text)
    assert ONE_OF_EACH[kind] in shown
    assert [value for value in ONE_OF_EACH.values() if value in shown] == [ONE_OF_EACH[kind]]
    part = f"a stone of {ONE_OF_EACH[kind][:-3]}"
    assert over().text(part, piece=True) != part == over(off=[kind]).text(part, piece=True)


# ── Beside the list ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "form, text, out",
    [
        ("maria.k@firm-x.gr", "to maria.k@firm-x.gr", "to [X_1]"),
        ("Maria.K@firm-x.gr", "to maria.k@firm-x.gr", "to [X_1]"),
        ("85.72.14.9", "at 85.72.14.9", "at [X_1]"),
        ("+30 694 123 7850", "call +30 694 123 7850", "call [X_1]"),
        ("maria", "to maria.k@firm-x.gr", "to [EMAIL]"),
        ("firm-x.gr", "to maria.k@firm-x.gr", "to [EMAIL]"),
        ("root at 85.72.14.9", "the root at 85.72.14.9", "the [X_1]"),
    ],
)
def test_the_widest_stays_and_of_two_as_wide_the_one_of_the_list(form, text, out):
    assert kinds(text, {"X_1": (form,)}) == out


# ── A piece of a longer text ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, out",
    [
        ("write to maria.k@", "write to [EMAIL]"),
        ("write to maria.k@fir", "write to [EMAIL]"),
        ("write to maria.k@firm-x.g", "write to [EMAIL]"),
        ("the host 85.72.1", "the host [IP]"),
        ("the host 85.72.14.", "the host [IP]"),
        ("ssh root@5.9.14", "ssh root@[IP]"),
        ("72.14.9 answers", "[IP] answers"),
        (".72.14.9 answers", "[IP] answers"),
        (".14.91 answers", "[IP] answers"),
        (r"a\nmaria@fi", r"a\n[EMAIL]"),
        (".k@firm.gr wrote", "[EMAIL] wrote"),
        ("@firm.gr wrote", "[EMAIL] wrote"),
        ("at 2a02:587:4c1f", "at [IP]"),
        ("at 2a02:587:4c1f:9900:", "at [IP]"),
        ("at 2a02:587::1", "at [IP]"),
        ("587:4c1f:9900::17 answers", "[IP] answers"),
        (":4c1f:9900:0:17, and", "[IP], and"),
        ("device d8:bb:c1", "device [MAC]"),
        ("device d8-bb-c1-0a-7", "device [MAC]"),
        ("bb:c1:0a:7e:52 is it", "[MAC] is it"),
        (":0a:7e:52 is it", "[MAC] is it"),
        ("call +30 694 7", "call [PHONE]"),
        ("call (+30) 694-731-552", "call [PHONE]"),
        ("call +33 1 99 0", "call [PHONE]"),
        ("to GR16 0110 12", "to [IBAN]"),
        ("to gr16_0110_1250_00", "to [IBAN]"),
        ("to GR160110125000000001230", "to [IBAN]"),
        ("R16 0110 1250 0000 0001 2300 695 is", "[IBAN] is"),
        ("16 0110 1250 0000 0001 2300 695 is", "[IBAN] is"),
        ("WEST 1234 5698 7654 32 is", "[IBAN] is"),
        ("50 0000 0001 2300 695 is", "[IBAN] is"),
        ("0110125000000001230069 is", "[IBAN] is"),
        ("with 4539 1488 03", "with [CARD]"),
        ("with 4539-1488-0343-646", "with [CARD]"),
        ("with 453914880343646", "with [CARD]"),
        ("in 2027 4539 1488 03", "in 2027 [CARD]"),
        ("39 1488 0343 6467 is", "[CARD] is"),
        ("53914880343646 is", "[CARD] is"),
        ("15802586567655 is", "[CARD] is"),
        ("158025865676558538 is", "[IBAN] is"),
        ("202613991488 is", "[CARD] is"),
        ("2:587:8684::2718 is", "[IP] is"),
        ("306947315528 is", "[PHONE] is"),
        ("a 2a02:587:4c1f:7a7b::20b53.12.4", "a [IP][IP]"),
        ("30 694 731 5528 is", "[PHONE] is"),
    ],
)
def test_a_part_of_one_at_the_edge_of_a_piece_is_hidden(text, out):
    assert kinds(text, piece=True) == out
    assert over().text(text) is text or "[" in out


@pytest.mark.parametrize(
    "text",
    [
        "git@githu",
        "npm i lodash@4.17",
        "no-reply@fir",
        "alice@example.",
        "me@localhost",
        "it costs 99.50.",
        "it costs 99.50",
        "14.30 we met",
        "31.12.26 we met",
        "99.50 euro",
        "python 3.12.4",
        "sqlite 3.45.1",
        "v85.72.14",
        "the subnet 192.168.4",
        "the net 10.77.3",
        "a @",
        "@pytest.fixture",
        "@app.route('/')",
        "@log.info('a')",
        "@click.command()",
        "@functools.cache\ndef",
        "at 12:30:45",
        "12:30:45 it began",
        "26-12-31 we met",
        ":120:45: error",
        "10:120:45: error",
        "std::add::",
        "see a.py:120:45",
        "call +30",
        "call +999 1234 5678",
        "v1.2+30 1234 5678",
        "by +49.301234",
        "AB12 CDEF",
        "to AB12 3456 7890",
        "to GR16 0110 1250 0000 0001 2300 696",
        "GR16",
        "in 2026 2027 2028",
        "2026 2027 2028 were",
        "2026-2027 was",
        "20261231101500 was",
        "202612311015 was",
        "20261231101500123 was",
        "1767312345678 was",
        "1767312345678901 was",
        "1234 5678 is",
        "a commit ab12cd34ef56ab12cd34",
        "ab12cd34ef56ab12cd34 is a commit",
        "1234567890 rows",
        "in 1234567890123 rows",
        "at fd00:aaaa:2a02:587:4c1f:9900",
        "0110125000/a",
    ],
)
def test_what_is_no_part_of_one(text):
    assert over().text(text, piece=True) is text


def test_where_a_long_piece_is_read_in_two_is_no_edge():
    text = "stone " * 400
    for n in range(1_960, 2_010):
        whole = text[:n] + "+30 694 000 0000, " + text
        assert over().text(whole, piece=True) is whole


@pytest.mark.parametrize("length", range(len(f"see {MAIL} there") + 1))
def test_no_cut_of_an_address_shows_its_domain_and_its_name(length):
    text = f"see {MAIL} there"
    first = over().text(text[:length], piece=True)
    assert "@" not in first
    assert MAIL not in over().first(text, length)


# ── What this process remembers ──────────────────────────────────────────


def test_what_was_shown_is_remembered():
    name = over().text(MAIL)[1:-1]
    assert over().form(name) == MAIL
    assert over().form("EMAIL_00000000") is None
    assert over({"EMAIL_1": ("a@firm.gr",)}).form("EMAIL_1") == "a@firm.gr"


def test_what_was_only_looked_for_is_not():
    (hit,) = over().found(MAIL, names=False)
    assert over().form(hit.name) is None


def test_it_is_in_no_file(cfg, tmp_path):
    name = over().text(MAIL)[1:-1]
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert MAIL.encode() not in path.read_bytes() and name.encode() not in path.read_bytes()


def test_the_oldest_leave_first(monkeypatch):
    monkeypatch.setattr(given, "LIMIT", 3)
    names = [over().text(f"bob{n}@firm.gr")[1:-1] for n in range(3)]
    over().text("bob0@firm.gr")  # shown again, so bob1 is the oldest now
    names.append(over().text("bob3@firm.gr")[1:-1])
    assert [over().form(name) is not None for name in names] == [True, False, True, True]


def test_two_values_with_the_same_stand_in_stand_for_neither():
    given.add("EMAIL_0123abcd", "a@firm.gr")
    given.add("EMAIL_0123abcd", "a@firm.gr")
    assert given.value("EMAIL_0123abcd") == "a@firm.gr"
    given.add("EMAIL_0123abcd", "b@firm.gr")
    assert given.value("EMAIL_0123abcd") is None
    given.add("EMAIL_0123abcd", "a@firm.gr")
    assert given.value("EMAIL_0123abcd") is None


# ── The setting ──────────────────────────────────────────────────────────


def _set(cfg, value):
    (cfg / "config.json").write_text(json.dumps({"personal_rules_off": value}))


def test_the_setting_turns_a_kind_off(cfg):
    assert MAIL not in mask.current().text(MAIL)
    entries.save({"PERSON_1": ("Maria Lanari",)})
    assert MAIL not in mask.current().text(MAIL)
    _set(cfg, ["email", "card"])
    assert mask.current().text(f"{MAIL} {CARD}") == f"{MAIL} {CARD}"
    assert IP not in mask.current().text(IP)
    _set(cfg, None)
    assert MAIL not in mask.current().text(MAIL)


@pytest.mark.parametrize("value", [["emails"], "email", [1], {"email": True}, ["email", "hunter2"]])
def test_one_that_is_wrong_stops_what_is_shown(cfg, value):
    """As ``secret_rules_off`` does. It says which names there are, and not what stands there."""
    _set(cfg, value)
    with pytest.raises(PersonalListUnavailable) as raised:
        mask.current()
    why = redact.why_unavailable(raised.value)
    assert "personal_rules_off" in why and "email" in why and "hunter2" not in why
    assert MAIL not in mask.without_a_list().text(MAIL)  # the log goes on


def test_every_kind_has_its_own_name():
    assert set(rules.RULES) == set(ONE_OF_EACH)
    assert all(name.isalpha() and name.islower() for name in rules.RULES)


# ── Time ─────────────────────────────────────────────────────────────────


def _takes(text, **how):
    hides = over()
    begins = time.process_time()
    hides.text(text, **how)
    return time.process_time() - begins


SLOW = {
    "letters": "a" * 400_000,
    "digits": "4" * 400_000,
    "groups": "4539 " * 80_000,
    "numbers": "85." * 130_000,
    "colons": "2a02:" * 80_000,
    "ats": "a@" * 200_000,
    "labels": "a@" + "b." * 200_000,
    "dashes": "a@" + "b-" * 200_000,
    "a country": "GR16 " * 80_000,
    "a code": "+30 " * 100_000,
    "plus": "+30" + " 6" * 200_000,
    "codes": "+49" * 130_000,
    "a long phone": "+49" + " - 6" * 100_000,
    "phones": "+49 30 23125 047 " * 24_000,
    "zeros": "0049 " * 40_000,
    "pairs": "d8:bb:" * 66_000,
    "backslashes": "\\" * 400_000,
}


@pytest.mark.parametrize("name", SLOW)
def test_no_text_makes_it_slow(name):
    assert _takes(SLOW[name]) < 2
    assert _takes(SLOW[name], names=True) < 2
    assert _takes(SLOW[name], piece=True) < 2


def test_a_text_full_of_them_takes_no_longer_than_it_is_long():
    rng = random.Random(3)
    line = lambda: f"{rng.randrange(30, 220)}.{rng.randrange(256)}.7.9 u{rng.randrange(9999)}@f.gr"  # noqa: E731
    text = "\n".join(line() for _ in range(20_000))
    assert _takes(text) < 3


def test_each_door_to_a_kind_gives_places_in_the_text():
    for find in (contact.emails, contact.addresses, contact.hardware, phones.phones):
        assert all(0 <= a < b <= 60 for a, b in find(f"{MAIL} {IP} {PHONE}", False))


# ── Beside a listed name ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text", ["Maria Lanari85.72.14.9", "maria@firm.grΜαρία", "85.72.14.9Maria"]
)
def test_a_listed_name_that_touches_one_is_hidden_with_it(text):
    entries = {"PERSON_1": ("Maria Lanari", "Μαρία", "Maria")}
    shown = kinds(text, entries)
    assert not {"maria", "lanari", "μαρία"} & set(re.findall(r"\w+", shown.casefold())), shown
    assert over(entries).text(over(entries).text(text)) == over(entries).text(text)


@pytest.mark.parametrize(
    "text, out",
    [
        ("85.72.14.9d8:bb:c1:0a:7e:52", "[IP][MAC]"),
        ("maria@firm.grd8-bb-c1-0a-7e-52", "[EMAIL][MAC]"),
        ("85.72.14.9GR16-0110-1250-0000-0001-2300-695", "[IP][IBAN]"),
        ("85.72.14.9-GR16-0110-1250-0000-0001-2300-695", "[IP]-[IBAN]"),
        ("+39 800-283-162-9GR16 0110 1250 0000 0001 2300 695", "[PHONE][IBAN]"),
        ("2a02:587:4c1f::b22f85.72.14.9 a", "[IP][IP] a"),
        ("2a02:587:4c1f::6c6ctal.k@firm.gr", "[IP][EMAIL]"),
        ("2a02:587:4c1f::7ea+b@firm-x.com.gr", "[IP][EMAIL]"),
        ("tal.k@firm.iom_x@firm.gr", "[EMAIL][EMAIL]"),
        ("85.72.14.9d8:bb:c1:0a:7e:52GR16-0110-1250-0000-0001-2300-695", "[IP][MAC][IBAN]"),
        ("-maria@firm.gr, ...maria@firm.gr", "-[EMAIL], ...[EMAIL]"),
    ],
)
def test_two_that_touch_are_both_hidden(text, out):
    assert kinds(text) == out


def test_also_far_in_a_text():
    far = "an old lamp " * 90
    once, shown = f"{far}85.72.14.9d8:bb:c1:0a:7e:52 ", f"{far}[IP][MAC] "
    assert kinds(once * 3 + "the lamp") == shown * 3 + "the lamp"


def test_many_that_touch_a_word_are_read_in_little_time():
    assert _takes("x85.72.14.9y " * 30_000) < 3
