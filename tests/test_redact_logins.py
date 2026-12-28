"""A login written with no scheme, ``user:password@host``.

With a scheme it is a URL, and its password goes whatever it is. Without one, a mail address after a label
(``Author:bob@example.com``) and a package or an image at a version (``npm:string-width@4.2.3``) look the
same, so the user, the password and the host are weighed together. Every value here is invented.
"""

import random
import string
import time

import pytest

from mempalace.redact import redact

_rng = random.Random(1228)


def _rand(n: int) -> str:
    return "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(n - 1)) + "7"


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))


def _settled(text: str, **kw) -> str:
    out = redact(text, **kw)
    assert redact(out, **kw) == out, "a second pass changed the text"
    return out


def _scales_linearly(make, n: int, factor: int = 8, slack: float = 2.0) -> None:
    def cpu(text):
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact(text)
            best = min(best, time.process_time() - t0)
        return best

    small, large = cpu(make(n)), cpu(make(factor * n))
    assert large < factor * slack * small + 0.02, f"{large / max(small, 1e-9):.1f}x: superlinear"


@pytest.mark.parametrize(
    "login",
    [
        "admin:{v}@db.example.com",
        "admin:{v}@example.com",
        "admin:{v}@db",
        "admin:{v}@localhost",
        "shop_rw:{v}@10.0.0.5",
        "shop:{v}@db.example.com:5432/shop",
        "shop:{v}@db:5432",
        "shop:{v}@[2001:db8::7]:5432",
        "DOMAIN\\\\shop:{v}@files.example.com",
    ],
)
@pytest.mark.parametrize(
    "value",
    [
        "hunter2pass",
        "S3cret!9",
        "P@ssw0rd!x",
        "aB3;xY(9!kQ",
        "Zk/9:qLm2Wx",
        "Summer2026xy",
        "pa'ss9Word",
        "x9`Kq!w2",
        "JOP[~JFU<p",
        "S3cret!9@W$2nig",
        "S3cret!9@in.my%y2",
        "m3FtMM>x}HSva",
        "RANDOM",
    ],
)
def test_the_password_of_a_login_with_no_scheme_is_hidden(login, value):
    value = _rand(30) if value == "RANDOM" else value
    out = _settled(login.replace("{v}", value), skip_shapes=True)
    assert out == login.replace("{v}", "[redacted assignment]")


@pytest.mark.parametrize(
    "value",
    ["S3cret!9", "aB3;xY(9!kQ", "m3FtMM>x}HSva", "JOP[~JFU<p", "Summer2026xy", "dragon!fire"],
)
def test_a_password_no_mail_address_would_hold_is_hidden_for_any_user_and_host(value):
    out = _settled(f"bob:{value}@example.com", skip_shapes=True)
    assert out == "bob:[redacted assignment]@example.com"


@pytest.mark.parametrize(
    "login",
    [
        "root:toor@10.0.0.5",
        "root:123456@localhost",
        "shop:letmein@db.example.com:5432",
        "admin:letmein@db:5432",
        "postgres:postgres@localhost:5432",
        "admin:letmein@db.example.com",
        "ACME\\\\admin:letmein@db:5432",
        "admin:xkqzvbnm@example.com",
        "admin:DugRhUwe@example.com",
        "shop:DugRhUwe@db:5432",
        "admin:MmVahWJHUih@db",
        "admin:z72R=c6@db",
        "admin:cuZMgS/!MX@db",
        "bob:U-K]J1|UG/s@db.example.com",
        "admin:gfO{,-umFv@example.com",
        "svc_backup:123456@db.example.com",
    ],
)
def test_a_weak_password_is_hidden_where_the_user_or_the_host_says_login(login):
    user, rest = login.split(":", 1)
    value, host = rest.split("@")
    assert _settled(login) == f"{user}:[redacted assignment]@{host}"


@pytest.mark.parametrize(
    "around",
    [
        "log in with {}, then restart",
        "The login is {}.",
        "(use {})",
        "`{}`",
        "<{}>",
        "'{}'",
        '{{"login": "{}"}}',
        '{{\\"text\\":\\"first\\n{}\\n\\"}}',
        "LOGIN={}",
        "login: {}",
        "12:{}",
        "12-{}",
        "note:x\\n{}",
        "f({{b:'x',c:'{}'}})",
        "{{scheme}}://{}",
        "+{}",
        "-{}",
        "\x1b[32m+\x1b[m\x1b[32m{}\x1b[m",
        "f'{}'",
    ],
)
def test_a_login_with_no_scheme_is_found_in_what_surrounds_it(around):
    text = around.replace("{{", "{").replace("}}", "}")
    out = _settled(text.replace("{}", "admin:hunter2pass@db.example.com"), skip_shapes=True)
    assert out == text.replace("{}", "admin:[redacted assignment]@db.example.com")


@pytest.mark.parametrize("place", ["notes/setup.txt:", "notes/setup.txt:12:"])
def test_a_line_of_a_search_result_loses_its_password(place):
    out = _settled(place + "admin:hunter2pass@db.example.com", skip_shapes=True)
    assert out == "notes/setup.txt:[redacted assignment]@db.example.com"


def test_a_weak_password_after_another_pair_is_hidden():
    out = _settled("x:1,admin:letmein@db:5432")
    assert out == "x:1,admin:[redacted assignment]@db:5432"


def test_each_login_of_a_list_is_hidden():
    out = _settled("a1:S3cret!9@h1.example.com,b2:Zk!9qLm2@h2.example.com", skip_shapes=True)
    assert "S3cret" not in out and "qLm2" not in out


def test_the_default_of_a_reference_in_a_login_is_hidden():
    out = _settled("app:${PGPASS:-hunter22}@db:5432/app")
    assert out == "app:${PGPASS:-[redacted assignment]}@db:5432/app"


@pytest.mark.parametrize(
    "text",
    [
        # A mail address after a label, a name or in a list.
        "mailto:bob@example.com",
        "mailto:bob.smith1990@mail.example.com",
        "Author:jsmith1990@example.com",
        "Bob:bob@example.com",
        "Admin:bob@example.com",
        "admin:bob1990@gmail.com",
        "to:bob@example.com,cc:alice@example.com;bcc:eve22@example.com",
        "From:Bob<bob1990@example.com>",
        "team:bob@example.com,lead:eve22x@example.org",
        "Bob:bsmith1990@example.co.uk",
        "-Author:bsmith1990@mail.example.com",
        "channel:#general@chat.example",
        "jid:3069000000001@s.whatsapp.net",
        "Bob:191174542+Bob@users.noreply.github.com",
        "serviceAccount:my-app1@shop-123.iam.gserviceaccount.com",
        # A login of ssh or git, which holds no password.
        "ssh:bob@10.0.0.5",
        "Server:root@10.0.0.5",
        "prod:root@10.0.0.5",
        "url:git@github.com:acme/shop.git",
        # A package, an image or an action at a version.
        "npm:string-width@4.2.3",
        "npm:@acme/ui-kit2@next",
        "patch:typescript@npm%3A5.1.3",
        "pkg:pypi/pygments@2.19.2",
        "pkg:pypi/pip@26.0.1#vendored/pkg:pypi/cachecontrol@0.14.4",
        "https://fonts.example/css2?family=Inter:wght@400;600;700&family=Source+Serif+4:opsz,wght@8",
        "nginx:1.25.3-alpine@mirror.shop.example",
        "nginx:1.25.3-alpine@sha256:" + "0123456789abcdef" * 4,
        "registry.example:5000/shop/app2:v1.2.3@sha256:" + "0123456789abcdef" * 4,
        "uses:actions/checkout@v4",
        "uses:acme/deploy2prod@main",
        "gemma2:acme/embedding-gemma-2@rev:768",
        "gemma2:acme/embedding-gemma-2@abc:768:text:retrieval-v1",
        # A function and the line of its file, a picture, a style sheet, a time.
        "trace1:shop:12:load-orders@orders.tsx:9",
        "trace1:shop:12:load-orders@shop-orders:12",
        "trace1:shop:7:grpc-http-ws@hooks",
        "trace1:shop:7:load@orders.store:80",
        "load:orders@shop.store:12",
        "background:img/Logo2024@2x.png",
        "a{color:#ff0000}@media(max-width:9px){b{margin:0!important}}@media print{}",
        "12:34:56.789@worker-7",
        "Note:Great!@bob",
        # Code, references and placeholders.
        "count(./m:mtr[1]/m:mtd[not(@columnspan)])+sum(./m:mtr[1]/m:mtd/@columnspan)",
        "{a:1,B:2,c:3,D:4,e:5}@db",
        "{b:x2,c:'bob1990x@db.example.com'}",
        "f(a:1,`bob1990x@db.example.com`)",
        'f"admin:{password}@db.example.com"',
        'f"{user}:{password}@{host}:5432"',
        "$DB_USER:$DB_PASS@db.example.com:5432",
        "$user:$pass@db.example.com:5432",
        "admin:${PGPASS}@db:5432/shop",
        r"SERVICE=admin:\${S3_KEY_ID}@db:5432",
        "admin:<password>@db.example.com:5432",
        "admin:********@db.example.com:5432",
        "admin:%s@db.example.com",
        "admin:@db.example.com:5432",
        "write it as ...://user:pass@host.example.com",
        "admin@db.example.com:5432",
    ],
)
def test_what_only_looks_like_a_login_stays(text):
    assert redact(text) == text


@pytest.mark.parametrize(
    "part",
    ["a:b", "a:b,", "a:b@", "a:b@h ", "a:1,@h:80,", "@h:80", "a:Zk!9qLm2@h.example ", "a:b@h.example,",
     "@a.b.c", "a.", "a:'", ":@", "\\n:"],
)  # fmt: skip
def test_logins_scan_in_linear_time(part):
    _scales_linearly(lambda n: part * n + "@db.example.com", 4_000)
