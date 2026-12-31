"""What is this machine, what is the user's network, and what is neither (``mempalace.egress``)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_paths import link_to_nowhere

from mempalace import egress
from mempalace.egress import EXTERNAL, PRIVATE_NETWORK, THIS_MACHINE


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """Writes ``config.json`` of a config folder that the process uses; gives its path."""
    folder = tmp_path / "settings"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    path = folder / "config.json"

    def write(content=None, **values):
        # At once, as a server that runs may read it meanwhile, and half a file is "deny".
        new = folder / "new.json"
        new.write_text(json.dumps(values) if content is None else content, encoding="utf-8")
        os.replace(new, path)
        return path

    write.path = path
    return write


@pytest.fixture
def resolver(monkeypatch):
    """A resolver that knows the names in ``answers`` and keeps every name it was asked for.

    An answer is an address, or ``(address, scope id)`` as a link-local one has it. A numeric
    address goes to the real function, which asks nobody.
    """
    answers, asked = {}, []
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            return real(host, port, *args, **kwargs)
        asked.append(host)
        if not answers.get(host):
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        found = []
        for answer in answers[host]:
            address, scope = answer if isinstance(answer, tuple) else (answer, 0)
            six = ":" in address
            sockaddr = (address, port or 0, 0, scope) if six else (address, port or 0)
            family = socket.AF_INET6 if six else socket.AF_INET
            found.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return found

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return SimpleNamespace(answers=answers, asked=asked)


def _said(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "mempalace.egress"]


# ── Addresses ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "address, where",
    [
        ("127.0.0.1", THIS_MACHINE),
        ("127.255.255.254", THIS_MACHINE),
        ("::1", THIS_MACHINE),
        ("::1%lo", THIS_MACHINE),
        ("0.0.0.0", THIS_MACHINE),
        ("::", THIS_MACHINE),
        ("::ffff:127.0.0.1", THIS_MACHINE),
        ("::ffff:0.0.0.0", THIS_MACHINE),
        ("10.0.0.1", PRIVATE_NETWORK),
        ("10.255.255.255", PRIVATE_NETWORK),
        ("172.16.0.1", PRIVATE_NETWORK),
        ("172.31.255.254", PRIVATE_NETWORK),
        ("192.168.1.255", PRIVATE_NETWORK),
        ("169.254.169.254", PRIVATE_NETWORK),
        ("100.64.0.1", PRIVATE_NETWORK),
        ("100.127.255.254", PRIVATE_NETWORK),
        ("fd00::5", PRIVATE_NETWORK),
        ("fc00::1", PRIVATE_NETWORK),
        ("fe80::1", PRIVATE_NETWORK),
        ("fe80::1%eth0", PRIVATE_NETWORK),
        ("::ffff:10.0.0.1", PRIVATE_NETWORK),
        ("8.8.8.8", EXTERNAL),
        ("::ffff:8.8.8.8", EXTERNAL),
        ("2606:4700:4700::1111", EXTERNAL),
        ("11.0.0.1", EXTERNAL),
        ("172.15.255.255", EXTERNAL),
        ("172.32.0.1", EXTERNAL),
        ("192.169.0.1", EXTERNAL),
        ("100.63.255.255", EXTERNAL),
        ("100.128.0.1", EXTERNAL),
        ("0.1.2.3", EXTERNAL),
        # Forms that carry an IPv4 address, whichever it is.
        ("2002:808:808::1", EXTERNAL),
        ("2002:a00:1::1", EXTERNAL),
        ("2002:7f00:1::1", EXTERNAL),
        ("2001:0:4136:e378:8000:63bf:f7f7:f7f7", EXTERNAL),
        ("64:ff9b::a00:1", EXTERNAL),
        ("64:ff9b::7f00:1", EXTERNAL),
        ("64:ff9b:1::808:808", EXTERNAL),
        ("::ffff:0:a00:1", EXTERNAL),
        ("::10.0.0.1", EXTERNAL),
        ("::127.0.0.1", EXTERNAL),
        # Reserved ranges that Python calls private, or that no network of the user's has.
        ("fec0::1", EXTERNAL),
        ("ff02::fb", EXTERNAL),
        ("2001:db8::1", EXTERNAL),
        ("192.0.0.8", EXTERNAL),
        ("192.0.2.1", EXTERNAL),
        ("198.18.0.1", EXTERNAL),
        ("224.0.0.251", EXTERNAL),
        ("240.0.0.1", EXTERNAL),
        ("255.255.255.255", EXTERNAL),
    ],
)
def test_an_address_is_judged_by_an_explicit_list(address, where):
    host = f"[{address}]" if ":" in address else address
    assert egress.judge(f"http://{host}:8080/v1").where == where


@pytest.mark.parametrize(
    "written, address, where",
    [
        ("127.1", "127.0.0.1", THIS_MACHINE),
        ("0177.0.0.1", "127.0.0.1", THIS_MACHINE),
        ("2130706433", "127.0.0.1", THIS_MACHINE),
        ("0x7f.1", "127.0.0.1", THIS_MACHINE),
        ("１２７.0.0.1", "127.0.0.1", THIS_MACHINE),
        ("10.0.0.010", "10.0.0.8", PRIVATE_NETWORK),
        ("010.0.0.1", None, EXTERNAL),  # 8.0.0.1
        ("134744072", None, EXTERNAL),  # 8.8.8.8
        ("0x08080808", None, EXTERNAL),
    ],
)
def test_an_address_is_read_as_the_resolver_reads_it(written, address, where):
    judged = egress.judge(f"http://{written}:80/")
    assert judged.where == where
    assert judged.addresses == ((address,) if address else ())


# ── URLs ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url, where",
    [
        ("http://localhost:11434", THIS_MACHINE),
        ("HTTP://LOCALHOST./v1", THIS_MACHINE),
        ("https://[::1]:8443/", THIS_MACHINE),
        ("https://api.openai.com/v1", EXTERNAL),
        ("http://localhost.evil.example/", EXTERNAL),
        ("http://10.example.com/", EXTERNAL),
        ("http://8.8.8.8.:80", EXTERNAL),
        ("http://evil.example#@localhost/", EXTERNAL),
        ("http://localhost@evil.example/", EXTERNAL),
        ("http://evil.example\\@localhost/", EXTERNAL),
        ("http://127.0.0.1\t.evil.example/v1", EXTERNAL),
        # Not an address of a web server, or not one that can be read.
        ("localhost:11434", EXTERNAL),
        ("127.0.0.1:11434", EXTERNAL),
        ("//localhost/v1", EXTERNAL),
        ("file:///etc/hostname", EXTERNAL),
        ("ftp://localhost/x", EXTERNAL),
        # Postgres and Milvus, as their backends write a server.
        ("postgresql://localhost:5432", THIS_MACHINE),
        ("postgresql://10.0.0.5", PRIVATE_NETWORK),
        ("tcp://[::1]:19530", THIS_MACHINE),
        ("tcp://db.example.com:19530", EXTERNAL),
        ("https:///v1", EXTERNAL),
        ("http://[::1", EXTERNAL),
        ("http://localhost:port/", EXTERNAL),
        ("http://localhost../", EXTERNAL),
        ("http://127.0.0.1 x/", EXTERNAL),
        # The parser drops these characters, or leaves them to the library that connects.
        ("ht\ttp://127.0.0.1/", EXTERNAL),
        ("http://local\nhost/", EXTERNAL),
        ("http://localhost\r\n/v1", EXTERNAL),
        ("\x00http://localhost/", EXTERNAL),
        ("\x01http://localhost/", EXTERNAL),
        ("http://localhost/a b", EXTERNAL),
        ("http://localhost/\x7f", EXTERNAL),
        # urllib and gRPC decode it, and would connect to another host than the one read here.
        ("http://%31%30.9.0.9/", EXTERNAL),
        ("http://%6cocalhost/", EXTERNAL),
        # Around an address white space means nothing to anyone.
        (" http://localhost:11434/v1\n", THIS_MACHINE),
        ("http://[fe80::1%25eth0]/", PRIVATE_NETWORK),
        ("", EXTERNAL),
        (None, EXTERNAL),
    ],
)
def test_a_url_is_judged_by_the_host_a_request_would_go_to(url, where):
    assert egress.judge(url).where == where


def test_localhost_is_both_loopback_addresses_and_no_resolver_is_asked(resolver):
    assert egress.judge("http://localhost:11434").addresses == ("127.0.0.1", "::1")
    assert resolver.asked == []


@pytest.mark.parametrize(
    "url", ["http://me:hunter2", "http://[hunter2", "http://hunter2\\@x/", "http://hunter2 x/"]
)
def test_the_error_for_a_bad_address_repeats_nothing_of_it(url):
    """``urlsplit`` names what it took for the port, which can be a password."""
    with pytest.raises(ValueError, match="^the address cannot be read$") as caught:
        egress.check_address(url)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


@pytest.mark.resolves_dns
@pytest.mark.parametrize("url", ["http://%62ox:80/", "http://b\tox:80/", "http://box:80/a b"])
def test_no_resolver_is_asked_about_an_address_that_cannot_be_read(settings, resolver, url):
    """Nor does an entry in the list allow it: the host that is listed may not be the one that a
    library reads there."""
    settings(egress_hosts=["box", "http://box"])
    resolver.answers.update({"%62ox": ["10.0.0.5"], "box": ["10.0.0.5"]})
    assert egress.judge(url) == egress.Destination(EXTERNAL)
    assert not egress.listed(url) and not egress.names_a_server(url)
    assert resolver.asked == []


@pytest.mark.parametrize("url", ["postgresql://localhost:5432", "tcp://localhost:19530"])
def test_a_request_is_only_made_to_the_address_of_a_web_server(url):
    with pytest.raises(ValueError, match="must start with http:// or https://"):
        egress.check_address(url)


# ── Names ────────────────────────────────────────────────────────────────


@pytest.mark.resolves_dns
@pytest.mark.parametrize("name", ["gpu-box", "studio.local", "host.docker.internal"])
def test_a_name_of_the_local_network_is_judged_by_its_addresses(resolver, name):
    resolver.answers[name] = ["192.168.1.20"]
    assert egress.judge(f"http://{name}:8000")[:2] == (PRIVATE_NETWORK, ("192.168.1.20",))


@pytest.mark.resolves_dns
def test_a_short_name_that_is_public_or_unknown_is_external(resolver):
    resolver.answers["llm"] = ["8.8.8.8"]
    assert egress.judge("http://llm:8000")[:2] == (EXTERNAL, ())
    assert egress.judge("http://nowhere:8000")[:2] == (EXTERNAL, ())


@pytest.mark.resolves_dns
def test_a_short_name_with_a_public_address_too_keeps_only_the_private_ones(resolver):
    resolver.answers["nas"] = ["2001:4860::1", "192.168.1.9", "fd00::9"]
    assert egress.judge("http://nas:80")[:2] == (PRIVATE_NETWORK, ("192.168.1.9", "fd00::9"))


@pytest.mark.resolves_dns
def test_a_name_of_this_machine_is_this_machine_only_if_all_its_addresses_are(resolver):
    resolver.answers.update({"me": ["127.0.1.1", "::1"], "both": ["127.0.1.1", "10.0.0.4"]})
    assert egress.judge("http://me:80").where == THIS_MACHINE
    assert egress.judge("http://both:80").where == PRIVATE_NETWORK


@pytest.mark.resolves_dns
def test_a_link_local_answer_keeps_its_interface(resolver):
    """Without the scope id a connection to it has nowhere to go."""
    resolver.answers["printer.local"] = [("fe80::7", 3)]
    assert egress.judge("http://printer.local:80").addresses == ("fe80::7%3",)


@pytest.mark.resolves_dns
def test_an_address_the_resolver_gives_twice_is_tried_once(resolver):
    resolver.answers["nas"] = ["10.0.0.9", "10.0.0.8", "10.0.0.9"]
    assert egress.judge("http://nas:80").addresses == ("10.0.0.9", "10.0.0.8")


@pytest.mark.resolves_dns
def test_a_name_is_looked_up_with_its_trailing_dot(resolver):
    resolver.answers.update({"gpu-box": ["192.168.1.20"], "gpu-box.": ["8.8.8.8"]})
    assert egress.judge("http://gpu-box.:80").where == EXTERNAL
    assert resolver.asked == ["gpu-box."]


@pytest.mark.resolves_dns
@pytest.mark.parametrize("name", ["gpu.tail1.ts.net", "gpu.notlocal"])
def test_a_full_name_is_external_and_nobody_is_asked_for_it(resolver, settings, name):
    settings(egress_policy="ask")
    resolver.answers[name] = ["100.101.102.103"]
    assert egress.judge(f"https://{name}/v1").where == EXTERNAL
    assert resolver.asked == []


@pytest.mark.resolves_dns
def test_a_full_name_in_egress_hosts_with_only_private_addresses_is_the_private_network(
    resolver, settings
):
    settings(egress_hosts=["gpu.tail1.ts.net"])
    resolver.answers["gpu.tail1.ts.net"] = ["100.101.102.103", "fd7a::3"]
    judged = egress.judge("https://gpu.tail1.ts.net/v1")
    assert judged[:2] == (PRIVATE_NETWORK, ("100.101.102.103", "fd7a::3"))


@pytest.mark.resolves_dns
def test_a_full_name_in_egress_hosts_with_one_public_address_is_external(resolver, settings):
    settings(egress_hosts=["nas.example.org"])
    resolver.answers["nas.example.org"] = ["10.0.0.5", "8.8.8.8"]
    assert egress.judge("https://nas.example.org/")[:2] == (EXTERNAL, ())


@pytest.mark.resolves_dns
def test_a_name_is_looked_up_once_in_a_process(resolver):
    resolver.answers["gpu-box"] = ["192.168.1.20"]
    for path in ("/api/tags", "/api/chat"):
        egress.judge(f"http://gpu-box:8000{path}")
    resolver.answers["gpu-box"] = ["8.8.8.8"]
    assert egress.judge("http://GPU-box:9000").addresses == ("192.168.1.20",)
    assert resolver.asked == ["gpu-box"]


@pytest.mark.resolves_dns
def test_a_name_that_was_not_found_is_looked_up_again(resolver):
    """The network of a laptop can come up after the server."""
    assert egress.judge("http://gpu-box:80").where == EXTERNAL
    resolver.answers["gpu-box"] = ["192.168.1.20"]
    assert egress.judge("http://gpu-box:80").where == PRIVATE_NETWORK


# ── egress_hosts ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "entry, url, listed",
    [
        ("api.example.com", "https://api.example.com/v1", True),
        ("api.example.com", "https://api.example.com:8443/v1", True),
        ("API.Example.com.", "https://api.example.COM./v1", True),
        ("api.example.com", "https://x.api.example.com/v1", False),
        ("api.example.com", "https://example.com/v1", False),
        ("api.example.com", "https://api.example.com.evil.example/", False),
        ("api.example.com:8443", "https://api.example.com:8443/v1", True),
        ("api.example.com:8443", "https://api.example.com/v1", False),
        ("api.example.com:443", "https://api.example.com/v1", True),
        ("api.example.com:80", "http://api.example.com/v1", True),
        ("http://api.example.com", "https://api.example.com/v1", True),
        ("http://api.example.com:8000", "http://api.example.com:8000/v1", True),
        ("http://api.example.com:8000", "http://api.example.com/v1", False),
        ("bücher.example", "https://xn--bcher-kva.example/", True),
        ("xn--bcher-kva.example", "https://BÜCHER.example/", True),
        ("[FD00::0:5]", "http://[fd00::5]:80/", True),
        ("[fd00::5]:80", "http://[fd00:0::5]/", True),
        ("10.0.0.5", "http://10.0.0.5:9000/", True),
        # As it is written, not by the address it means.
        ("127.0.0.1", "http://127.1/", False),
        ("backend:8000", "http://backend:8000/", True),
        ("backend:qdrant", "http://backend/", False),
        ("source:slack", "http://slack/", False),
    ],
)
def test_an_entry_names_a_host_as_it_is_written(settings, entry, url, listed):
    settings(egress_hosts=[entry])
    assert egress.listed(url) is listed


@pytest.mark.parametrize(
    "entry, url, allowed",
    [
        ("gpu.example.com", "http://gpu.example.com/", False),
        ("http://gpu.example.com", "http://gpu.example.com:8000/", True),
        ("HTTP://gpu.example.com:8000", "http://gpu.example.com:8000/", True),
        ("http://gpu.example.com:8000", "http://gpu.example.com/", False),
    ],
)
def test_only_an_http_entry_allows_what_is_not_encrypted(settings, entry, url, allowed):
    settings(egress_hosts=[entry])
    assert egress.listed(url, unencrypted=True) is allowed


@pytest.mark.parametrize(
    "entry, name, listed",
    [
        ("backend:lancedb", "backend:lancedb", True),
        ("source:slack", "source:slack", True),
        ("source:slack", "backend:slack", False),
        ("lancedb", "backend:lancedb", False),
        ("backend:lancedb", "backend:lance", False),
    ],
)
def test_an_entry_can_name_an_add_on(settings, entry, name, listed):
    settings(egress_hosts=[entry])
    assert egress.add_on_listed(name) is listed


@pytest.mark.parametrize(
    "entry",
    [
        "https://api.example.com",
        "http://api.example.com/",
        "http://api.example.com/v1",
        "api.example.com/v1",
        "http://api.example.com?x=1",
        "http://api.example.com#x",
        "http://me:hunter2@api.example.com",
        "me@api.example.com",
        "*.example.com",
        "*",
        "api.example.com:",
        "api.example.com:0",
        "api.example.com:65536",
        "api.example.com:http",
        "api.example.com:٣",
        "fd00::5",
        "[fd00::5",
        "[api.example.com]",
        "[fe80::1%eth0 x]",
        "backend:lance db",
        "backend:lance/x",
        "api.example.com other",
        " api.example.com",
        "api..example.com",
        "ftp://api.example.com",
        "backend:",
        "source:",
        "http://",
        "",
        ".",
        7,
        None,
        ["api.example.com"],
    ],
)
def test_an_entry_that_cannot_be_read_is_left_out_with_one_warning(settings, caplog, entry):
    settings(egress_hosts=[entry, "ok.example"])
    urls = ("https://api.example.com/v1", "http://api.example.com/v1", "http://[fd00::5]/")
    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            assert [egress.listed(url) for url in urls] == [False, False, False]
        assert egress.listed("https://ok.example/")
        settings(egress_hosts=[entry, "ok.example"], again=True)
        assert egress.listed("https://ok.example/")
    (line,) = _said(caplog)
    assert "entry 1 of egress_hosts" in line
    assert "hunter2" not in line


@pytest.mark.parametrize("value", ["api.example.com", {"api.example.com": True}, 5, None])
def test_egress_hosts_that_is_not_a_list_allows_nothing(settings, caplog, value):
    settings(egress_hosts=value)
    with caplog.at_level(logging.WARNING):
        assert not egress.listed("https://api.example.com/v1")
        assert not egress.listed("https://api.example.com/v1")
    (line,) = _said(caplog)
    assert "egress_hosts" in line and "list" in line


# ── The level ────────────────────────────────────────────────────────────


def test_the_default_level_is_ask(settings):
    assert egress.policy().level == "ask"
    settings(palace_path="/x")
    assert egress.policy().level == "ask"


@pytest.mark.parametrize("level", ["ask", "local-only", "deny"])
def test_config_json_sets_the_level(settings, level):
    settings(egress_policy=level)
    assert egress.policy().level == level


@pytest.mark.parametrize(
    "config, variable, level",
    [
        ("ask", "deny", "deny"),
        ("ask", "local-only", "local-only"),
        ("local-only", "deny", "deny"),
        ("local-only", "ask", "local-only"),
        ("deny", "ask", "deny"),
        ("deny", "local-only", "deny"),
        (None, "deny", "deny"),
        ("deny", " ", "deny"),
        ("ask", "", "ask"),
    ],
)
def test_the_variable_only_tightens(settings, monkeypatch, config, variable, level):
    if config:
        settings(egress_policy=config)
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", variable)
    assert egress.policy().level == level


@pytest.mark.parametrize("value", ["allow", "Ask", "ASK", "ask ", "local_only", "", 0, False, None])
def test_an_unknown_level_in_config_json_is_deny_with_one_warning(settings, caplog, value):
    settings(egress_policy=value)
    with caplog.at_level(logging.WARNING):
        assert [egress.policy().level for _ in range(3)] == ["deny"] * 3
    (line,) = _said(caplog)
    assert "egress_policy" in line and "deny" in line


@pytest.mark.parametrize("value", ["allow", "off", "Ask"])
def test_an_unknown_level_in_the_variable_is_deny_with_one_warning(
    settings, monkeypatch, caplog, value
):
    settings(egress_policy="ask")
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", value)
    with caplog.at_level(logging.WARNING):
        assert [egress.policy().level for _ in range(3)] == ["deny"] * 3
    (line,) = _said(caplog)
    assert "MEMPALACE_EGRESS_POLICY" in line


@pytest.mark.parametrize("content", ['{"egress_policy": "ask"', "[]", "null", "\udcff"])
def test_a_config_json_that_does_not_parse_is_deny(settings, content):
    settings.path.write_bytes(content.encode("utf-8", "surrogateescape"))
    assert egress.policy().level == "deny"


def test_a_config_json_that_cannot_be_read_is_deny_and_lists_no_host(settings):
    settings.path.mkdir()
    assert egress.policy().level == "deny"
    assert not egress.listed("https://api.example.com/")


def test_a_change_of_config_json_counts_from_the_next_call(settings):
    settings(egress_policy="ask", egress_hosts=["a.example"])
    assert egress.policy().level == "ask" and egress.listed("https://a.example/")
    settings(egress_policy="deny", egress_hosts=["bb.example"])
    assert egress.policy().level == "deny"
    assert not egress.listed("https://a.example/") and egress.listed("https://bb.example/")


@pytest.mark.parametrize("key", ["egress-policy", "egressPolicy", "egress", "EGRESS_POLICY"])
def test_a_misspelled_key_gives_one_warning(settings, caplog, key):
    with caplog.at_level(logging.WARNING):
        for hosts in ([], ["a.example"]):
            settings(**{key: "deny", "egress_hosts": hosts})
            egress.policy()
    (line,) = _said(caplog)
    assert repr(key) in line


# ── What the status says ─────────────────────────────────────────────────


def test_the_status_names_the_level_and_the_file_it_came_from(settings, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    settings(egress_policy="local-only")
    path = os.path.join("~", "settings", "config.json")
    assert egress.status_line().startswith(f'Network: egress_policy "local-only" ({path}).')


def test_the_status_says_that_there_is_no_file(settings):
    line = egress.status_line()
    assert line.startswith('Network: egress_policy "ask" (default, no config.json in ')
    assert str(settings.path.parent) in line


def test_the_status_says_that_the_file_does_not_set_the_level(settings):
    path = settings(palace_path="/x")
    assert f'"ask" (default, not set in {path})' in egress.status_line()


def test_the_status_names_the_variable_and_what_the_file_says(settings, monkeypatch):
    path = settings(egress_policy="local-only")
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", "deny")
    assert f'"deny" (MEMPALACE_EGRESS_POLICY; "local-only" in {path})' in egress.status_line()
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", "ask")
    assert f'"local-only" ({path})' in egress.status_line()


def test_the_status_names_the_variable_and_that_no_file_sets_the_level(settings, monkeypatch):
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", "deny")
    folder = settings.path.parent
    assert f"(MEMPALACE_EGRESS_POLICY; no config.json in {folder})" in egress.status_line()
    path = settings(palace_path="/x")
    assert f"(MEMPALACE_EGRESS_POLICY; not set in {path})" in egress.status_line()


def test_the_status_says_why_the_level_is_deny_when_nobody_set_it(settings, monkeypatch):
    path = settings(egress_policy="allow")
    assert f'"deny" (unknown egress_policy in {path})' in egress.status_line()
    settings("{")
    assert f'"deny" ({path} cannot be read)' in egress.status_line()
    settings(egress_policy="ask")
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", "allow")
    assert '"deny" (unknown MEMPALACE_EGRESS_POLICY; ' in egress.status_line()


@pytest.mark.parametrize("link", ["config.json", "", ".."])
def test_settings_behind_a_link_that_leads_nowhere_are_deny(tmp_path, monkeypatch, caplog, link):
    """As on a disk that is not connected: they may say "deny", and nobody can tell."""
    path = tmp_path / "on" / "mempalace" / "config.json"
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(path.parent))
    assert egress.policy().level == "ask"
    link_to_nowhere(Path(os.path.normpath(path.parent / link)))
    # Seen by a process that runs, both when the disk goes and when it comes back.
    assert egress.policy().level == "deny"
    assert f'"deny" ({path} cannot be read)' in egress.status_line()
    assert [f"{path} cannot be read: egress_policy is deny"] == _said(caplog)
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", "ask")
    assert egress.policy().level == "deny"
    monkeypatch.delenv("MEMPALACE_EGRESS_POLICY")
    path.resolve().parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"egress_policy": "local-only"}', encoding="utf-8")
    assert egress.policy().level == "local-only"


@pytest.mark.parametrize("level", egress.LEVELS)
def test_the_status_is_one_sentence_at_every_level(settings, level):
    path = settings(egress_policy=level)
    assert egress.status_line() == f'Network: egress_policy "{level}" ({path}).'


# ── What a level allows ──────────────────────────────────────────────────

_HERE, _LAN, _OUT = "http://127.0.0.1:11434", "http://192.168.1.20:8000", "https://api.example.com"


@pytest.mark.parametrize(
    "level, url, allowed",
    [
        *(("ask", url, True) for url in (_HERE, _LAN, _OUT)),
        *(("local-only", url, url != _OUT) for url in (_HERE, _LAN, _OUT)),
        *(("deny", url, url == _HERE) for url in (_HERE, _LAN, _OUT)),
        ("deny", "http://localhost:8000", True),
        ("deny", "http://[::1]:8000", True),
        ("deny", "http://0.0.0.0:8000", True),
        ("deny", "http://169.254.169.254", False),
        ("local-only", "http://8.8.8.8", False),
        ("local-only", "http://[2002:a00:1::1]", False),
    ],
)
def test_a_level_allows_a_destination_or_refuses_it(settings, level, url, allowed):
    settings(egress_policy=level)
    if allowed:
        assert egress.admit(url, "embeddings") == egress.judge(url)
    else:
        with pytest.raises(egress.EgressRefused):
            egress.admit(url, "embeddings")


@pytest.mark.resolves_dns
@pytest.mark.parametrize("entry", ["listed.example", "http://listed.example"])
@pytest.mark.parametrize("level", ["local-only", "deny"])
def test_consent_to_an_external_host_counts_for_nothing_outside_ask(
    settings, resolver, level, entry
):
    resolver.answers["listed.example"] = ["8.8.8.8"]
    settings(egress_policy=level, egress_hosts=[entry])
    with pytest.raises(egress.EgressRefused):
        egress.admit("https://listed.example", "embeddings")


@pytest.mark.resolves_dns
@pytest.mark.parametrize("name", ["gpu-box", "nas.local", "host.docker.internal", "a.example"])
def test_in_deny_no_name_is_looked_up(resolver, settings, name):
    resolver.answers[name] = ["127.0.0.1"]
    settings(egress_policy="deny", egress_hosts=["a.example"])
    assert egress.judge(f"http://{name}:80").where == EXTERNAL
    with pytest.raises(egress.EgressRefused):
        egress.admit(f"http://{name}:80", "embeddings")
    assert resolver.asked == []


@pytest.mark.resolves_dns
def test_a_name_judged_before_the_level_became_deny_is_refused(resolver, settings):
    resolver.answers["gpu-box"] = ["192.168.1.20"]
    settings(egress_policy="local-only")
    assert egress.admit("http://gpu-box:80", "embeddings").addresses == ("192.168.1.20",)
    settings(egress_policy="deny")
    with pytest.raises(egress.EgressRefused):
        egress.admit("http://gpu-box:80", "embeddings")


@pytest.mark.resolves_dns
def test_a_name_that_is_looked_up_again_by_a_library_has_no_external_address(resolver, settings):
    """The library can pick any of them."""
    settings(egress_policy="local-only")
    resolver.answers.update(
        nas=["192.168.1.9", "8.8.8.8"], here=["127.0.1.1", "8.8.8.8"], box=["192.168.1.7"]
    )
    for name in ("nas", "here"):
        assert egress.admit(f"http://{name}:80", "x").addresses[0].startswith("1")
        with pytest.raises(egress.EgressRefused, match="external host"):
            egress.admit(f"http://{name}:80", "x", pinned=False)
    assert egress.admit("http://box:80", "x", pinned=False).addresses == ("192.168.1.7",)
    settings(egress_policy="ask")
    assert egress.admit("http://nas:80", "x", pinned=False).where == PRIVATE_NETWORK


@pytest.mark.resolves_dns
def test_a_name_whose_connection_failed_is_looked_up_again(resolver):
    """For a library that connects by itself."""
    resolver.answers["db"] = ["192.168.1.20"]
    judged = egress.judge("postgresql://db:5432")
    resolver.answers["db"] = ["192.168.1.30"]
    assert egress.judge("postgresql://db:5432").addresses == ("192.168.1.20",)
    egress.did_not_answer(judged)
    egress.did_not_answer(egress.judge("postgresql://10.0.0.1:5432"))
    assert egress.judge("postgresql://db:5432").addresses == ("192.168.1.30",)


def test_what_holds_changes_with_each_setting_that_a_verdict_depends_on(settings, monkeypatch):
    settings(egress_policy="ask", backend="qdrant")
    seen = [egress.in_force()]
    settings(egress_policy="ask", backend="chroma")
    assert egress.in_force() == seen[0]
    for change in (
        {"egress_policy": "local-only"},
        {"egress_policy": "local-only", "egress_hosts": ["db.example.com"]},
        {"egress_policy": "local-only", "egress_hosts": ["db.example.com", "backend:acme"]},
    ):
        settings(**change)
        assert egress.in_force() not in seen
        seen.append(egress.in_force())
    monkeypatch.setenv(egress.POLICY_ENV, "deny")
    assert egress.in_force() not in seen


def test_a_refusal_names_what_was_refused_where_and_the_level(settings):
    settings(egress_policy="deny")
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit("https://user:pw@api.example.com/v1?key=k", "embeddings")
    assert str(refused.value) == (
        "Refused: embeddings to https://api.example.com "
        '(external host, egress_policy "deny", which is a setting of the user).'
    )


@pytest.mark.parametrize("level, url", [("deny", _LAN), ("deny", "http://gpu-box"), ("deny", _OUT)])
def test_the_text_of_a_refusal_is_no_instruction_for_an_agent(settings, level, url):
    """It reaches an agent through a tool result, and an agent can often write files."""
    path = settings(egress_policy=level)
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit(url, "embeddings")
    for instruction in ("config.json", str(path), "egress_hosts", "local-only", "ask", "127.0.0.1"):
        assert instruction not in str(refused.value)
    assert str(path) in refused.value.remedy


@pytest.mark.parametrize(
    "level, url, remedy",
    [
        (
            "deny",
            _LAN,
            '"local-only" allows the private network. For this machine, write 127.0.0.1.',
        ),
        ("deny", "http://gpu-box", "Names are not looked up at this level: write the address."),
        ("deny", _OUT, 'Only "ask" allows an external host.'),
        ("local-only", "https://8.8.8.8", 'Only "ask" allows an external host.'),
    ],
)
def test_the_remedy_says_what_would_allow_it_and_where_the_level_is_set(
    settings, level, url, remedy
):
    path = settings(egress_policy=level)
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit(url, "embeddings")
    assert refused.value.remedy == f"{remedy} The level comes from {path}."


def test_a_full_name_that_is_private_only_by_its_addresses_can_be_listed(settings):
    settings(egress_policy="local-only")
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit("http://gpu-box.tail1234.ts.net:8000", "embeddings")
    assert "egress_hosts" in refused.value.remedy
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit("https://8.8.8.8", "embeddings")
    assert "egress_hosts" not in refused.value.remedy


def test_a_refusal_is_a_failed_connection(settings):
    """Whoever waits for a server that is not there has to do with it as with one of those."""
    settings(egress_policy="deny")
    with pytest.raises(OSError):
        egress.admit(_OUT, "embeddings")


def test_what_no_address_is_judged_for_is_refused_outside_ask(settings):
    settings(egress_policy="ask")
    egress.refuse_outside_ask("the pgvector backend", "because")
    for level in ("local-only", "deny"):
        path = settings(egress_policy=level)
        with pytest.raises(egress.EgressRefused) as refused:
            egress.refuse_outside_ask("the pgvector backend", "Its connections are not judged yet.")
        assert str(refused.value) == (
            f'Refused: the pgvector backend (egress_policy "{level}", which is a setting of the user).'
        )
        assert refused.value.remedy == (
            f'Its connections are not judged yet. Only "ask" allows it. The level comes from {path}.'
        )


# ── A server that would do the work ──────────────────────────────────────


@pytest.mark.parametrize(
    "own, theirs, refused",
    [
        *(("ask", theirs, False) for theirs in (None, "ask", "local-only", "deny")),
        ("local-only", "ask", True),
        ("local-only", "local-only", False),
        ("local-only", "deny", False),
        ("deny", "ask", True),
        ("deny", "local-only", True),
        ("deny", "deny", False),
        # A version that knows no level, and a level that this one does not know.
        ("deny", None, True),
        ("local-only", None, True),
        ("deny", "allow", True),
    ],
)
def test_no_work_goes_to_a_server_with_a_looser_level(settings, own, theirs, refused):
    path = settings(egress_policy=own)
    if not refused:
        egress.check_server(theirs, "the palace hub")
        return
    with pytest.raises(egress.EgressRefused) as raised:
        egress.check_server(theirs, "the palace hub")
    said = (
        f'the palace hub with "{theirs}"' if theirs in egress.LEVELS else "the palace hub with none"
    )
    assert f'"{own}"' in str(raised.value) and said in str(raised.value)
    assert "Restart the palace hub" in raised.value.remedy
    assert str(path) in raised.value.remedy and str(path) not in str(raised.value)


# ── Who can reach a server ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "bind", ["127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost", "LOCALHOST", "::ffff:127.0.0.1"]
)
def test_only_loopback_is_out_of_reach_of_other_machines(bind):
    assert not egress.reaches_other_machines(bind)


@pytest.mark.parametrize(
    "bind",
    [
        *("0.0.0.0", "::", "[::]", "0", "", None),
        *("192.168.1.20", "100.101.102.103", "fe80::1", "127.0.0.1 x"),
    ],
)
def test_every_other_bind_address_is_within_reach(bind):
    """``0.0.0.0`` is this machine as a destination, and every network card as a bind address."""
    assert egress.reaches_other_machines(bind)


def test_a_name_to_bind_to_is_within_reach_and_not_looked_up(resolver):
    resolver.answers["my-laptop"] = ["127.0.1.1"]
    assert egress.reaches_other_machines("my-laptop")
    assert resolver.asked == []


@pytest.mark.parametrize(
    "level, bind, published, refused",
    [
        ("ask", "203.0.113.5", True, None),
        ("local-only", "127.0.0.1", False, None),
        ("local-only", "0.0.0.0", False, None),  # each client is judged
        ("local-only", "::", False, None),
        ("local-only", None, False, None),
        ("local-only", "192.168.1.20", False, None),
        ("local-only", "[fe80::1%2]", False, None),
        ("local-only", "my-laptop", False, None),  # judged by the address it gets
        ("local-only", " 203.0.113.5 ", False, "external host"),
        ("local-only", "[2001:db8::5]", False, "external host"),
        ("local-only", "::ffff:8.8.8.8", False, "external host"),
        ("local-only", "127.0.0.1", True, "a proxy publishes"),
        ("local-only", "203.0.113.5", True, "a proxy publishes"),
        ("deny", "127.0.0.1", False, None),
        ("deny", "0.0.0.0", False, "other machines can reach"),
        ("deny", "192.168.1.20", False, "other machines can reach"),
        ("deny", "203.0.113.5", False, "other machines can reach"),
        ("deny", "my-laptop", False, "other machines can reach"),
        ("deny", "127.0.0.1", True, "a proxy publishes"),
    ],
)
def test_where_a_server_may_listen(settings, resolver, level, bind, published, refused):
    path = settings(egress_policy=level)
    if refused is None:
        egress.check_listener(bind, published)
    else:
        with pytest.raises(egress.EgressRefused, match=refused) as raised:
            egress.check_listener(bind, published)
        assert f'"{level}"' in str(raised.value) and str(path) not in str(raised.value)
        assert str(path) in raised.value.remedy
        allows = '"local-only" allows' if refused.startswith("other") else 'Only "ask" allows'
        assert allows in raised.value.remedy
    assert resolver.asked == []


@pytest.mark.parametrize(
    "level, client, remote, proxied, refused",
    [
        ("ask", "203.0.113.9", True, True, None),
        ("local-only", "127.0.0.1", False, False, None),
        ("local-only", "127.0.0.1", True, False, None),
        ("local-only", "192.168.1.20", True, False, None),
        ("local-only", "192.168.1.20", True, True, "an answer through a proxy"),
        ("local-only", "127.0.0.1", False, True, "an answer through a proxy"),
        ("local-only", "203.0.113.9", True, False, "an answer to 203.0.113.9 .external host"),
        ("local-only", "203.0.113.9", False, False, "an answer to 203.0.113.9 .external host"),
        ("local-only", "", False, False, "external host"),
        ("deny", "127.0.0.1", False, False, None),
        ("deny", "127.0.0.1", True, False, "an answer to another machine"),
    ],
)
def test_which_client_a_server_may_answer(settings, level, client, remote, proxied, refused):
    path = settings(egress_policy=level)
    if refused is None:
        egress.check_client(client, remote=remote, proxied=proxied)
        return
    with pytest.raises(egress.EgressRefused, match=refused) as raised:
        egress.check_client(client, remote=remote, proxied=proxied)
    assert f'"{level}"' in str(raised.value) and str(path) not in str(raised.value)
