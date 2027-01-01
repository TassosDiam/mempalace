"""
logsync.py — Anti-entropy sync engine for the logstream (RFC 004 step 0)

Pull-based convergence between palace replicas: diff version vectors, pull
missing per-origin op ranges (artifacts first, so referenced ids never
dangle), fold with the idempotent apply primitives. Each replica pulls from
its peers; two replicas pulling from each other converge without any push
path or coordinator.

Transport for the pilot rides the RFC 004 transport seam's `request` shape over
plain HTTPS (Tailscale or any mutually-reachable network) using the peer's
hub bearer token. Peers are configured in ``peers.json`` in the palace dir:

    {
      "peers": [
        {"name": "windows", "url": "https://host.example.ts.net", "token": "..."}
      ]
    }

This module lives ABOVE the RFC 004 transport seam (mempalace/transport.py):
peers come from the transport's membership snapshot and every wire call goes
through its ``request``. Swapping the link (HTTPS bearer today, MeshGuard
next) never touches the sync logic here.

A peer is not trusted to have hidden its secrets. An event that holds one, or
names an artifact that does, is refused whole: rewritten, it would no longer be
the event that every other replica holds. It is written down without the secret
(``refused_ops`` in ``logstream.sqlite3``), the round goes on after it, and
:func:`retry_refused` asks for it again when the user has changed the rules.
The same goes for one that the detector cannot read, and for one whose id is
that of another event here. What a peer is given of this log is up to
``Logstream.served_page``.

No error repeats what a peer sent, whatever the settings: it is logged, and the
hub shows it to its other peers.
"""

import itertools
import logging
import os
from collections import Counter
from typing import NamedTuple, Optional

from ._net import url_origin
from ._once import first_time
from .config import connect_sqlite_read, strip_lone_surrogates
from .egress import Refused, with_remedy
from .logstream import (
    ID_TAKEN,
    LOGSTREAM_DB_FILENAME,
    MAX_ORIGIN_SEQ,
    UNREADABLE,
    RefusedOp,
    could_be_refused_op,
)
from .paths import home_as_tilde
from .redact_gates import Unreadable, output_enabled, rules_fingerprint, secret_kinds
from .replica import REPLICA_FILENAME, get_replica_id
from .transport import (
    PEERS_FILENAME,
    TransportError,
    TransportRefused,
    get_transport,
    http_request,
    load_peers,
    peer_token,
)

logger = logging.getLogger(__name__)

_PULL_BATCH = 500
# Pages pulled per origin in one round. A peer whose vector keeps promising
# more cannot hold the round open for ever; the next round carries on.
_MAX_BATCHES_PER_ORIGIN = 200
# How often in one round a peer is asked again that gave nothing for want of time to check what it
# has. Each time it can take JUDGE_SECONDS.
_MOST_WAITS = 12


def _sequence(value, what: str, url: str) -> int:
    """A sequence number a peer reported, or ``SyncPeerError``.

    The version vector and every served op come from the peer, so a value
    that is not a non-negative JSON-safe integer is the peer's fault, not a
    local one; it is reported for that peer and never compared.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ORIGIN_SEQ:
        raise SyncPeerError(f"{url}: {what} is not a sequence number")
    return value


# Historical names, kept so existing importers (replica_sync, CLI, tests)
# keep working: the error class moved below the seam with the wire code.
SyncPeerError = TransportError
__all__ = [
    "PEERS_FILENAME",
    "SyncPeerError",
    "kept_back_line",
    "load_peers",
    "name_of",
    "refusals_line",
    "retry_refused",
    "sync_all",
    "sync_with_peer",
]


def _peer_get(base_url: str, token: str, path: str, params: dict = None) -> dict:
    """Compat shim for raw url+token callers (replica_sync, CLI --peer)."""
    return http_request(base_url, token, path, params)


# ── What comes with the vector ───────────────────────────────────────────

# A peer describes itself and the replicas it knows. This hub stores that and hands it to its
# other peers, so only the fields it knows are kept, each with its type and within a limit.
_LONGEST_FIELD = 200
_MOST_ROLES = 16
_MOST_PROFILES = 1_000


def _is_name(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= _LONGEST_FIELD


def _is_clean(value) -> bool:
    """Whether the detector finds nothing in ``value``, and can read it."""
    try:
        return not secret_kinds(value)
    except Unreadable:
        return False


def _profile(said) -> Optional[dict]:
    """What is kept of a profile, or None: nothing of one that holds a secret."""
    if not isinstance(said, dict):
        return None
    kept = {key: said[key] for key in ("hardware", "advertised_at") if _is_name(said.get(key))}
    roles, drawers = said.get("roles"), said.get("drawers")
    if isinstance(roles, list) and len(roles) <= _MOST_ROLES and all(map(_is_name, roles)):
        kept["roles"] = roles
    if type(drawers) is int and 0 <= drawers <= MAX_ORIGIN_SEQ:
        kept["drawers"] = drawers
    if isinstance(said.get("accelerator"), dict):
        parts = said["accelerator"]
        kept["accelerator"] = {
            key: parts[key] for key in ("provider", "embedder") if _is_name(parts.get(key))
        }
    if not kept or not _is_clean(kept):
        return None
    # A field that is there and empty says that the peer does not know it either.
    unknown = [key for key in ("accelerator", "drawers") if key in said and said[key] is None]
    return {**kept, **dict.fromkeys(unknown)}


def _is_origin(name) -> bool:
    """Whether the id of a replica can be stored and handed on."""
    return _is_name(name) and _is_clean({"origin_replica": name})


class _Vector(NamedTuple):
    """What a peer says it holds, with the origins left out whose name holds a secret or cannot be
    read."""

    replica: str
    tops: dict
    left_out: int
    profile: Optional[dict]
    profiles: dict


def _ask_vector(url: str, token: str) -> _Vector:
    remote = _peer_get(url, token, "/sync/version_vector")
    if not isinstance(remote, dict):
        raise SyncPeerError(f"{url}: /sync/version_vector did not answer with an object")
    vector = remote.get("version_vector") or {}
    if not isinstance(vector, dict):
        raise SyncPeerError(f"{url}: version_vector is not an object")
    tops = {}
    for origin, top in vector.items():
        if not isinstance(origin, str) or not origin:
            raise SyncPeerError(f"{url}: version_vector has an origin without a name")
        if _is_clean({"origin_replica": origin}):
            tops[origin] = _sequence(top, "a value of version_vector", url)
    replica, profiles = remote.get("replica_id"), remote.get("profiles")
    relayed = {}
    if isinstance(profiles, dict):
        for origin, said in itertools.islice(profiles.items(), _MOST_PROFILES):
            profile = _profile(said)
            if profile and _is_origin(origin):
                relayed[origin] = profile
    return _Vector(
        replica if _is_origin(replica) else "?",
        tops,
        len(vector) - len(tops),
        _profile(remote.get("profile")),
        relayed,
    )


# ── A round ──────────────────────────────────────────────────────────────


class _Round:
    """What is taken from one peer, and what is refused."""

    def __init__(self, ls, url: str, token: str, name=None):
        self.ls, self.url, self.token = ls, url, token
        # For the register: the address of a peer can hold a password.
        self.name = strip_lone_surrogates(
            name if name and isinstance(name, str) else url_origin(url)
        )
        self.events = self.artifacts = self.refused = 0
        self.kinds: Counter = Counter()  # by event
        self.refusal: frozenset = frozenset()  # of the last event that was refused
        self.unfinished = False  # whether the peer has more, which this round did not wait for
        self._waits = 0
        self._refused_artifacts: dict = {}

    def ask(self, origin: str, after: int, limit: int) -> list:
        """The next events of ``origin`` after the sequence number ``after``.

        A peer checks what it has when it is asked for it. One that found nothing to give in its
        time says that there is more, and gets further with every request.
        """
        while True:
            page = _peer_get(
                self.url,
                self.token,
                "/sync/ops",
                {"origin": origin, "after": after, "limit": limit},
            )
            page = page if isinstance(page, dict) else {}
            batch = page.get("events") or []
            if not isinstance(batch, list):
                raise SyncPeerError(f"{self.url}: /sync/ops events is not a list")
            if batch or page.get("more") is not True:
                return batch
            if self._waits == _MOST_WAITS:
                self.unfinished = True
                return []
            self._waits += 1

    def number(self, event, after: int) -> int:
        """The sequence number of an event that was served after ``after``."""
        if not isinstance(event, dict):
            raise SyncPeerError(f"{self.url}: /sync/ops served an event that is not an object")
        # A page is asked for ops after ``after`` and must move past
        # it, or a peer that keeps serving the same page would hold
        # this round, and every peer behind it, for ever.
        seq = event.get("origin_seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= after:
            raise SyncPeerError(
                f"{self.url}: /sync/ops after {after} served origin_seq that is no number after it"
            )
        return seq

    def take(self, origin: str, event: dict) -> Optional[bool]:
        """Store an event after its artifacts. True when it was stored, False when it was here
        already, and None when it was refused and written in the register. An error names the
        number of the event, which :meth:`number` has checked."""
        seq = event["origin_seq"]
        try:
            # Before its artifacts, which can be megabytes that nothing will name.
            checked = self.ls.check_remote_event(event, expected_origin=origin)
            for artifact_id in checked["artifact_ids"]:
                self._take_artifact(artifact_id)
            stored = self.ls.store_remote_event(checked)
        except RefusedOp as exc:
            self.ls.record_refusal(origin, seq, event["id"], self.name, exc.kinds)
            self.refused += 1
            self.kinds.update(exc.kinds)
            self.refusal = exc.kinds
            return None
        except ValueError as exc:
            raise ValueError(f"event {seq}: {exc}") from None
        except TransportRefused:
            raise
        except TransportError as exc:
            failed = SyncPeerError(f"event {seq}: {exc}")
            failed.unanswered = exc.unanswered
            raise failed from None
        self.events += stored
        return stored

    def _take_artifact(self, artifact_id: str) -> None:
        if artifact_id in self._refused_artifacts:
            raise RefusedOp("remote artifact was refused", self._refused_artifacts[artifact_id])
        if self.ls.has_artifact(artifact_id):
            return
        answer = _peer_get(self.url, self.token, "/sync/artifact", {"id": artifact_id})
        artifact = answer.get("artifact") if isinstance(answer, dict) else None
        if not artifact:
            raise SyncPeerError(f"{self.url}: /sync/artifact answered without the artifact")
        try:
            self.artifacts += self.ls.apply_remote_artifact(artifact)
        except RefusedOp as exc:
            self._refused_artifacts[artifact_id] = exc.kinds
            raise


def sync_with_peer(ls, url: str, token: str = "", name: str = None) -> dict:
    """One anti-entropy round against one peer. Returns pull stats.

    Never partially applies an event: artifacts are fetched and folded
    before the event that references them, and every apply is idempotent,
    so a crash mid-round just means the next round re-pulls the tail.

    An event that holds a secret, that the detector cannot read or whose id is
    taken is refused, counted and passed by. When the detector does not work at
    all the round ends with its error and nothing is refused: what is refused
    is not asked for again. ``name`` is what the register calls the peer.
    """
    remote = _ask_vector(url, token)
    this = _Round(ls, url, token, name)
    try:
        per_origin = _pull(this, remote.tops)
    except BaseException:
        # Whoever asked gets no numbers, and no other round comes to these events again.
        _log_refusals(logging.WARNING, this, remote.left_out)
        raise
    _log_refusals(logging.INFO, this, remote.left_out)
    return {
        "peer_url": url,
        "peer_replica": remote.replica,
        "pulled_events": this.events,
        "pulled_artifacts": this.artifacts,
        "per_origin": per_origin,
        # Events not stored because they hold a secret, how many hold each
        # kind, and origins not pulled because their name does. A kind can
        # also be UNREADABLE or ID_TAKEN.
        "refused_events": this.refused,
        "refused_kinds": dict(this.kinds),
        "refused_origins": remote.left_out,
        # Whether the peer has events that this round did not wait for.
        "unfinished": this.unfinished,
        # The peer's vector at round start — consumers (the /sync/peers
        # estate endpoint, PalaceMind's mesh view) compute drift from it.
        "remote_version_vector": remote.tops,
        # Node-profile advertisement riding the same fetch: the peer's own
        # self-description plus profiles it relays for origins it knows
        # (absent from pre-profile peers — consumers treat None as unknown).
        "remote_profile": remote.profile,
        "remote_profiles": remote.profiles,
    }


def _pull(this: _Round, tops: dict) -> dict:
    """Take what each origin has beyond what was stored or refused here; how many events of each
    were stored."""
    ls = this.ls
    pulled = ls.pull_vector()
    per_origin = {}
    for origin, remote_top in tops.items():
        if origin == ls.replica_id:
            continue  # nobody knows more of our own ops than we do
        after = pulled.get(origin, 0)
        before = this.events
        batches = 0
        while after < remote_top:
            if batches == _MAX_BATCHES_PER_ORIGIN:
                this.unfinished = True
                break
            batches += 1
            batch = this.ask(origin, after, _PULL_BATCH)
            if not batch:
                break  # peer's vector promised more than it served; stop cleanly
            for event in batch:
                seq = this.number(event, after)
                this.take(origin, event)
                after = seq
        if this.events > before:
            per_origin[origin] = this.events - before
    return per_origin


def _log_refusals(level: int, this: _Round, origins: int) -> None:
    """Say what a round did not take. An event is refused once, but the name of an origin comes
    again with every vector."""
    name = _shown(this.name)
    if origins and not first_time("logstream origins refused", name, origins):
        origins = 0
    said = refusals_said(
        {"refused_events": this.refused, "refused_kinds": this.kinds, "refused_origins": origins}
    )
    if said:
        logger.log(level, "logstream sync with %s: %s", name, said)


def _shown(said) -> str:
    """An error or a name for the log and the state of the peers, without its secrets: both can
    hold the address of a peer, and the address a password. An error can also name a file. The
    names of machines stay: another machine is given this, and what answers an agent hides them."""
    from .redact import SecretPatternsUnavailable, error_text
    from .redact_gates import output_value

    try:
        text = error_text(said) if isinstance(said, Exception) else str(said)
        return output_value(home_as_tilde(text), personal=False)
    except SecretPatternsUnavailable as exc:
        return f"{type(said).__name__}, not shown: {error_text(exc)}"


def _failed(peer: dict, exc: Exception) -> dict:
    """What a round says of a peer that it ended for, once it is in the log."""
    name, why = name_of(peer), _shown(exc)
    stats = {"peer_name": name, "peer_url": peer.get("url"), "error": why}
    if isinstance(exc, Refused):
        # It stays refused in every round, so it is said once.
        stats["refused"] = True
        if first_time("logstream sync refused", name, why):
            logger.warning("logstream sync with %s: %s", name, with_remedy(exc))
    else:
        logger.warning("logstream sync with %s failed: %s", name, why)
    return stats


def name_of(peer: dict) -> str:
    """What a peer is called wherever it is spoken of; its address, without its secrets, when
    ``peers.json`` has no name for it."""
    return peer.get("name") or _shown(peer.get("url") or "?")


def sync_all(ls, palace_path: str, transport=None) -> list[dict]:
    """One round against every peer in the transport's membership snapshot;
    per-peer errors are reported, never raised — one dead peer must not
    block the others (R1: only convergence waits)."""
    transport = transport or get_transport(palace_path)
    results = []
    for peer in transport.peers():
        try:
            stats = sync_with_peer(ls, peer["url"], peer_token(peer), name=peer.get("name"))
            stats["peer_name"] = name_of(peer)
            results.append(stats)
        except Exception as exc:
            # Anything a peer can provoke, a malformed reply included, is
            # that peer's error: the round goes on to the next one.
            results.append(_failed(peer, exc))
    return results


# ── What was refused ─────────────────────────────────────────────────────


def retry_refused(ls, peers: list[dict]) -> dict:
    """Ask ``peers`` again for every event that was refused, after a change of the rules.

    The peer that served an event is asked first, and then the others. The event leaves the
    register when it is stored; one that is refused again stays, with the rules of now. A peer
    that answers with another event does not give this one, and one that does not answer, or not
    in time, is not asked for the rest.
    """
    rows = ls.refused_ops()
    reports, links = [], []
    for peer in peers if rows else ():
        report = {"peer_name": name_of(peer), "peer_url": peer.get("url"), "error": None}
        try:
            token = peer_token(peer)
            tops = _ask_vector(peer["url"], token).tops
            links.append((report, peer, _Round(ls, peer["url"], token, peer.get("name")), tops))
        except Exception as exc:
            report = _failed(peer, exc)
        reports.append(report)
    rounds = [link for _, _, link, _ in links]
    stored = refused = given_another = 0
    refused_kinds: Counter = Counter()
    for row in rows:
        origin, seq = row["origin"], row["origin_seq"]
        taken, another = False, False
        kinds: frozenset = frozenset()
        for asked in sorted(links, key=lambda li: li[2].name != row["peer"]):
            report, peer, link, tops = asked
            if tops.get(origin, 0) < seq:
                continue
            batch = None
            try:
                batch = link.ask(origin, seq - 1, 1)
                if link.unfinished:
                    links.remove(asked)
                if not batch or link.number(batch[0], seq - 1) != seq:
                    continue
                if not could_be_refused_op(row, batch[0]):
                    another = True
                    continue
                taken = link.take(origin, batch[0])
            except Exception as exc:
                report.update(_failed(peer, exc))
                if batch is None or getattr(exc, "unanswered", False):
                    links.remove(asked)
                continue
            if taken:
                break
            if taken is None:
                kinds = link.refusal
                if kinds != {ID_TAKEN}:  # or the next peer may have the right one
                    break
        if taken:
            stored += 1
            continue
        refused += bool(kinds)
        refused_kinds.update(kinds)
        given_another += another and not kinds
    return {
        "asked": len(rows),
        "stored": stored,
        "refused_events": refused,
        "refused_kinds": dict(refused_kinds),
        "not_given": len(rows) - stored - refused,
        # For how many of these a peer gave another event under the number.
        "given_another": given_another,
        "unfinished": any(link.unfinished for link in rounds),
        "peers": reports,
    }


def kinds_said(kinds: dict) -> str:
    """How many events hold each kind of secret, the most first."""
    return ", ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))


def refusals_said(stats: dict) -> str:
    """What a round refused, for a line about it; empty when it refused nothing."""
    parts = []
    if stats.get("refused_events"):
        parts.append(f"{stats['refused_events']} refused ({kinds_said(stats['refused_kinds'])})")
    if stats.get("refused_origins"):
        parts.append(f"{stats['refused_origins']} origin(s) refused for the name")
    return ", ".join(parts)


def _rows(palace_path: str, *queries: tuple) -> list:
    """What each query finds in the log of a palace. It makes no log: where there is none, or not
    these tables, or a fault that something else reports, each finds nothing."""
    nothing = [[] for _ in queries]
    if not palace_path:
        return nothing
    try:
        conn = connect_sqlite_read(
            os.path.join(os.path.expanduser(palace_path), LOGSTREAM_DB_FILENAME)
        )
        try:
            return [conn.execute(*query).fetchall() for query in queries]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return nothing


def refusals_line(palace_path: str) -> Optional[str]:
    """The line of ``mempalace status`` on what was refused, or None."""
    (rows,) = _rows(palace_path, ("SELECT kinds, rules FROM refused_ops",))
    if not rows:
        return None
    # A row has either one of these two or the rules that found a secret.
    alone = Counter(row[0] for row in rows)
    unreadable, taken = alone[UNREADABLE], alone[ID_TAKEN]
    parts = []
    if secret := len(rows) - unreadable - taken:
        kinds = Counter(kind for row in rows for kind in row[0].split(", "))
        del kinds[UNREADABLE], kinds[ID_TAKEN]
        parts.append(f"{secret:,} for a secret ({kinds_said(kinds)})")
    if unreadable:
        parts.append(f"{unreadable:,} that the secret detector cannot read")
    if taken:
        parts.append(f"{taken:,} with the id of another event here")
    now = rules_fingerprint()
    older = sum(row[1] != now for row in rows)
    count = "1 event from peers was" if len(rows) == 1 else f"{len(rows):,} events from peers were"
    return (
        f"Sync: {count} refused: {', '.join(parts)}"
        + (f"; {older:,} of them by older rules" if older else "")
        + ". After a change of the rules, `mempalace logstream sync --retry-refused` asks again"
    )


def _own_id(palace_path: str) -> Optional[str]:
    """The id of this replica, or None: a status makes none, and a broken one stops the log."""
    try:
        if os.path.exists(os.path.join(os.path.expanduser(palace_path), REPLICA_FILENAME)):
            return get_replica_id(palace_path)
    except (OSError, ValueError):
        pass
    return None


_ORIGINS_SHOWN = 3


def kept_back_line(palace_path: str) -> Optional[str]:
    """The line of ``mempalace status`` on what peers are not given, or None: of this replica the
    events that are withheld, and of any other all from the first one that is missing here. What
    no peer has asked for yet is not judged and not counted."""
    refused, withheld = _rows(
        palace_path,
        ("SELECT origin, min(origin_seq) FROM refused_ops GROUP BY origin",),
        (
            "SELECT e.origin_replica, min(e.origin_seq), count(*), sum(v.withheld = 1)"
            " FROM verdicts v"
            " JOIN events e ON e.id = v.id WHERE v.what = 'event' AND v.withheld AND v.rules = ?"
            " GROUP BY e.origin_replica",
            (rules_fingerprint() if output_enabled() else None,),
        ),
    )
    if not refused and not withheld:
        return None
    own = _own_id(palace_path)
    parts, gaps = [], dict(refused)
    for origin, first, count, secret in withheld:
        if origin == own:
            for some, why in (
                (secret, ", for a secret"),
                (count - secret, " that the secret detector cannot read"),
            ):
                if some:
                    events = "1 event" if some == 1 else f"{some:,} events"
                    parts.append(f"{events} of this replica{why}")
        else:
            gaps[origin] = min(first, gaps.get(origin, first))
    if gaps:
        said = [f"{_shown(origin)} from number {gaps[origin]}" for origin in sorted(gaps)]
        more = len(said) - _ORIGINS_SHOWN
        parts.append(
            f"the events of {', '.join(said[:_ORIGINS_SHOWN])}"
            + (f" and of {more} more replicas" if more > 0 else "")
            + ", where one was refused or is withheld (peers get them from another replica)"
        )
    return f"Sync: not given to peers: {'; '.join(parts)}"
