"""Where the code cuts a text short, so that no cut of stored text is made before it is read for
secrets: a cut leaves half a value, which no rule knows. ``redact_gates.output_preview`` and
``output_tail`` cut after they have read.

Every file of the package is searched, or is in ``NOT_SHOWN`` with a reason. Each cut that is found
has to be in ``CUTS``, under the reason why it is no such cut.
"""

import ast
import re
from collections import Counter
from pathlib import Path

import pytest

import mempalace

PACKAGE = Path(mempalace.__file__).parent
BRIDGE = PACKAGE.parent / "plugins" / "mempalace" / "sidecars" / "palace" / "bridge.py"

# A cut to fewer than these is of a list, a date or a mark at the start of a text.
_SHORT = 16
_FORMATS = re.compile(r"%-?\d*\.(\d+|\*)s|\{\w*:[^{}]*\.(\d+|\{\w*\})s?\}")
_FIRST_CHARACTERS = re.compile(r"\.\{\d*,\d{2,}\}")


def _short(bound):
    """No bound, or a small number. Then ``x[1:-1]`` and ``x[:3]`` are not looked at."""
    bound = bound.operand if isinstance(bound, ast.UnaryOp) else bound
    return bound is None or (
        isinstance(bound, ast.Constant) and abs(int(bound.value or 0)) < _SHORT
    )


def _named(call):
    return getattr(call.func, "attr", getattr(call.func, "id", None))


def _is_cut(node):
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        start, end = node.slice.lower, node.slice.upper
        after_a_prefix = end is None and isinstance(start, ast.Call) and _named(start) == "len"
        of_a_digest = isinstance(node.value, ast.Call) and _named(node.value) == "hexdigest"
        return not (after_a_prefix or of_a_digest or (_short(start) and _short(end)))
    if isinstance(node, ast.Call):
        return _named(node) in ("slice", "islice", "shorten")
    if isinstance(node, ast.FormattedValue) and node.format_spec is not None:
        return re.search(r"\.(\d+|\{.*\})s?'$", ast.unparse(node.format_spec)) is not None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(_FORMATS.search(node.value) or _FIRST_CHARACTERS.search(node.value))
    return False


def cuts(source):
    """The source of each cut in a file, once for every place it is at. One at the end of a line or
    of a word is not looked for, since it leaves those whole."""
    return sorted(_written(node) for node in ast.walk(ast.parse(source)) if _is_cut(node))


def _written(node):
    text = ast.unparse(node)
    if len(text) > 80 and isinstance(node, ast.Subscript):
        text = "\u2026" + text[len(ast.unparse(node.value)) :].lstrip(")")
    return text


@pytest.mark.parametrize(
    "line",
    [
        *("doc[:200]", "doc[:LIMIT]", "doc[-4000:]", "doc[0:200]", "doc[:19]", "doc[:n]"),
        *("doc[:limit - 3]", "doc[:min(len(doc), 200)]", "doc[:max(0, limit)]", "doc[-(cap):]"),
        *("doc[start:start + 200]", "doc[start:]", "doc[slice(0, 200)]", "doc.ljust(0)[:n]"),
        *("textwrap.shorten(doc, 200)", "''.join(itertools.islice(doc, 200))"),
        *("'%.200s' % doc", "'%.*s' % (n, doc)", "'{:.200}'.format(doc)", "'{:.{n}}'.format(doc)"),
        *("f'{doc:.200}'", "f'{doc:.200s}'", "f'{doc:.{n}}'", "f'{doc:<9.200}'"),
        *("re.match(r'.{0,200}', doc).group()", "doc.encode()[:200].decode(errors='ignore')"),
    ],
)
def test_each_way_to_cut_a_text_is_found(line):
    assert cuts(f"def preview(doc, limit, n, start, cap):\n    return {line}\n")


@pytest.mark.parametrize(
    "line",
    [
        *("doc[1:-1]", "names[:3]", "doc[len(prefix):]", "digest.hexdigest()[:32]", "doc[:]"),
        *("f'{share:.2f}'", "f'{share:.0%}'", "'%.1f' % share", "f'{doc:>20}'", "doc[n]"),
        *("doc.splitlines()[:3]", "doc.partition(' ')[0]", "sha256(doc).hexdigest()[:n]"),
    ],
)
def test_and_what_is_no_cut_of_a_text_is_not(line):
    assert not cuts(f"def preview(doc, n, prefix, digest, share):\n    return {line}\n")


# Files that show no stored text, so their cuts are not listed. None of them may call the filter.
NOT_SHOWN = {
    "backends/": "they store texts and give them back whole",
    "palace/": "the same",
    "privacy_check/": "a report of counts, whose tests look for every value it has read",
    **dict.fromkeys(
        (
            *("capture.py", "privacy.py", "redact.py", "query_parser.py", "query_sanitizer.py"),
            *("personal/edges.py", "personal/listed.py", "personal/reading.py"),
            *("personal/opened.py", "personal/reveal.py", "personal/spans.py"),
            *("personal/lookup.py", "personal/names.py", "personal/stored.py"),
            *("personal/numbers.py", "personal/phones.py", "personal/rules.py"),
            *("personal/countries.py", "personal/worded.py"),
            *("personal/bare.py", "personal/before.py"),
        ),
        "they look for what is to be hidden, or for what is asked",
    ),
    **dict.fromkeys(
        (
            *("corpus_origin.py", "dialect.py", "diary_ingest.py", "entity_detector.py"),
            *("format_miner.py", "general_extractor.py", "llm_refine.py", "normalize.py"),
            *("project_scanner.py", "spellcheck.py", "split_mega_files.py", "transcript_cursor.py"),
        ),
        "they read new text, on its way to the gate of the stores",
    ),
    **dict.fromkeys(
        ("embeddinggemma2.py", "lexical.py", "onnx_graph.py"),
        "they make numbers and words to search by",
    ),
}

_LIST = "a list"
_PART = "a list, a part at a time"
_BYTES = "nothing is left out"
_NAME = "a path, an id, a setting or a header, not a stored text"
_NEW = "new text, to choose a room or names by"
_STORE = "new text, read for secrets before it is cut"
_WAL = "for the WAL, which has a gate of its own"
_SHOWN = "after the filter"
_REPLY = "what an endpoint answers to a text that was read before it was sent"
_MODEL = "a model wrote it, of a prompt after the filter"
CUTS = {
    "backups.py": {
        _LIST: ["scored[max_backups:]"],
    },
    "cli/cmd_query.py": {
        _LIST: ["names[:50]", "rows[:max(0, args.limit)]"],
    },
    "cli/cmd_serve.py": {
        _PART: ["compressed_entries[start:start + _BATCH]"],
    },
    "cli/cmd_tunnels.py": {
        _LIST: ["plan['tunnels'][:30]"],
    },
    "cli/cmd_wings.py": {
        _LIST: ["list(plan_targets(plan).items())[:25]"],
    },
    "closet_llm.py": {
        _NAME: ["os.path.basename(source)[:30]"],
        _SHOWN: ["shown['source_file'][:100]"],
        _LIST: ["data['content'][:sent + 1]", "sources[:sample]"],
    },
    "config.py": {
        _NAME: ["header[:16]", "shown[:40]", "slug[:120]"],
    },
    "convo_miner.py": {
        _STORE: [
            "after[:marks[0].start() if marks else len(after)]",
            "after[mark.end():end]",
            "before[at:found]",
            "content[start:]",
            "content[start:cut]",
            "lines[i:i + _LINE_GROUP_SIZE]",
        ],
        _NEW: ["content[:3000]", "content[:_ROOM_SAMPLE_CHARS]"],
        _NAME: ["filepath.name[:50]", "filepath.name[:50]"],
    },
    "daemon.py": {
        _NAME: ["stat[stat.rindex(')') + 2:]"],
    },
    "embedding.py": {
        _PART: ["order[start:start + self._batch_size]", "texts[start:start + _EF_API_BATCH]"],
        _LIST: ["parts[:i]"],
    },
    "entities.py": {
        _LIST: ["ranked[:max_entities]"],
    },
    "exclusion.py": {
        _PART: ["files[n::jobs]"],
        _NAME: ["name[len(own) + 1:]", "ours[:_NAME_LENGTH]"],
    },
    "fsio.py": {
        _BYTES: ["exc.object[exc.start:exc.end]", "exc.object[exc.start:exc.end]"],
    },
    "git_worktree.py": {
        _NAME: ["name[:-len('.git')]"],
    },
    "hallways.py": {
        _NAME: ["long_[len(long_) - len(short):]"],
        _PART: ["rows[offset:offset + limit]"],
    },
    "hooks_cli.py": {
        _NAME: ["cmd[idx:]"],
        _STORE: [
            "m[:80]",
            "redact_private_text(text).strip()[:200]",
            "redact_private_text(turn[1]).strip()[:200]",
            "text.strip()[:200]",
        ],
        _LIST: ["messages[-count:]"],
        _BYTES: ["payload[offset:]"],
    },
    "integrations/hermes/__init__.py": {
        _SHOWN: ["' '.join(label.split())[:MAX_NAME_LENGTH]"],
        _LIST: [
            "(self._read_legacy_diary(n) + drawers)[-n:]",
            "metas[:cap]",
            "scored[:max_drawers]",
        ],
    },
    "integrity_check.py": {
        _LIST: ["errors[:_MAX_REPORTED]"],
        _PART: ["items[start:start + size]"],
    },
    "layers.py": {
        _SHOWN: ["' '.join(label.split())[:MAX_NAME_LENGTH]"],
        _LIST: [
            "docs[:n]",
            "docs[:n_results]",
            "kept[:n]",
            "metas[:n]",
            "metas[:n_results]",
            "scored[:n]",
        ],
    },
    "llm_client.py": {
        _REPLY: ["text[start:covered]"],
    },
    "logstream.py": {
        _LIST: ["…[:limit]"],
    },
    "logsync.py": {
        _LIST: ["itertools.islice(profiles.items(), _MOST_PROFILES)", "said[:_ORIGINS_SHOWN]"],
    },
    "mcp_server/http.py": {
        _LIST: ["oldest[:overflow]"],
        _NAME: ["tailnet_user[:160]", "user_agent[:160]"],
    },
    "mcp_server/tools_diary.py": {
        _LIST: ["entries[last_n:]"],
        _WAL: ["entry[:200]"],
    },
    "mcp_server/tools_write.py": {
        _LIST: ["_result.failed_files[:20]"],
        _WAL: ["content[:200]", "new_doc[:200]", "record['content'][:200]"],
        _PART: ["drawers[offset:offset + limit]", "ordered.ids[offset:offset + limit]"],
    },
    "migrate.py": {
        _PART: ["updates[i:i + batch_size]"],
    },
    "miner.py": {
        _NEW: [
            "content[:2000]",
            "content[:3000]",
            "content[:_ENTITY_EXTRACT_WINDOW]",
            "stripped[3:end_pos]",
            "stripped[eol + 1:]",
        ],
        _STORE: ["content[start:end]"],
        _NAME: [
            "filepath.name[:50]",
            "filepath.name[:50]",
            "filepath.name[:50]",
            "text[:80]",
            "text[:80]",
        ],
        _LIST: ["sorted(matched)[:_ENTITY_METADATA_LIMIT]", "too_short[:_TOO_SHORT_NAMES_SHOWN]"],
    },
    "output_filter.py": {
        _LIST: ["kept[:_KEPT_SHOWN]"],
    },
    "palace_audit.py": {
        _LIST: [
            "names[:keep]",
            "one_off[:_SAMPLE_LIMIT]",
            "sorted(records, key=lambda h: -hallway_count(h))[:HALLWAY_TOP_N]",
            "…[:_SAMPLE_LIMIT]",
            "…[:_SAMPLE_LIMIT]",
        ],
    },
    "palace_graph.py": {
        _LIST: [
            "links[:max(0, max_per_wing)]",
            "results[:50]",
            "scored[:n]",
            "tunnels[:50]",
            "wings[i + 1:]",
            "wings[i + 1:]",
            "wings[i + 1:]",
        ],
    },
    "personal/answers.py": {
        "a model wrote it, and no name in it is cut": ["out[:length]"],
    },
    "personal/cutting.py": {
        _STORE: ["self._text[begins:ends]", "self._text[start:]", "self._text[start:cut]"],
        _LIST: ["self._own[first:second]", "self._own[second:last]"],
        "a value to compare with, and never shown": ["text[hit.start:hit.end]"],
    },
    "personal/edit.py": {
        _BYTES: ["forms[:place - 1]", "forms[place:]"],
    },
    "personal/mask.py": {
        "what stands between two places that were found": [
            "is_name[m.start():m.end()]",
            "taken[hit.start:hit.end]",
            "apart[begins:ends]",
            "text[at:]",
            "text[at:ends]",
            "text[at:hit.start]",
            "text[at:start]",
            "text[end:end + 1]",
            "text[hit.start:hit.end]",
            "text[hit.start:hit.end]",
            "text[max(0, start - 1):start]",
        ],
    },
    "personal/terminal.py": {
        _BYTES: ["text[:line_ends]", "text[line_ends:]"],
    },
    "redact_gates.py": {
        "these are the functions that cut after they have read": [
            "command[:shown]",
            "said[:length]",
            "text[-shown:]",
            "text[:end]",
            "text[:length]",
            "text[:shown]",
            "text[:shown]",
            "text[start:]",
        ],
        _STORE: ["text[at:at + size]"],
    },
    "repair.py": {
        _PART: [
            "all_docs[i:i + batch_size]",
            "all_docs[i:i + batch_size]",
            "all_ids[i:i + batch]",
            "all_ids[i:i + batch_size]",
            "all_ids[i:i + batch_size]",
            "all_metas[i:i + batch_size]",
            "all_metas[i:i + batch_size]",
            "bad_ids[i:i + batch]",
            "docs[i:i + batch_size]",
            "ids[i:i + batch_size]",
            "ids[i:i + batch_size]",
            "metas[i:i + batch_size]",
        ],
    },
    "revisions.py": {
        _BYTES: ["remaining[written:]"],
    },
    "rooms.py": {
        _SHOWN: ["' '.join(text.split())[:chars]"],
        _PART: [
            "metas[start:start + _UPDATE_BATCH]",
            "move_ids[start:start + _UPDATE_BATCH]",
            "plan.changes[start:start + _UPDATE_BATCH]",
        ],
        _LIST: ["pairs[:per_room]", "pairs[:per_room]", "raw_rooms[:max_rooms]"],
        _MODEL: ["slug[:60]"],
    },
    "searcher/candidates.py": {
        _LIST: ["indexed[start:end]", "…[:n_results]"],
    },
    "searcher/cli_search.py": {
        _LIST: ["hits[:n_results]"],
    },
    "searcher/media_search.py": {
        _LIST: ["candidates[:n_results]"],
    },
    "searcher/query.py": {
        _LIST: ["scored[:pre_enrichment_limit]"],
    },
    "searcher/ranking.py": {
        _LIST: ["ids[:document_count]"],
    },
    "searcher/render.py": {
        "nothing in the package calls it": ["lines[effective_start - 1:effective_end]"],
    },
    "searcher/sqlite_bm25.py": {
        _LIST: ["…[:n_results]"],
    },
    "session_scope.py": {
        _LIST: [
            "_ranked(hits, out)[:max(1, min(limit, 100))]",
            "content[:at]",
            "content[:at]",
            "content[:at]",
            "content[at + 1:]",
            "content[at + 1:]",
            "content[at if insert else at + 1:]",
            "entries[:max(1, min(_whole(calls.arguments, 'last_n', 10), 100))]",
            "names[:_NAMED]",
            "part['drawers'][:missing]",
        ],
        _PART: ["rows[offset:offset + limit]"],
    },
    "sync.py": {
        _PART: [
            "batch[:half]",
            "batch[half:]",
            "emptied[start:start + _IN_CLAUSE_LIMIT]",
            "ids[i:i + batch_size]",
            "ordered[start:start + _IN_CLAUSE_LIMIT]",
        ],
    },
    "tasks.py": {
        "part of an id": ["_slug(value)[:_SLUG]"],
    },
    "wing_split.py": {
        _NAME: ["key[:marker]"],
        _LIST: ["segments[i + 1:]"],
    },
    "bridge.py": {
        _PART: ["ordered.ids[offset:offset + limit]"],
        _LIST: ["res['tunnels'][:limit]", "res['tunnels'][:limit]"],
    },
}


def _files():
    files = {path.relative_to(PACKAGE).as_posix(): path for path in PACKAGE.rglob("*.py")}
    return {**files, "bridge.py": BRIDGE}


def _not_shown(name):
    return name in NOT_SHOWN or f"{name.split('/')[0]}/" in NOT_SHOWN


def test_no_new_cut_of_stored_text():
    new, gone = {}, {}
    for name, path in _files().items():
        if _not_shown(name):
            continue
        found = Counter(cuts(path.read_text("utf-8")))
        known = Counter(cut for some in CUTS.get(name, {}).values() for cut in some)
        new[name], gone[name] = sorted(found - known), sorted(known - found)
    new, gone = ({name: some for name, some in d.items() if some} for d in (new, gone))
    assert not new, "cut stored text with output_preview, or say in CUTS why this is no such cut"
    assert not gone, "no longer in the code: take it out of CUTS"
    assert set(CUTS) <= set(_files())


def test_a_file_that_is_not_searched_shows_no_stored_text():
    cut, shows = set(), []
    for name, path in _files().items():
        if _not_shown(name):
            source = path.read_text("utf-8")
            if cuts(source):
                cut |= {name, f"{name.split('/')[0]}/"}
            if re.search(r"\boutput_(value|excerpt|preview|tail)\b", source):
                shows.append(name)
    assert not shows, "search it: take it out of NOT_SHOWN and list its cuts"
    assert set(NOT_SHOWN) <= cut, "it cuts nothing, or is gone: take it out of NOT_SHOWN"
