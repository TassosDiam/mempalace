"""Small search helpers with no storage or embedding imports.

``mempalace.layers`` needs these on the wake-up path. Importing them from
``mempalace.searcher`` would load the backend stack.
"""

import math
import os
import time

from .config import _HYBRID_RANK_FUSIONS, DEFAULT_HYBRID_RANK_FUSION
from .lexical import bm25_scores
from .timeutil import recency_key


def _first_or_empty(results, key: str) -> list:
    """Return the first inner list of a query result field, or [].

    Accepts both the typed :class:`QueryResult` (attribute access) and the
    pre-typed chroma dict shape; this polymorphism is retained so test mocks
    still work and callers mid-migration do not crash. When no queries
    returned hits the outer list may be empty, and indexing ``[0]`` would raise.
    """
    outer = getattr(results, key, None) if not isinstance(results, dict) else results.get(key)
    if not outer:
        return []
    return outer[0] or []


_KNOWN_WINGS_TTL = 30.0
_known_wings_cache: dict = {}


def _chroma_stamp(palace_path):
    db_path = os.path.join(palace_path, "chroma.sqlite3")
    stamps = []
    for path in (db_path, db_path + "-wal"):
        try:
            st = os.stat(path)
        except OSError:
            stamps.append(None)
        else:
            stamps.append((st.st_mtime_ns, st.st_size))
    return tuple(stamps)


def _cached_wings(key, stamp, read) -> frozenset:
    now = time.monotonic()
    hit = _known_wings_cache.get(key)
    if hit is not None and hit[1] == stamp and now - hit[0] < _KNOWN_WINGS_TTL:
        return hit[2]
    try:
        names = frozenset(read() or ())
    except Exception:
        names = frozenset()
    _known_wings_cache[key] = (now, stamp, names)
    return names


def chroma_known_wings(palace_path: str) -> frozenset:
    """:func:`known_wings` for a Chroma palace, read without opening it."""
    from .backends.chroma_sqlite import sqlite_wing_names

    return _cached_wings(
        ("chroma", palace_path),
        _chroma_stamp(palace_path),
        lambda: sqlite_wing_names(palace_path),
    )


def known_wings(col) -> frozenset:
    """The wing names ``col``'s palace holds drawers under.

    One metadata read, as ``list_wings`` does: Chroma's from the sqlite
    metadata index, a backend with metadata facets from ``facet_counts``.
    Kept for 30 seconds, and for Chroma until the database changes, so a hot
    path does not pay a read per query. Empty when neither read is available,
    which leaves ``wing_aliases`` to the spellings it derives.
    """
    if col is None:
        return frozenset()
    inner = getattr(col, "_inner", col)
    palace_path = getattr(inner, "_palace_path", None)
    from .backends.chroma import ChromaCollection, ChromaRecentReader

    if isinstance(inner, (ChromaCollection, ChromaRecentReader)):
        if isinstance(palace_path, str):
            return chroma_known_wings(palace_path)
        return frozenset()
    capabilities = getattr(getattr(inner, "_backend", None), "capabilities", None)
    if not isinstance(capabilities, (set, frozenset)):
        return frozenset()
    if "supports_metadata_facets" not in capabilities:
        return frozenset()
    key = (type(inner).__name__, palace_path if isinstance(palace_path, str) else id(inner))
    return _cached_wings(key, None, lambda: inner.facet_counts("wing", limit=10_000))


def palace_wing_aliases(wing: str, col=None, known=None) -> list:
    """``wing_aliases`` for ``wing``, with ``col``'s stored wing names
    (or ``known``, when the caller already has them)."""
    from .config import wing_aliases

    return wing_aliases(wing, known_wings(col) if known is None else known)


def build_where_filter(
    wing: str = None, room: str = None, source_file: str = None, col=None, known=None
) -> dict:
    """Build a ChromaDB where filter from optional wing/room/source_file.

    ChromaDB needs a ``$and`` only when ≥2 clauses are present; a single
    clause is returned bare and zero clauses yield an empty filter. A wing
    matches every spelling its project was filed under (``wing_aliases``),
    including the stored wings of ``col``'s palace (or ``known``) that slug
    to it.
    """
    clauses = []
    if wing:
        clauses.append({"wing": {"$in": palace_wing_aliases(wing, col, known)}})
    if room:
        clauses.append({"room": room})
    if source_file:
        clauses.append({"source_file": source_file})
    if not clauses:
        return {}
    if len(clauses) == 1:
        return clauses[0]
    return {"$and": clauses}


def _distance_to_similarity(distance, metric: str = "cosine") -> float:
    """Map a backend-reported ``distance`` to a [0, 1]-ish similarity.

    The backend contract for the ``distances`` field is *lower = closer*
    regardless of metric (RFC 001, backend metric declaration), so every
    mapping here is monotonic decreasing in ``distance``. The output stays
    bounded so it is
    commensurable with the min-max-normalized BM25 term in
    :func:`hybrid_rank`.

    * ``cosine`` — distance ∈ [0, 2], 0 = identical: ``max(0, 1 - d)``.
    * ``l2`` — Chroma's squared Euclidean ∈ [0, ∞): ``1 / (1 + d)`` (1 at
      d=0, →0 as d→∞).
    * ``ip`` — Chroma's ``1 - dot`` (lower = closer), unbounded for
      non-unit vectors: logistic squash ``1 / (1 + e^d)``. Only legacy Chroma
      palaces created with ``hnsw:space=ip`` use it; pgvector, qdrant,
      sqlite_exact and milvus report cosine.

    ``distance is None`` (vector-unknown, e.g. a BM25-only candidate) maps to
    0.0 so the candidate scores on its BM25 contribution alone.
    """
    if distance is None:
        return 0.0
    m = (metric or "cosine").lower()
    if m == "l2":
        return 1.0 / (1.0 + max(0.0, distance))
    if m == "ip":
        # Clamp the exponent so a large positive distance can't overflow.
        return 1.0 / (1.0 + math.exp(min(60.0, distance)))
    # Cosine is the default metric.
    return max(0.0, 1.0 - distance)


def _cosine_scale_distance(distance: float, metric: str = "cosine") -> float:
    """Express a backend ``distance`` on the cosine scale (0 = identical, 2 = opposite).

    ``max_distance`` is documented on the cosine scale, so a cutoff means the
    same thing whatever metric the collection declares. Distances follow
    Chroma's conventions: ``l2`` is squared Euclidean, ``ip`` is ``1 - dot``.
    For unit-length embeddings, which every in-tree embedder produces,
    squared ``l2`` is ``2 * cos_dist`` and ``ip`` already equals ``cos_dist``.
    """
    m = (metric or "cosine").lower()
    if m == "l2":
        return distance / 2.0
    return distance


def _boosted_cosine_distance(distance: float, boost: float, metric: str = "cosine") -> float:
    """A closet-boosted distance on the cosine scale, clamped to ``[0, 2]``.

    Without the clamp a boost larger than the distance goes negative and
    sorts the best hybrid matches last.
    """
    return max(0.0, min(2.0, _cosine_scale_distance(distance, metric) - boost))


def _metric_scale_distance(distance: float, metric: str = "cosine") -> float:
    """Inverse of :func:`_cosine_scale_distance`: a cosine-scale distance back
    on ``metric``'s own scale."""
    m = (metric or "cosine").lower()
    if m == "l2":
        return distance * 2.0
    return distance


def _metric_for_collection(col) -> str:
    """Resolve a collection's declared distance metric, defaulting to cosine.

    Reads the ``distance_metric`` exposed by the backend collection (the
    RFC 001 backend metric declaration). ``EmbeddingCollection`` delegates the
    attribute to its inner collection; legacy Chroma palaces report their
    actual ``hnsw:space``.
    Any failure falls back to ``"cosine"`` — the value all in-tree backends
    use and the only metric MemPalace created palaces with historically.
    """
    try:
        metric = getattr(col, "distance_metric", "cosine")
    except Exception:
        return "cosine"
    metric = str(metric or "cosine").lower()
    return metric if metric in ("cosine", "l2", "ip") else "cosine"


_RRF_K = 60


def hybrid_rank(
    results: list,
    query: str,
    vector_weight: float = 0.6,
    bm25_weight: float = 0.4,
    fusion: str = DEFAULT_HYBRID_RANK_FUSION,
    metric: str = "cosine",
    stop_words: frozenset = frozenset(),
) -> list:
    """Re-rank ``results`` with weighted-linear or reciprocal-rank fusion.

    * Vector similarity is derived from each candidate's backend-reported
      ``distance`` via :func:`_distance_to_similarity`, interpreted in the
      collection's declared ``metric`` (per RFC 001) rather than assuming
      cosine. For weighted-linear fusion, absolute (not relative-to-max)
      similarity means adding/removing a candidate can't reshuffle the others.
    * BM25 is real Okapi-BM25 with corpus-relative IDF over the candidates
      themselves. Weighted-linear fusion normalizes BM25 within the candidate
      set so its configured weight is commensurable with vector similarity;
      RRF instead uses BM25 ranks and gives equal raw scores equal rank.

    * A candidate with a ``closet_boost`` is scored from its boosted
      distance (cosine scale, taken back to ``metric``'s scale), the distance
      the vector pass ranked it by, so re-scoring doesn't drop the boost.
    * ``fusion="rrf"`` uses reciprocal-rank fusion with ``k=60``. Candidates
      without a vector distance or with a zero BM25 score omit that signal's
      reciprocal-rank term. The vector and BM25 weights are ignored for RRF.

    Candidates with ``distance=None`` are treated as vector-unknown
    (no vector signal available) and scored on BM25 contribution alone.
    Used by candidate-union mode to merge BM25-only candidates that the
    vector index didn't surface.

    Mutates each result dict to add ``bm25_score`` and reorders the list
    in place. Returns the same list for convenience.
    """
    fusion = str(fusion).strip().lower()
    if fusion not in _HYBRID_RANK_FUSIONS:
        allowed = ", ".join(sorted(_HYBRID_RANK_FUSIONS))
        raise ValueError(f"fusion must be one of: {allowed}")

    if not results:
        return results

    docs = [r.get("text", "") for r in results]
    bm25_raw = bm25_scores(query, docs, stop_words=stop_words)
    max_bm25 = max(bm25_raw) if bm25_raw else 0.0
    bm25_norm = [s / max_bm25 for s in bm25_raw] if max_bm25 > 0 else [0.0] * len(bm25_raw)

    prepared = []
    for r, raw, norm in zip(results, bm25_raw, bm25_norm):
        distance = r.get("distance")
        boost = r.get("closet_boost") or 0.0
        if boost and distance is not None:
            boosted = _boosted_cosine_distance(distance, boost, metric)
            distance = _metric_scale_distance(boosted, metric)
        similarity = _distance_to_similarity(distance, metric)
        r["bm25_score"] = round(raw, 3)
        prepared.append((r, raw, norm, similarity))

    scored = []
    if fusion == "rrf":
        vector_order = sorted(
            (i for i, r in enumerate(results) if r.get("distance") is not None),
            key=lambda i: (-prepared[i][3], results[i]["distance"]),
        )
        bm25_order = sorted(
            (i for i, raw in enumerate(bm25_raw) if raw > 0),
            key=bm25_raw.__getitem__,
            reverse=True,
        )
        vector_ranks = {candidate: rank for rank, candidate in enumerate(vector_order, 1)}
        bm25_ranks = {}
        previous_score = None
        previous_rank = None
        for position, candidate in enumerate(bm25_order, 1):
            raw = bm25_raw[candidate]
            if previous_score is None or raw != previous_score:
                previous_rank = position
                previous_score = raw
            bm25_ranks[candidate] = previous_rank
        for i, r in enumerate(results):
            score = 0.0
            if i in vector_ranks:
                score += 1.0 / (_RRF_K + vector_ranks[i])
            if i in bm25_ranks:
                score += 1.0 / (_RRF_K + bm25_ranks[i])
            scored.append((score, r))
    else:
        for r, _, norm, similarity in prepared:
            scored.append((vector_weight * similarity + bm25_weight * norm, r))

    # Break exact score ties by raw vector distance first: boosted drawers closer
    # than their boost all clamp to the same score and must keep vector order.
    # Then toward the more recently authored drawer, so equal-score candidates rank
    # chronologically instead of in arbitrary backend order. Compare timestamps
    # by instant across UTC offsets; missing dates and distances sort last.
    # authored_at lives at the top level on the search_memories path and nested under
    # "metadata" on the candidate-union path; check both so the tie-break works for each.
    scored.sort(
        key=lambda pair: (
            pair[0],
            -pair[1]["distance"] if pair[1].get("distance") is not None else -math.inf,
            recency_key(
                pair[1].get("authored_at") or pair[1].get("metadata", {}).get("authored_at")
            ),
        ),
        reverse=True,
    )
    results[:] = [r for _, r in scored]
    return results
