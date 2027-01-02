"""What the keys of an answer say of what is under them.

A key is either a field that this package wrote or a name from the palace, as in
``{"wings": {"shop": 3}}``. The ones it wrote are listed here, and every other key is read as a name:
a field that is missing from the list hides too much, and shows nothing.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

# The name of a wing, a room, an agent or an entity, or an id that is made of some. The tools change
# the case of these and the marks in them.
NAMES = frozenset(
    """
    ack_of added_by agent agent_name also_in artifact_id artifact_ids author chunk_ids connected_room
    connected_via connected_wing correlation_id created_by current_id deleted_ids drawer_id drawer_ids
    entities entity entity_a entity_b entity_name entry_id event_id first_id from_agent hall hallway_id
    halls id ids legacy_id name names new_object new_room new_wing object old_object old_room old_wing
    parent_drawer_id parent_entry_id predicate project related_drawer_id revision_id room rooms
    searched_wings session_id source_drawer_id source_of_drawer source_room source_wing start_room
    stream subject target_drawer_id target_names target_room target_wing to_agent topic triple_id
    tunnel_id wing wing_a wing_b wings writer
    """.split()
)

# Of these one can be "owner/name", where the owner is to be read.
MAY_BE_A_REPOSITORY = frozenset(
    "entity name names new_object object old_object subject topic".split()
)

# The tools take the name of each of these in a way of their own. A wing is a slug of what they are
# given, an agent is in small letters, and an entity is the same in any case. Any other name is what
# they are given, and so is an id.
WING, AGENT, ENTITY, ID, OTHER = "wing", "agent", "entity", "id", "other"
FILE = "file"  # no name: it is given back as the place of a file
_KINDS = {
    **dict.fromkeys(
        """
        connected_wing new_wing old_wing searched_wings source_wing target_wing wing wing_a wing_b
        wings
        """.split(),
        WING,
    ),
    **dict.fromkeys("agent agent_name".split(), AGENT),
    **dict.fromkeys(
        "entity entity_name name names new_object object old_object subject".split(), ENTITY
    ),
    **dict.fromkeys("ack_of source_of_drawer".split(), ID),
}
_IDS = re.compile(r"(?:.*_)?ids?")

# What is under these has names for keys: a wing can have the name of a field. In the keys of what is
# under those is the name of another kind.
KEYED_BY_NAMES = {
    "by_source": FILE,
    "by_wing": WING,
    "entity_conflicts": OTHER,
    "passive_tunnel_rooms": OTHER,
    "per_room": OTHER,
    "per_wing": WING,
    "preserved_by_source": FILE,
    "relationship_types": OTHER,
    "rooms": OTHER,
    "rooms_per_wing": WING,
    "taxonomy": WING,
    "unresolved_by_source": FILE,
    "wings": WING,
}

# A text that can have been cut from a longer one, in a record that :func:`has_pieces`: it is one of a
# drawer, or of an event that a hub cut before it was read here.
PIECES = frozenset(
    """
    body closet_preview content content_preview context drawer_preview entry excerpt preview text
    """.split()
)
HAS_PIECES = frozenset("body_truncated chunk_index drawer_id parent_drawer_id".split())
# Or all of one of these: where a drawer is, and an entry of the diary, which names no drawer, as the
# server gives it and as Hermes does.
_TOGETHER = tuple(frozenset(keys.split()) for keys in ("room wing", "timestamp topic", "entry ts"))

# What this package says in its own words. It can name a wing, an id or a file.
SAID = frozenset(
    """
    action_required cli_error_output cli_output error errors fallback_reason hint last_error message
    note notice output reason restart_required suggestions vector_disabled_reason warned warning
    warnings
    """.split()
)

FIELDS = (
    NAMES
    | KEYED_BY_NAMES.keys()
    | PIECES
    | HAS_PIECES
    | SAID
    | frozenset(
        """
        aaak_dialect aaak_spec accelerator access_count action active active_facts
        active_window_seconds added advertised_at after annotations arguments artifact as_of at
        authenticated authored_at authored_at_source backend base_commit before before_event_id
        bind_host bm25_score body_length branch by_class by_source by_status
        candidate_strategy candidate_strategy_fallback candidates candidates_truncated capabilities
        check checked checkpoint chromadb chunk_index chunked chunks chunks_deleted client_id
        clients closet_boost closet_match_count closets_deleted co_occurrence_count code
        collection_name command confidence confirm conflicts connected_tunnels connections
        content_changed content_date content_date_source content_length count created_at current
        current_facts current_object cursor data date date_filter_pool_truncated deleted
        deleted_meta description desktop_toast details diary direction distance distance_metric
        distinct_results_truncated divergence drawer drawer_index drawers dry_run duplicate
        duplicates effective_distance egress_policy embedder embedding_device embedding_function
        enabled ended entries entry_preview error_class error_count estate_source event events
        expired_facts explicit_tunnels fact facts failed_files failure_kind fallback fast_path filed
        filed_at files_failed filtered_by_max_distance filters follow future_facts gitignored
        graph_stats hallways handoff historical_facts hlc hnsw_capacity hnsw_count holder holder_pid
        hop host id_conflicts id_recipe in_process index_current index_recovered installed
        instructions is_duplicate is_latest_record item items jsonrpc kept kept_as_text kg kind label
        last_activated last_error_at last_method last_modified last_path last_pulled_artifacts
        last_pulled_events last_seen last_status last_success_at library_versions limit match_count
        match_type matched matched_via matches max_distance max_hops mempalace metadata method
        missing mode more n_results network no_source noop number offset ok operation order origin
        origin_profiles origin_replica origin_seq out_of_scope output_truncated outside_this_project
        packages palace palace_path params partial path_hash peer peer_hint peer_writer_lock_error
        peer_writer_lock_failed peer_writer_read_only peers port preserve preserved
        preserved_by_source profile profiles properties protocol provider published_at query
        query_sanitized ranking reachable read_only recency_rank recent reconnect records redacted
        redacted_on_read redaction relevance_confidence removed removed_closets removed_count
        removed_drawers replica_id request_count requests resolved_from result result_type results
        revision_match_count revisions_deleted roles rules sample sanitizer scanned scheme self
        self_links seq server serving set_by settings sha256 showing signature silent_save
        similarity since since_created_at since_event_id size_bytes source source_bytes_base64
        source_bytes_note source_closet source_file sqlite_count sqlite_integrity
        sqlite_integrity_failed sqlite_path sqlite_version stability stale started_at stats status
        statuses strategy strength success summary superseded sync sync_interval_s tailscale_user
        target task tasks timed_out timeline timestamp tool tools top_tunnels total
        total_before_filter total_chars total_connections total_drawers total_edges total_found
        total_room_instances total_rooms transport traverse triples truncated tunnel_rooms tunnels
        type unknown unnamed_origins unreadable unresolved unresolved_by_source unresolved_drawers
        updated updated_at updates uptime_seconds url user_agent valid_from valid_to vector_disabled
        version version_vector versions where writer_alive written_at
        """.split()
    )
)


def has_pieces(record: Mapping[Any, Any]) -> bool:
    """Whether what is under :data:`PIECES` in ``record`` can have been cut from a longer text."""
    return not HAS_PIECES.isdisjoint(record) or any(keys <= record.keys() for keys in _TOGETHER)


def kind_of(key: str) -> str:
    """What the name under ``key``, or given as the argument ``key``, is the name of."""
    return _KINDS.get(key) or (ID if _IDS.fullmatch(key) else OTHER)
