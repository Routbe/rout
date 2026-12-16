#!/usr/bin/env python3
"""Merkle row-checksum verifier for the Neon exit (Exit C).

Row counts and audit heads (the old runbook baseline) cannot see a
single mutated, swapped or silently dropped row. This module is the
stronger proof: every row of every replicated table contributes one
leaf, leaves are folded into a per-table Merkle root, and the table
roots into one global root. Cutover is allowed only at exactly
0 drift: identical global root AND an empty localised diff.

Canonicalisation contract (both sides must run it identically):
  * row_hash is computed in PostgreSQL, never in the client, as
    sha256 over the record text representation with pinned session
    settings (timezone=UTC, datestyle=ISO, extra_float_digits=3,
    bytea_output=hex). Same PG major + same schema + same pins =>
    byte-identical text for identical rows. See row_hash_sql().
  * leaf = SHA256(0x00 || lp(schema) || lp(table) || lp(pk) ||
    row_hash_bytes), lp = 4-byte big-endian length prefix, so no
    field-boundary ambiguity can move bytes between pk and hash.
  * internal node = SHA256(0x01 || left || right), RFC 6962 style;
    an odd leaf is promoted unchanged (never duplicated, which
    would let a duplicated last row hide).
  * empty table root = SHA256(0x02 || lp(schema) || lp(table)):
    an empty table is a distinct, named fact, not "no root".
  * global root folds (schema, table, table_root, row_count)
    leaves sorted by (schema, table), so a dropped or renamed
    table changes the global root even if its rows went nowhere.

Only (pk, row_hash) pairs leave the database: no plaintext row
content is exported for verification. The diff localises drift to
table + primary key so an operator can inspect exactly those rows
under the normal access rules instead of re-dumping everything.

Tables without a primary key cannot be localised by pk; preflight
(neon_exit.py) refuses them unless they carry REPLICA IDENTITY
FULL and are explicitly allowlisted, in which case pk := row_hash
and the comparison is a multiset comparison (duplicates count).
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field

EMPTY_TABLE_DOMAIN = b"\x02"
LEAF_DOMAIN = b"\x00"
NODE_DOMAIN = b"\x01"
GLOBAL_DOMAIN = b"\x03"


def _lp(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


def leaf_hash(schema: str, table: str, pk: str, row_hash_hex: str) -> bytes:
    row_hash = bytes.fromhex(row_hash_hex)
    if len(row_hash) != 32:
        raise ValueError(f"row_hash must be sha256 hex, got {row_hash_hex!r}")
    return hashlib.sha256(
        LEAF_DOMAIN + _lp(schema) + _lp(table) + _lp(pk) + row_hash
    ).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962-style root; odd node promoted, never duplicated."""
    if not leaves:
        raise ValueError("merkle_root of no leaves; use empty_table_root")
    level = list(leaves)
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(
                hashlib.sha256(NODE_DOMAIN + level[i] + level[i + 1]).digest()
            )
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def empty_table_root(schema: str, table: str) -> bytes:
    return hashlib.sha256(EMPTY_TABLE_DOMAIN + _lp(schema) + _lp(table)).digest()


@dataclass(frozen=True)
class RowLeaf:
    schema: str
    table: str
    pk: str
    row_hash: str  # sha256 hex, computed in PostgreSQL

    @property
    def leaf(self) -> bytes:
        return leaf_hash(self.schema, self.table, self.pk, self.row_hash)


@dataclass
class TableDigest:
    schema: str
    table: str
    rows: int
    root: str  # hex

    def to_json(self) -> dict:
        return {"schema": self.schema, "table": self.table,
                "rows": self.rows, "root": self.root}


@dataclass
class Snapshot:
    tables: dict[tuple[str, str], TableDigest]
    global_root: str
    total_rows: int
    # (schema, table, pk) -> row_hash, kept for drift localisation.
    leaves: dict[tuple[str, str, str], str] = field(default_factory=dict)
    # Multiset view for pk-less (REPLICA IDENTITY FULL) tables:
    # (schema, table) -> Counter[row_hash].
    multisets: dict[tuple[str, str], Counter] = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "global_root": self.global_root,
            "total_rows": self.total_rows,
            "tables": [self.tables[k].to_json() for k in sorted(self.tables)],
        }


def build_snapshot(
    rows: list[RowLeaf],
    all_tables: list[tuple[str, str]],
    pkless_tables: frozenset[tuple[str, str]] = frozenset(),
) -> Snapshot:
    """Fold exported (pk, row_hash) pairs into per-table + global roots.

    all_tables is the authoritative replicated-table list: a table
    with no exported rows still gets its empty-table root, and an
    exported row for a table outside the list is an error, never
    silently folded in.
    """
    known = set(all_tables)
    if len(known) != len(all_tables):
        raise ValueError("duplicate table in all_tables")
    by_table: dict[tuple[str, str], list[RowLeaf]] = {t: [] for t in all_tables}
    for row in rows:
        key = (row.schema, row.table)
        if key not in known:
            raise ValueError(f"row exported for unlisted table {key}")
        by_table[key].append(row)

    tables: dict[tuple[str, str], TableDigest] = {}
    leaves: dict[tuple[str, str, str], str] = {}
    multisets: dict[tuple[str, str], Counter] = {}
    total = 0
    for key in sorted(all_tables):
        schema, table = key
        table_rows = by_table[key]
        total += len(table_rows)
        if key in pkless_tables:
            counter: Counter = Counter(r.row_hash for r in table_rows)
            multisets[key] = counter
            # Deterministic leaf order for a multiset: sorted hashes,
            # duplicates preserved as separate leaves.
            ordered = sorted(table_rows, key=lambda r: r.row_hash)
        else:
            ordered = sorted(table_rows, key=lambda r: r.pk)
            for r in ordered:
                leaf_key = (schema, table, r.pk)
                if leaf_key in leaves:
                    raise ValueError(f"duplicate pk exported: {leaf_key}")
                leaves[leaf_key] = r.row_hash
        if ordered:
            root = merkle_root([r.leaf for r in ordered])
        else:
            root = empty_table_root(schema, table)
        tables[key] = TableDigest(schema, table, len(table_rows), root.hex())

    global_leaves = []
    for key in sorted(all_tables):
        digest = tables[key]
        global_leaves.append(hashlib.sha256(
            GLOBAL_DOMAIN + _lp(digest.schema) + _lp(digest.table)
            + bytes.fromhex(digest.root)
            + digest.rows.to_bytes(8, "big")
        ).digest())
    global_root = (
        merkle_root(global_leaves).hex()
        if global_leaves
        else hashlib.sha256(GLOBAL_DOMAIN + b"no-tables").hexdigest()
    )
    return Snapshot(tables=tables, global_root=global_root,
                    total_rows=total, leaves=leaves, multisets=multisets)


@dataclass
class Drift:
    missing_on_target: list[tuple[str, str, str]]  # (schema, table, pk)
    extra_on_target: list[tuple[str, str, str]]
    changed: list[tuple[str, str, str]]
    table_root_mismatch: list[tuple[str, str]]
    multiset_drift: dict[tuple[str, str], dict]

    @property
    def total(self) -> int:
        return (len(self.missing_on_target) + len(self.extra_on_target)
                + len(self.changed) + len(self.table_root_mismatch)
                + sum(v["missing"] + v["extra"]
                      for v in self.multiset_drift.values()))

    def to_json(self, limit: int = 100) -> dict:
        def fmt(items):
            return [".".join(i) for i in items[:limit]]
        return {
            "drift_total": self.total,
            "missing_on_target": fmt(self.missing_on_target),
            "extra_on_target": fmt(self.extra_on_target),
            "changed": fmt(self.changed),
            "table_root_mismatch": [".".join(t)
                                    for t in self.table_root_mismatch],
            "multiset_drift": {".".join(k): v
                               for k, v in self.multiset_drift.items()},
            "truncated": any(
                len(x) > limit for x in (self.missing_on_target,
                                         self.extra_on_target, self.changed)),
        }


def diff_snapshots(source: Snapshot, target: Snapshot) -> Drift:
    """Localise every difference. 0 drift requires total == 0 AND
    equal global roots; the caller must check both (a root collision
    must never be the only thing standing between drift and cutover,
    and an empty diff with different roots means a bug, also abort).
    """
    src_keys = set(source.leaves)
    tgt_keys = set(target.leaves)
    changed = sorted(
        k for k in src_keys & tgt_keys
        if source.leaves[k] != target.leaves[k]
    )
    table_mismatch = sorted(
        k for k in set(source.tables) | set(target.tables)
        if k not in source.tables or k not in target.tables
        or source.tables[k].root != target.tables[k].root
        or source.tables[k].rows != target.tables[k].rows
    )
    multiset_drift: dict[tuple[str, str], dict] = {}
    for key in set(source.multisets) | set(target.multisets):
        missing = source.multisets.get(key, Counter()) - \
            target.multisets.get(key, Counter())
        extra = target.multisets.get(key, Counter()) - \
            source.multisets.get(key, Counter())
        if missing or extra:
            multiset_drift[key] = {
                "missing": sum(missing.values()),
                "extra": sum(extra.values()),
            }
    return Drift(
        missing_on_target=sorted(src_keys - tgt_keys),
        extra_on_target=sorted(tgt_keys - src_keys),
        changed=changed,
        table_root_mismatch=table_mismatch,
        multiset_drift=multiset_drift,
    )


def verify_zero_drift(source: Snapshot, target: Snapshot) -> Drift:
    """Return the drift; raise ValueError unless it is exactly zero
    with identical global roots. Fail-closed by construction: there
    is no tolerance parameter and no warning tier."""
    drift = diff_snapshots(source, target)
    if drift.total != 0:
        raise ValueError(
            "merkle drift != 0: " + json.dumps(drift.to_json(), sort_keys=True)
        )
    if source.global_root != target.global_root:
        raise ValueError(
            f"global root mismatch with empty diff (bug, abort): "
            f"{source.global_root} != {target.global_root}"
        )
    if source.total_rows != target.total_rows:
        raise ValueError("row total mismatch with empty diff (bug, abort)")
    return drift


# --- PostgreSQL side -------------------------------------------------------

# Pinned so record-text output is byte-identical on both sides.
SESSION_PINS = (
    "SET timezone = 'UTC'; "
    "SET datestyle = 'ISO, YMD'; "
    "SET extra_float_digits = 3; "
    "SET bytea_output = 'hex'; "
    "SET intervalstyle = 'postgres';"
)


def _ident(name: str) -> str:
    if not name or '"' in name or "\x00" in name:
        raise ValueError(f"unsafe identifier: {name!r}")
    return '"' + name + '"'


def row_hash_sql(schema: str, table: str, pk_columns: list[str]) -> str:
    """Export (pk, row_hash) for one table. pk is the canonical text
    of the pk columns joined by a unit separator; for pk-less tables
    pk_columns is empty and pk := row_hash (multiset mode)."""
    qualified = f"{_ident(schema)}.{_ident(table)}"
    row_hash = (
        "encode(sha256(convert_to(t::text, 'UTF8')), 'hex')"
    )
    if pk_columns:
        pk_expr = " || chr(31) || ".join(
            f"coalesce(t.{_ident(c)}::text, chr(30))" for c in pk_columns
        )
        order = ", ".join(f"t.{_ident(c)}" for c in pk_columns)
    else:
        pk_expr = row_hash
        order = "2"
    return (
        f"SELECT {pk_expr} AS pk, {row_hash} AS row_hash "
        f"FROM {qualified} AS t ORDER BY {order}"
    )
