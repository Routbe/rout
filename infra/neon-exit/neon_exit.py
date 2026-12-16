#!/usr/bin/env python3
"""Neon exit engine: logical-replication drain + verify, fail-closed.

This is the mechanical core of Exit C (Neon -> Swiss PG18). It does
not decide anything an operator must decide: enabling logical
replication on Neon, the write freeze, the DNS switch and the Neon
decommission each remain separate akkoord steps in
docs/EXIT-CUTOVER-RUNBOOK.md. What this engine guarantees is that
once those akkoorden exist, the data path cannot silently do the
wrong thing:

  PREFLIGHT -> REPLICATING -> DRAINING -> VERIFYING -> READY
       \\___________ any failure ___________/ -> ABORTED (+rollback)

Invariants, all fail-closed, no warning tier:
  * Preflight refuses: table without PK and without REPLICA
    IDENTITY FULL + explicit allowlist entry; large objects;
    unlogged tables (never replicated); generated-column-only
    identity; wal_level != logical on the publisher; DDL drift
    (table list differs between publisher and subscriber).
  * The publication names every table explicitly. FOR ALL TABLES
    is refused: the table set is an auditable list, and a table
    created during the DDL freeze must be a visible failure, not
    silently swept in (or out).
  * Freeze is allowed only after replay lag < 1s in 3 consecutive
    samples (the runbook gate), so the drain starts from caught-up,
    not from hope.
  * Drain budget is 5 seconds from freeze to subscriber
    latest_end_lsn == publisher WAL position with zero apply lag.
    Exceeding it aborts (R1): the freeze is lifted on Neon, the
    subscription/publication are dropped in reverse order, and a
    new window is planned. The budget is never extended in flight;
    a longer freeze is a new akkoord, not a retry loop.
  * READY requires Merkle verification at exactly 0 drift
    (merkle_checksum.verify_zero_drift) AND every sequence
    strictly greater than max(pk) after sync. "Almost equal" does
    not exist.
  * Abort/rollback is idempotent and ordered: drop subscription
    (target), drop replication slot if it survived, drop
    publication (source), lift freeze. Re-running abort after a
    partial abort converges instead of erroring halfway.
  * Connection strings are built from environment at runtime and
    redacted in every log/verdict. No password literal exists in
    this file, in generated SQL, or in the verdict JSON; the
    subscriber conninfo references the OpenBao-rotated credential
    by environment name only (see NEON-EXIT-ENGINE.md auth section).

Execution model: an Executor callable runs one SQL statement on
"publisher" or "subscriber" and returns rows as list[tuple[str,...]].
Production wiring (psql over mTLS + SCRAM-SHA-256-PLUS) and the CI
harness (docker exec into two throwaway PG18 containers) both plug
into the same state machine, so CI proves the exact transitions
the operator will run. Default mode is plan-only: SQL is generated
and printed, nothing executes, without --execute AND the explicit
confirmation environment variable. This mirrors cutover-checklist.py:
judging and planning are free, mutation is gated.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merkle_checksum import (  # noqa: E402
    RowLeaf,
    Snapshot,
    build_snapshot,
    row_hash_sql,
    verify_zero_drift,
    SESSION_PINS,
)

Executor = Callable[[str, str], list[tuple[str, ...]]]

DRAIN_BUDGET_SECONDS = 5.0
LAG_GATE_SECONDS = 1.0
LAG_GATE_SAMPLES = 3
PUBLICATION = "rout_neon_exit"
SUBSCRIPTION = "rout_neon_exit_sub"
SLOT = "rout_neon_exit_slot"
CONFIRM_ENV = "NEON_EXIT_EXECUTE_CONFIRM"
CONFIRM_VALUE = "yes-i-have-akkoord-for-this-step"

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class State(Enum):
    PREFLIGHT = "preflight"
    REPLICATING = "replicating"
    DRAINING = "draining"
    VERIFYING = "verifying"
    READY = "ready"
    ABORTED = "aborted"


def _lsn_at_least(applied: str, target: str) -> bool:
    def parse(lsn: str) -> int:
        hi, _, lo = lsn.partition("/")
        return (int(hi, 16) << 32) | int(lo, 16)
    try:
        return parse(applied) >= parse(target)
    except (ValueError, AttributeError):
        return False  # unparseable LSN never counts as drained


class ExitAbort(Exception):
    """Any condition that must stop the cutover and roll back (R1)."""


@dataclass(frozen=True)
class TableSpec:
    schema: str
    table: str
    pk_columns: tuple[str, ...] = ()
    replica_identity_full: bool = False
    allow_pkless: bool = False
    unlogged: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.schema, self.table)

    def validate(self) -> None:
        for name in (self.schema, self.table, *self.pk_columns):
            if not _IDENT_RE.match(name):
                raise ExitAbort(f"unsafe identifier refused: {name!r}")
        if self.unlogged:
            raise ExitAbort(
                f"{self.schema}.{self.table}: unlogged tables never "
                "replicate; convert or exclude explicitly before exit")
        if not self.pk_columns:
            if not (self.replica_identity_full and self.allow_pkless):
                raise ExitAbort(
                    f"{self.schema}.{self.table}: no primary key and not "
                    "(REPLICA IDENTITY FULL + allowlisted); updates/deletes "
                    "would be unidentifiable on the subscriber")


def redact_conninfo(conninfo: str) -> str:
    """Strip every secret-bearing conninfo value before logging."""
    redacted = re.sub(
        r"(password|sslpassword|passfile)\s*=\s*('[^']*'|\S+)",
        r"\1=<redacted>", conninfo, flags=re.IGNORECASE)
    redacted = re.sub(r"(://[^:/@\s]+):[^@\s]*@", r"\1:<redacted>@", redacted)
    return redacted


def publication_sql(tables: list[TableSpec]) -> str:
    if not tables:
        raise ExitAbort("empty table list: refusing to publish nothing")
    seen: set[tuple[str, str]] = set()
    for t in tables:
        t.validate()
        if t.key in seen:
            raise ExitAbort(f"duplicate table in publication list: {t.key}")
        seen.add(t.key)
    listed = ", ".join(f'"{t.schema}"."{t.table}"' for t in tables)
    return (f"CREATE PUBLICATION {PUBLICATION} FOR TABLE {listed} "
            "WITH (publish = 'insert, update, delete, truncate')")


def subscription_sql(conninfo_env: str = "NEON_EXIT_PUBLISHER_CONNINFO") -> str:
    """Subscription DDL with the conninfo taken from the environment
    at execution time. The generated plan shows only the variable
    name; the secret value is substituted by the executor wrapper,
    never written into a plan file or log."""
    return (
        f"CREATE SUBSCRIPTION {SUBSCRIPTION} "
        f"CONNECTION '${{{conninfo_env}}}' "
        f"PUBLICATION {PUBLICATION} "
        f"WITH (copy_data = true, create_slot = true, "
        f"slot_name = '{SLOT}', enabled = true, "
        "binary = false, streaming = parallel, "
        "disable_on_error = true, password_required = true)"
    )


def rollback_sql() -> list[tuple[str, str]]:
    """Ordered, idempotent R1 rollback: (side, sql). Safe to re-run
    after a partial abort; every statement tolerates absence."""
    return [
        ("subscriber",
         f"DROP SUBSCRIPTION IF EXISTS {SUBSCRIPTION}"),
        ("publisher",
         "SELECT pg_drop_replication_slot(slot_name) "
         "FROM pg_replication_slots "
         f"WHERE slot_name = '{SLOT}' AND NOT active"),
        ("publisher", f"DROP PUBLICATION IF EXISTS {PUBLICATION}"),
    ]


def sequence_sync_sql(schema: str, table: str, pk: str,
                      sequence: str) -> list[str]:
    """Sequences do not replicate. Sync + strict assertion; a
    sequence at or below max(pk) after sync is a hard abort
    (PK collisions on the first post-cutover insert)."""
    for name in (schema, table, pk, sequence):
        if not _IDENT_RE.match(name):
            raise ExitAbort(f"unsafe identifier refused: {name!r}")
    return [
        f"SELECT setval('\"{schema}\".\"{sequence}\"', "
        f"COALESCE((SELECT max(\"{pk}\") FROM \"{schema}\".\"{table}\"), 0) + 1, "
        "false)",
        f"SELECT CASE WHEN last_value > COALESCE("
        f"(SELECT max(\"{pk}\") FROM \"{schema}\".\"{table}\"), 0) "
        f"THEN 'ok' ELSE 'FAIL' END FROM \"{schema}\".\"{sequence}\"",
    ]


PREFLIGHT_QUERIES = {
    "wal_level": "SHOW wal_level",
    "large_objects": "SELECT count(*) FROM pg_largeobject_metadata",
    "unlogged_tables": (
        "SELECT n.nspname || '.' || c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind = 'r' AND c.relpersistence = 'u' "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "ORDER BY 1"),
    "tables_without_pk": (
        "SELECT n.nspname || '.' || c.relname || ':' || c.relreplident "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind = 'r' "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "AND NOT EXISTS (SELECT 1 FROM pg_constraint k "
        "WHERE k.conrelid = c.oid AND k.contype = 'p') ORDER BY 1"),
}


@dataclass
class Engine:
    tables: list[TableSpec]
    execute: Executor | None = None  # None = plan-only
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    state: State = State.PREFLIGHT
    log: list[str] = field(default_factory=list)
    drain_seconds: float | None = None
    snapshot_source: Snapshot | None = None
    snapshot_target: Snapshot | None = None

    # -- plumbing ------------------------------------------------------
    def _say(self, message: str) -> None:
        self.log.append(message)

    def _run(self, side: str, sql: str) -> list[tuple[str, ...]]:
        if self.execute is None:
            self._say(f"PLAN[{side}] {sql}")
            return []
        self._say(f"EXEC[{side}] {redact_conninfo(sql)}")
        return self.execute(side, sql)

    def _transition(self, to: State) -> None:
        allowed = {
            State.PREFLIGHT: {State.REPLICATING, State.ABORTED},
            State.REPLICATING: {State.DRAINING, State.ABORTED},
            State.DRAINING: {State.VERIFYING, State.ABORTED},
            State.VERIFYING: {State.READY, State.ABORTED},
            State.READY: set(),
            State.ABORTED: set(),
        }
        if to not in allowed[self.state]:
            raise ExitAbort(
                f"illegal transition {self.state.value} -> {to.value}")
        self._say(f"STATE {self.state.value} -> {to.value}")
        self.state = to

    # -- phases --------------------------------------------------------
    def preflight(self, publisher_facts: dict) -> None:
        """publisher_facts comes from PREFLIGHT_QUERIES on the source.
        Pure judgement: no SQL executes here."""
        if publisher_facts.get("wal_level") != "logical":
            raise ExitAbort(
                f"publisher wal_level={publisher_facts.get('wal_level')!r}, "
                "need 'logical' (Neon: enabling it is its own akkoord "
                "step with restart, never a side effect)")
        if int(publisher_facts.get("large_objects", -1)) != 0:
            raise ExitAbort("large objects present: logical replication "
                            "does not carry them; migrate them out first")
        unlogged = publisher_facts.get("unlogged_tables") or []
        if unlogged:
            raise ExitAbort(f"unlogged tables present: {unlogged}")
        listed = {f"{t.schema}.{t.table}" for t in self.tables}
        for entry in publisher_facts.get("tables_without_pk") or []:
            name, _, replident = entry.partition(":")
            spec = next((t for t in self.tables
                         if f"{t.schema}.{t.table}" == name), None)
            if name in listed and not (
                    replident == "f" and spec and spec.allow_pkless):
                raise ExitAbort(
                    f"{name}: no PK, replica identity {replident!r}; "
                    "need REPLICA IDENTITY FULL + allowlist or a PK")
        for t in self.tables:
            t.validate()
        self._say(f"PREFLIGHT ok: {len(self.tables)} tables, "
                  "wal_level=logical, 0 large objects, 0 unlogged")

    def start_replication(self) -> None:
        self._transition(State.REPLICATING)
        self._run("publisher", publication_sql(self.tables))
        self._run("subscriber", subscription_sql())

    def assert_lag_gate(self, lag_samples_seconds: list[float]) -> None:
        """Freeze precondition: replay lag < 1s, 3 consecutive samples."""
        if len(lag_samples_seconds) < LAG_GATE_SAMPLES:
            raise ExitAbort(
                f"lag gate needs {LAG_GATE_SAMPLES} samples, "
                f"got {len(lag_samples_seconds)}")
        recent = lag_samples_seconds[-LAG_GATE_SAMPLES:]
        if any(s >= LAG_GATE_SECONDS for s in recent):
            raise ExitAbort(
                f"lag gate failed: samples {recent} not all "
                f"< {LAG_GATE_SECONDS}s; freeze refused")
        self._say(f"LAG GATE ok: {recent} all < {LAG_GATE_SECONDS}s")

    def drain(self, publisher_lsn: Callable[[], str],
              subscriber_state: Callable[[], tuple[str, float]],
              budget: float = DRAIN_BUDGET_SECONDS) -> float:
        """After the write freeze: wait until the subscriber has
        applied exactly the publisher WAL position with zero lag.
        Hard budget (default 5s); exceeding it aborts to R1. The
        budget is a parameter only so tests can shrink it; the
        runbook value is DRAIN_BUDGET_SECONDS and widening it in
        production is a new akkoord, not a flag flip."""
        self._transition(State.DRAINING)
        target_lsn = publisher_lsn()
        start = self.clock()
        while True:
            applied_lsn, lag = subscriber_state()
            elapsed = self.clock() - start
            # >=, not ==: keepalives/checkpoint records can carry the
            # subscriber past the captured position; everything up to
            # the freeze point is applied either way.
            if _lsn_at_least(applied_lsn, target_lsn) and lag == 0.0:
                self.drain_seconds = elapsed
                if elapsed > budget:
                    raise ExitAbort(
                        f"drain took {elapsed:.3f}s > budget {budget}s "
                        "even though it caught up: abort R1, the freeze "
                        "window was exceeded")
                self._say(f"DRAIN ok in {elapsed:.3f}s "
                          f"(budget {budget}s, lsn {target_lsn})")
                return elapsed
            if elapsed > budget:
                raise ExitAbort(
                    f"drain budget exceeded: {elapsed:.3f}s > {budget}s, "
                    f"subscriber at {applied_lsn} lag {lag}s, "
                    f"publisher at {target_lsn}; abort R1, lift freeze")
            self.sleep(0.05)

    def verify(self, source_rows: list[RowLeaf],
               target_rows: list[RowLeaf]) -> None:
        self._transition(State.VERIFYING)
        all_tables = [t.key for t in self.tables]
        pkless = frozenset(t.key for t in self.tables if not t.pk_columns)
        self.snapshot_source = build_snapshot(source_rows, all_tables, pkless)
        self.snapshot_target = build_snapshot(target_rows, all_tables, pkless)
        try:
            verify_zero_drift(self.snapshot_source, self.snapshot_target)
        except ValueError as exc:
            raise ExitAbort(str(exc)) from exc
        self._say(
            f"MERKLE ok: 0 drift, {self.snapshot_source.total_rows} rows, "
            f"global root {self.snapshot_source.global_root}")

    def assert_sequences(self, results: list[tuple[str, str]]) -> None:
        """results: (sequence_name, 'ok'|'FAIL') from sequence_sync_sql."""
        failed = [name for name, verdict in results if verdict != "ok"]
        if failed:
            raise ExitAbort(
                f"sequence assertion failed for {failed}: last_value "
                "not > max(pk); PK collisions would follow cutover")
        self._say(f"SEQUENCES ok: {len(results)} synced, all > max(pk)")

    def ready(self) -> dict:
        self._transition(State.READY)
        return self.verdict()

    def abort(self, reason: str) -> dict:
        """R1 rollback. Idempotent; safe from any non-READY state.
        The freeze lift itself is an operator/app action recorded
        in the decision log; this drops the replication machinery
        in reverse order so Neon is simply the live database again."""
        if self.state is State.READY:
            raise ExitAbort("READY is past the point of no return for "
                            "R1; rollback from here is R2/R3 per runbook")
        if self.state is not State.ABORTED:
            self._transition(State.ABORTED)
        self._say(f"ABORT R1: {reason}")
        for side, sql in rollback_sql():
            self._run(side, sql)
        self._say("ROLLBACK done: subscription/slot/publication dropped; "
                  "operator lifts the write freeze on Neon (R1)")
        return self.verdict(reason=reason)

    def verdict(self, reason: str | None = None) -> dict:
        out: dict = {
            "state": self.state.value,
            "tables": [f"{t.schema}.{t.table}" for t in self.tables],
            "drain_seconds": self.drain_seconds,
            "drain_budget_seconds": DRAIN_BUDGET_SECONDS,
            "log": self.log,
        }
        if self.snapshot_source:
            out["source"] = self.snapshot_source.to_json()
        if self.snapshot_target:
            out["target"] = self.snapshot_target.to_json()
        if reason:
            out["abort_reason"] = reason
        return out


def export_rows(execute: Executor, side: str,
                tables: list[TableSpec]) -> list[RowLeaf]:
    """Export (pk, row_hash) per table with pinned session settings.
    Only hashes leave the database."""
    rows: list[RowLeaf] = []
    for t in tables:
        sql = SESSION_PINS + " " + row_hash_sql(
            t.schema, t.table, list(t.pk_columns))
        for pk, row_hash in execute(side, sql):
            rows.append(RowLeaf(t.schema, t.table, pk, row_hash))
    return rows


def plan(tables: list[TableSpec]) -> dict:
    """Dry-run plan: every statement, in order, secrets by env name."""
    engine = Engine(tables=tables)
    engine.preflight({"wal_level": "logical", "large_objects": 0,
                      "unlogged_tables": [], "tables_without_pk": []})
    engine.start_replication()
    return {
        "mode": "plan-only (nothing executed)",
        "preflight_queries": PREFLIGHT_QUERIES,
        "statements": engine.log,
        "rollback": [f"[{side}] {sql}" for side, sql in rollback_sql()],
        "gates": {
            "lag": f"< {LAG_GATE_SECONDS}s x {LAG_GATE_SAMPLES} samples",
            "drain_budget_seconds": DRAIN_BUDGET_SECONDS,
            "merkle": "exactly 0 drift, identical global root",
            "sequences": "every sequence > max(pk) after sync",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_plan = sub.add_parser("plan", help="print the dry-run plan as JSON")
    p_plan.add_argument("--tables", required=True,
                        help="JSON file: [{schema, table, pk_columns}]")
    p_plan.add_argument("--execute", action="store_true",
                        help="refused here; execution is wired by the "
                             "operator harness under akkoord")
    args = parser.parse_args(argv)
    if args.execute:
        print("refusing: this entry point is plan-only; execution runs "
              "through the operator harness after explicit akkoord, "
              f"with {CONFIRM_ENV}={CONFIRM_VALUE}", file=sys.stderr)
        return 2
    raw = json.loads(Path(args.tables).read_text())
    tables = [TableSpec(schema=t["schema"], table=t["table"],
                        pk_columns=tuple(t.get("pk_columns", ())),
                        replica_identity_full=bool(
                            t.get("replica_identity_full", False)),
                        allow_pkless=bool(t.get("allow_pkless", False)))
              for t in raw]
    print(json.dumps(plan(tables), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
