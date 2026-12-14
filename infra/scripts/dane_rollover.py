#!/usr/bin/env python3
"""Automated DANE TLSA rollover controller (DNS-as-code).

Implements exactly the transitions proven in
formal/mail-6a/DaneRollover.tla (PR #75):

  PublishNew   dual-publish the new TLSA next to the old one
  Propagate    wait >= old TTL + margin AND external probes see both
  SwitchNode   switch a node only to a key that is published AND
               propagated (the published conjunct is the TLC finding:
               propagated-alone can strand a node after an abort)
  RemoveTLSA   remove only when no node serves that key and it is not
               the last record; the set is never empty on either side

Invariants checked after every transition:
  ServingKeyVisible   every served key is in the propagated set
  TLSANeverEmpty      published and propagated are both non-empty
  NewKeyPublishedFirst serving "new" implies "new" is published

DNS-as-code: the desired zone lives in infra/dns/zone.rout.be.json.
`plan` is read-only and prints the ordered steps. `apply` additionally
requires --execute AND DANE_EXECUTE_CONFIRM=yes, and talks to the
provider contract (HTTPS JSON, bearer token from env) — no live DNS is
touched by this PR, by CI, or by a plan run.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

PROPAGATION_MARGIN_SECONDS = 300
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class RolloverRefused(Exception):
    """A transition the TLA+ model forbids; the controller stops."""


@dataclass(frozen=True)
class TlsaRecord:
    usage: int
    selector: int
    matching: int
    cert_sha256: str

    def __post_init__(self):
        # Only DANE-EE SPKI SHA-256 (3 1 1) is modelled and allowed.
        if (self.usage, self.selector, self.matching) != (3, 1, 1):
            raise RolloverRefused(f"only TLSA 3 1 1 is allowed, got {self.usage} {self.selector} {self.matching}")
        if not SHA256_HEX.match(self.cert_sha256):
            raise RolloverRefused("TLSA certificate association must be 64 lowercase hex chars (SHA-256)")

    @classmethod
    def from_dict(cls, d: dict) -> "TlsaRecord":
        return cls(int(d["usage"]), int(d["selector"]), int(d["matching"]), str(d["cert_sha256"]).lower())

    def to_dict(self) -> dict:
        return {"usage": self.usage, "selector": self.selector,
                "matching": self.matching, "cert_sha256": self.cert_sha256}


@dataclass
class RolloverState:
    """Mirrors the TLA+ variables, with hashes instead of old/new labels."""
    published: set[str]          # cert hashes in the authoritative zone
    propagated: set[str]         # cert hashes visible to DANE senders
    serving: dict[str, str]      # node -> cert hash it presents
    ttl: int = 3600
    published_at: float | None = None
    rolled_back: bool = False

    def check_invariants(self) -> None:
        if not self.published or not self.propagated:
            raise RolloverRefused("TLSANeverEmpty violated")
        for node, key in self.serving.items():
            if key not in self.propagated:
                raise RolloverRefused(f"ServingKeyVisible violated: {node} serves unpropagated key")

    # -- TLA+ transitions -------------------------------------------------
    def publish_new(self, new_hash: str, now: float) -> None:
        if not SHA256_HEX.match(new_hash):
            raise RolloverRefused("new key hash must be SHA-256 hex")
        if new_hash in self.published:
            raise RolloverRefused("new TLSA already published")
        self.published.add(new_hash)
        self.published_at = now
        self.check_invariants()

    def observe_propagation(self, observed: set[str]) -> None:
        """Probes report what resolvers see; it may only converge toward
        the published set, never invent records."""
        if not observed.issubset(self.published | self.propagated):
            raise RolloverRefused("probe observed a TLSA that was never published")
        self.propagated = set(observed)
        self.check_invariants()

    def propagation_ready(self, now: float, probe_sets: list[set[str]]) -> bool:
        """Gate for switching: TTL+margin elapsed AND at least two
        independent probes see the full published set."""
        if self.published_at is None:
            return False
        if now - self.published_at < self.ttl + PROPAGATION_MARGIN_SECONDS:
            return False
        seeing_full = sum(1 for s in probe_sets if self.published.issubset(s))
        return seeing_full >= 2

    def switch_node(self, node: str, key_hash: str) -> None:
        if node not in self.serving:
            raise RolloverRefused(f"unknown node {node}")
        if self.serving[node] == key_hash:
            raise RolloverRefused(f"{node} already serves that key")
        # SwitchNode guard, verbatim from the model.
        if key_hash not in self.propagated or key_hash not in self.published:
            raise RolloverRefused(
                f"refusing switch of {node}: key must be published AND propagated")
        old = self.serving[node]
        self.serving[node] = key_hash
        if key_hash not in self.published:  # unreachable, defence in depth
            self.serving[node] = old
            raise RolloverRefused("NewKeyPublishedFirst violated")
        self.check_invariants()

    def remove_tlsa(self, key_hash: str) -> None:
        if key_hash not in self.published:
            raise RolloverRefused("TLSA not published")
        if len(self.published) <= 1:
            raise RolloverRefused("refusing to empty the TLSA set")
        if any(k == key_hash for k in self.serving.values()):
            raise RolloverRefused("refusing to remove a TLSA a node still serves")
        self.published.discard(key_hash)
        self.check_invariants()


def plan_rollover(state: RolloverState, new_hash: str, now: float,
                  probe_sets: list[set[str]]) -> list[dict]:
    """Ordered, read-only plan from the current state to completion.
    Each step names its guard so a reviewer sees why it is safe."""
    steps: list[dict] = []
    if new_hash not in state.published:
        steps.append({"step": "publish-new", "hash": new_hash,
                      "guard": "dual-publish; nothing serves the new key yet"})
        return steps + [{"step": "wait-propagation",
                         "wait_seconds": state.ttl + PROPAGATION_MARGIN_SECONDS,
                         "guard": ">= old TTL + margin and >=2 probes see both records"}]
    if not state.propagation_ready(now, probe_sets):
        wait = 0
        if state.published_at is not None:
            wait = max(0, int(state.ttl + PROPAGATION_MARGIN_SECONDS - (now - state.published_at)))
        return [{"step": "wait-propagation", "wait_seconds": wait,
                 "guard": ">= old TTL + margin and >=2 probes see both records"}]
    for node in sorted(state.serving):
        if state.serving[node] != new_hash:
            steps.append({"step": "switch-node", "node": node, "hash": new_hash,
                          "guard": "key published AND propagated (SwitchNode)"})
    if steps:
        return steps
    for key in sorted(state.published):
        if key != new_hash:
            steps.append({"step": "remove-tlsa", "hash": key,
                          "guard": "no node serves it and set stays non-empty (RemoveTLSA)"})
    if not steps:
        steps.append({"step": "complete", "guard": "only the new key published, propagated and served"})
    return steps


def load_zone(path: Path) -> dict:
    zone = json.loads(path.read_text())
    if zone.get("zone") != "rout.be":
        raise RolloverRefused("zone file must declare zone rout.be")
    for host in zone.get("mx_hosts", []):
        for rec in host.get("tlsa", []):
            if rec.get("cert_sha256") in (None, "", "REPLACE_WITH_SPKI_SHA256"):
                raise RolloverRefused(
                    f"{host.get('name')}: TLSA hash is a placeholder; refusing to plan on invented DNS")
            TlsaRecord.from_dict(rec)
    return zone


def apply_via_provider(actions: list[dict]) -> None:
    """Provider contract: POST {actions} to DANE_PROVIDER_ENDPOINT with a
    bearer token. Only reachable behind --execute + confirm env."""
    endpoint = os.environ.get("DANE_PROVIDER_ENDPOINT", "")
    token = os.environ.get("DANE_PROVIDER_TOKEN", "")
    if not endpoint.startswith("https://") or not token:
        raise RolloverRefused("DANE_PROVIDER_ENDPOINT (https) and DANE_PROVIDER_TOKEN are required to apply")
    req = urllib.request.Request(
        endpoint, method="POST",
        data=json.dumps({"zone": "rout.be", "actions": actions}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - operator-configured https
        if resp.status >= 300:
            raise RolloverRefused(f"provider refused apply ({resp.status})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "apply"])
    parser.add_argument("--zone", default="infra/dns/zone.rout.be.json")
    parser.add_argument("--observed", required=True,
                        help="JSON: {published:[hash], propagated:[hash], serving:{node:hash}, ttl, published_at, probes:[[hash]]}")
    parser.add_argument("--new-hash", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    try:
        load_zone(Path(args.zone))
        obs = json.loads(Path(args.observed).read_text())
        state = RolloverState(
            published=set(obs["published"]), propagated=set(obs["propagated"]),
            serving=dict(obs["serving"]), ttl=int(obs.get("ttl", 3600)),
            published_at=obs.get("published_at"))
        state.check_invariants()
        probes = [set(p) for p in obs.get("probes", [])]
        steps = plan_rollover(state, args.new_hash.lower(), time.time(), probes)
        print(json.dumps({"dry_run": args.command == "plan" or not args.execute, "steps": steps}, indent=2))
        if args.command == "apply":
            if not args.execute or os.environ.get("DANE_EXECUTE_CONFIRM") != "yes":
                print("apply refused: needs --execute and DANE_EXECUTE_CONFIRM=yes", file=sys.stderr)
                return 2
            apply_via_provider(steps)
            print("applied via provider contract")
        return 0
    except RolloverRefused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
