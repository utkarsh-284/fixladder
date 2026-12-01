"""The Finding schema — one shape every scanner produces.

Phase 1 of IMPLEMENTATION-PLAN.md. Every later phase plugs into this, so changing it in
week six means rewriting everything. It is deliberately small and deliberately strict.

Three rules the schema enforces rather than requests:

1. `reachable` is `True`, `False`, or `None`. `None` means NOT COMPUTED - never
   "probably fine". A string like "unknown" is rejected, so nothing can smuggle a guess
   in as a value.
2. `provenance` is required. A verdict we cannot attribute to an exact ruleset, scanner
   and snapshot is not auditable, and auditability is a product promise.
3. `finding_id` is derived, never supplied. The same weakness in the same place gets the
   same id on every run, so the ledger can track one finding across its whole life.

A note on `location`: IMPLEMENTATION-PLAN.md sketched it as file+line or service+port.
That is too narrow - a vulnerable dependency has no line number, and a missing HTTP
header has neither. So location is a tagged dict with a `kind`, and each kind declares
which fields identify it. Adding a kind is additive; changing one breaks ids.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any, Literal

# ── vocabularies ─────────────────────────────────────────────────────────────

Source = Literal["osv", "semgrep", "secrets", "live", "hostconfig"]
SOURCES: tuple[str, ...] = ("osv", "semgrep", "secrets", "live", "hostconfig")

# The finding lifecycle from IMPLEMENTATION-PLAN.md 4.4. Order matters only for reading.
State = Literal[
    "FOUND",
    "DISMISSED",
    "CONFIRMED",
    "FIX_PROPOSED",
    "PROVED",
    "WAITING",
    "DONE",
    "CAME_BACK",
]
STATES: tuple[str, ...] = (
    "FOUND",
    "DISMISSED",
    "CONFIRMED",
    "FIX_PROPOSED",
    "PROVED",
    "WAITING",
    "DONE",
    "CAME_BACK",
)

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "unknown")

# location kind -> the fields that identify it. These fields go into finding_id, in this
# order. Anything else in the location dict is descriptive and does NOT affect the id,
# so enriching a finding later cannot change its identity.
LOCATION_KINDS: dict[str, tuple[str, ...]] = {
    "package": ("manifest", "package", "version"),
    "file": ("file", "line"),
    "endpoint": ("url", "item"),
    "service": ("host", "port"),
}


class InvalidFinding(ValueError):
    """A finding that does not satisfy the schema. Never silently coerced."""


# ── identity ─────────────────────────────────────────────────────────────────


def canonical_location(location: dict[str, Any]) -> str:
    """The identity-bearing part of a location, as a stable string.

    Only the fields named in LOCATION_KINDS take part, so descriptive extras (a summary,
    a label, a why) can be added later without changing any finding_id.
    """
    kind = location.get("kind")
    if kind not in LOCATION_KINDS:
        raise InvalidFinding(f"location kind {kind!r} is not one of {sorted(LOCATION_KINDS)}")
    parts = [kind]
    for key in LOCATION_KINDS[kind]:
        value = location.get(key)
        parts.append("" if value is None else str(value))
    return "|".join(parts)


def make_finding_id(asset_id: str, rule_id: str, location: dict[str, Any]) -> str:
    """Stable identity for one weakness in one place.

    Same inputs always give the same id, on any machine, in any process. Truncated to 16
    hex characters: 64 bits, which is far more than enough to keep an estate's findings
    distinct, and short enough to paste into a conversation.
    """
    if not asset_id:
        raise InvalidFinding("asset_id is required to build a finding_id")
    if not rule_id:
        raise InvalidFinding("rule_id is required to build a finding_id")
    payload = "\x1f".join([asset_id, rule_id, canonical_location(location)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


# ── the record ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Provenance:
    """Everything that influenced this finding, so the verdict can be replayed.

    `prompt_version` and `model` stay None for deterministic sources. A finding that a
    model touched must name the exact model version, or it is not auditable.
    """

    scanner: str
    scanner_version: str
    ruleset_hash: str | None = None
    epss_snapshot: str | None = None
    prompt_version: str | None = None
    model: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "scanner_version": self.scanner_version,
            "ruleset_hash": self.ruleset_hash,
            "epss_snapshot": self.epss_snapshot,
            "prompt_version": self.prompt_version,
            "model": self.model,
        }


@dataclass(frozen=True)
class Finding:
    """One weakness, in one place, from one rule.

    Frozen on purpose. A finding is evidence; changing it in place would lose the history
    the ledger exists to keep. Use `evolve()` to derive a changed copy.
    """

    source: Source
    rule_id: str
    asset_id: str
    location: dict[str, Any]
    provenance: Provenance
    severity: str = "unknown"
    epss: float | None = None
    kev: bool = False
    reachable: bool | None = None
    state: State = "FOUND"
    trigger: dict[str, Any] | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    finding_id: str = ""

    def __post_init__(self) -> None:
        # finding_id is derived, never supplied. Setting it by hand would let two
        # different weaknesses share an identity.
        derived = make_finding_id(self.asset_id, self.rule_id, self.location)
        if self.finding_id and self.finding_id != derived:
            raise InvalidFinding(
                f"finding_id is derived and must not be set by hand "
                f"(given {self.finding_id!r}, derived {derived!r})"
            )
        object.__setattr__(self, "finding_id", derived)
        self.validate()

    def validate(self) -> None:
        if self.source not in SOURCES:
            raise InvalidFinding(f"source {self.source!r} is not one of {list(SOURCES)}")
        if self.state not in STATES:
            raise InvalidFinding(f"state {self.state!r} is not one of {list(STATES)}")
        if self.severity not in SEVERITIES:
            raise InvalidFinding(f"severity {self.severity!r} is not one of {list(SEVERITIES)}")
        # The rule that stops a guess becoming a value.
        if self.reachable is not None and not isinstance(self.reachable, bool):
            raise InvalidFinding(
                f"reachable must be True, False or None (not computed); got {self.reachable!r}"
            )
        if self.epss is not None:
            if not isinstance(self.epss, (int, float)) or isinstance(self.epss, bool):
                raise InvalidFinding(f"epss must be a number or None, got {self.epss!r}")
            if not 0.0 <= float(self.epss) <= 1.0:
                raise InvalidFinding(f"epss must be between 0 and 1, got {self.epss}")
        if not isinstance(self.kev, bool):
            raise InvalidFinding(f"kev must be a bool, got {self.kev!r}")
        if not isinstance(self.provenance, Provenance):
            raise InvalidFinding("provenance is required and must be a Provenance")
        if not self.provenance.scanner or not self.provenance.scanner_version:
            raise InvalidFinding("provenance needs both scanner and scanner_version")
        canonical_location(self.location)  # raises if the kind is unknown

    def evolve(self, **changes: Any) -> Finding:
        """A changed copy. Identity-bearing fields are refused, so an id cannot drift."""
        frozen = {"finding_id", "asset_id", "rule_id", "location"}
        bad = frozen & set(changes)
        if bad:
            raise InvalidFinding(
                f"cannot change identity fields {sorted(bad)} - that would be a "
                f"different finding. Create a new one instead."
            )
        return replace(self, **changes)

    def to_dict(self) -> dict[str, Any]:
        """Serialisable form, with keys in a fixed order.

        Fixed order matters: unstable serialisation of the same data breaks prompt caches
        and makes diffs unreadable. See docs/HARNESS-PRACTICES.md 6.
        """
        return {
            "finding_id": self.finding_id,
            "source": self.source,
            "rule_id": self.rule_id,
            "asset_id": self.asset_id,
            "location": dict(sorted(self.location.items())),
            "severity": self.severity,
            "epss": self.epss,
            "kev": self.kev,
            "reachable": self.reachable,
            "state": self.state,
            "trigger": self.trigger,
            "detail": dict(sorted(self.detail.items())),
            "provenance": self.provenance.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=False, ensure_ascii=False)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        prov = raw.get("provenance") or {}
        if not isinstance(prov, dict):
            raise InvalidFinding("provenance must be an object")
        known = {
            "scanner",
            "scanner_version",
            "ruleset_hash",
            "epss_snapshot",
            "prompt_version",
            "model",
        }
        return cls(
            source=raw["source"],
            rule_id=raw["rule_id"],
            asset_id=raw["asset_id"],
            location=dict(raw["location"]),
            provenance=Provenance(**{k: v for k, v in prov.items() if k in known}),
            severity=raw.get("severity", "unknown"),
            epss=raw.get("epss"),
            kev=bool(raw.get("kev", False)),
            reachable=raw.get("reachable"),
            state=raw.get("state", "FOUND"),
            trigger=raw.get("trigger"),
            detail=dict(raw.get("detail") or {}),
        )
