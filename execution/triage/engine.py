"""Deterministic, offline, zero-dependency agentic triage engine for RBA notables.

Pipeline (pure functional evaluation with read-only Splunk adapters):

    fetch_notables -> build_timeline -> enrich -> disposition -> recommend_actions -> story

Design rules (see ``docs/AGENTIC_TRIAGE.md``):

* **Trust-but-verify**: the verdict (``disposition``) and containment actions are produced by
  explicit, auditable rules. A narrator (template or LLM) may describe the verdict, but cannot alter it.
* **Human in the loop**: every containment action carries ``requires_approval=True`` and
  ``executed=False``; no host or identity state is ever altered automatically.
* **Read-only Splunk access**: all SPL queries are strictly read-only; ``risk_object`` values are
  validated against :data:`RISK_OBJECT_PATTERN` prior to interpolation (SPL-injection guard).
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Mapping, Protocol, Sequence

LOGGER = logging.getLogger("rba.triage")

# --------------------------------------------------------------------------------------
# Constants & Validation
# --------------------------------------------------------------------------------------

RISK_OBJECT_PATTERN: str = r"^[A-Za-z0-9._@\-\$]{1,128}$"
_RISK_OBJECT_RE = re.compile(RISK_OBJECT_PATTERN)
TRIAGE_ID_PATTERN: str = r"^TRG-[0-9a-f]{12}$"
_TRIAGE_ID_RE = re.compile(TRIAGE_ID_PATTERN)
REVIEWER_PATTERN: str = r"^[A-Za-z0-9._@\-]{1,64}$"
_REVIEWER_RE = re.compile(REVIEWER_PATTERN)

APP_CONTEXT: str = "rba_siem"

NOTABLE_SEARCHES: dict[str, str] = {
    "co_occurrence": "RBA Notable - High Fidelity Signal Co-Occurrence",
    "escalation": "RBA Notable - Kill Chain Multi-Tactic Escalation",
    "lateral": "RBA Notable - Lateral Movement Fan-Out",
    "reconnaissance": "RBA Notable - Early Reconnaissance Cluster",
}

KILL_CHAIN_ORDER: dict[str, int] = {
    "Reconnaissance": 0,
    "Initial Compromise": 1,
    "Active Foothold": 2,
    "Lateral Propagation": 3,
    "Critical Impact": 4,
}

DISPOSITIONS: tuple[str, ...] = (
    "true_positive",
    "likely_true_positive",
    "needs_review",
    "benign_candidate",
)

FIDELITY_MATURE: float = 0.65
FIDELITY_ELEVATED: float = 0.35
MIN_TACTICS_ESCALATION: int = 3
FANOUT_SUPER_SPREADER: float = 3.0
FANOUT_ACTIVE: float = 1.5
HIGH_BASELINE_SCORE: float = 30.0
HIGH_BASELINE_RATIO: float = 0.5
HIGH_CRITICALITY_MULTIPLIER: float = 1.65

MAX_STORY_CHARS: int = 1600
MAX_TIMELINE_ENTRIES: int = 200

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_TACTIC_RE = re.compile(r"\(([^)]+)\)")


class TriageError(RuntimeError):
    """Raised for validation failures or failed Splunk fetches."""


class SearchClient(Protocol):
    """Subset of ``SplunkClient`` the engine relies on for offline testability."""

    def run_oneshot_search(
        self,
        spl: str,
        *,
        earliest: str = "0",
        latest: str = "now",
        app: str = "search",
        max_count: int = 10000,
        timeout: float = 180.0,
    ) -> list[dict[str, Any]]: ...


def is_valid_risk_object(value: object) -> bool:
    """Return True when ``value`` is safe to interpolate into SPL."""
    return isinstance(value, str) and _RISK_OBJECT_RE.fullmatch(value) is not None


def validate_risk_object(value: object) -> str:
    """Validate a risk_object (SPL-injection guard); return it or raise ``TriageError``."""
    if not is_valid_risk_object(value):
        raise TriageError(f"invalid risk_object (must match {RISK_OBJECT_PATTERN})")
    return str(value)


def validate_triage_id(value: object) -> str:
    if not isinstance(value, str) or _TRIAGE_ID_RE.fullmatch(value) is None:
        raise TriageError(f"invalid triage_id (must match {TRIAGE_ID_PATTERN})")
    return value


def validate_reviewer(value: object) -> str:
    if not isinstance(value, str) or _REVIEWER_RE.fullmatch(value) is None:
        raise TriageError(f"invalid reviewer (must match {REVIEWER_PATTERN})")
    return value


def sanitize_text(value: object, max_chars: int = 200) -> str:
    """Strip control characters/newlines and truncate untrusted telemetry fields."""
    text = _CONTROL_CHARS_RE.sub(" ", str(value if value is not None else ""))
    text = re.sub(r"\s+", " ", text).strip()
    text = text.encode("ascii", "replace").decode("ascii")
    return text[:max_chars]


def _as_list(value: Any) -> list[str]:
    """Normalize Splunk single/multi-value JSON fields to a clean list of strings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if str(v).strip()]
    text = str(value).strip()
    return [text] if text else []


def _num(value: Any, default: float = 0.0) -> float:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _first(value: Any, default: str = "") -> str:
    items = _as_list(value)
    return items[0] if items else default


def _tactic(tactic_field: str) -> str:
    match = _TACTIC_RE.search(tactic_field)
    return match.group(1) if match else tactic_field or "Execution"


# --------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------


@dataclass
class EntityNotable:
    """Consolidated notable findings for one ``risk_object``."""

    risk_object: str
    risk_object_type: str = "unknown"
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)

    def value(self, name: str, default: Any = None) -> Any:
        for row in self.sources.values():
            if row.get(name) not in (None, "", []):
                return row[name]
        return default


@dataclass(frozen=True)
class TimelineEntry:
    """One chronological detection phase for an entity."""

    first_seen: float
    last_seen: float
    hit_count: int
    rule_id: str
    mitre_technique_id: str
    mitre_tactic: str
    kill_chain_phase: str
    signal_type: str
    max_risk_score: float
    max_signal_fidelity_score: float
    max_impact_score: float
    max_trust_score: float
    sample: str
    src_entities: tuple[str, ...] = ()

    @property
    def tactic(self) -> str:
        return _tactic(self.mitre_tactic)

    @property
    def phase_rank(self) -> int:
        return KILL_CHAIN_ORDER.get(self.kill_chain_phase, 2)


@dataclass
class Timeline:
    """Chronological kill-chain view over ``index=risk`` for one entity."""

    risk_object: str
    entries: list[TimelineEntry] = field(default_factory=list)
    risk_object_type: str = ""
    asset_category: str = ""
    criticality_tier: str = ""
    criticality_multiplier: float = 1.0

    @property
    def total_events(self) -> int:
        return sum(e.hit_count for e in self.entries)


@dataclass
class Enrichment:
    """Consolidated threat context evaluated by ``disposition``."""

    risk_object: str
    risk_object_type: str
    asset_category: str
    criticality_tier: str
    criticality_multiplier: float
    tactics: list[str]
    distinct_tactics: int
    kill_chain_phases: list[str]
    max_kill_chain_phase: str
    max_phase_rank: int
    critical_impact: bool
    signal_fidelity_score: float
    high_fidelity_hits: int
    recon_hits: int
    total_events: int
    baseline_score_max: float
    baseline_discount_events: int
    baseline_ratio: float
    lateral_fanout: float
    secondary_entities: int
    downstream_targets: list[str]
    upstream_sources: list[str]
    notable_sources: list[str]
    rules: list[str]
    mitre: list[str]
    notable_priority: str = ""


@dataclass(frozen=True)
class Disposition:
    label: str
    confidence: float
    reasons: tuple[str, ...]
    rule: str


@dataclass(frozen=True)
class Action:
    """A proposed containment step (never executed automatically)."""

    action_id: str
    kind: str
    target: str
    description: str
    destructive: bool
    requires_approval: bool
    executed: bool = False


@dataclass
class StoryContext:
    """Structured, size-bounded input handed to a narrator."""

    enrichment: Enrichment
    disposition: Disposition
    timeline: Timeline


class LLMNarrator(Protocol):
    """Optional hook for an LLM narrator. Returns prose only; cannot alter verdict/actions."""

    def narrate(self, ctx: StoryContext) -> str: ...


@dataclass
class TriageResult:
    triage_id: str
    risk_object: str
    risk_object_type: str
    triage_priority: str
    disposition: Disposition
    story: str
    actions: list[Action]
    enrichment: Enrichment
    created_epoch: int
    approval_status: str = "pending"
    reviewer: str = ""

    def actions_json(self) -> list[dict[str, Any]]:
        return [asdict(a) for a in self.actions]


# --------------------------------------------------------------------------------------
# Splunk Fetchers (Read-Only)
# --------------------------------------------------------------------------------------


def _search(client: SearchClient, spl: str) -> list[dict[str, Any]]:
    return client.run_oneshot_search(spl, earliest="0", latest="now", app=APP_CONTEXT)


def fetch_notables(
    client: SearchClient,
    searches: Mapping[str, str] | None = None,
) -> list[EntityNotable]:
    """Run RBA Notable saved searches and merge findings per risk_object."""
    merged: dict[str, EntityNotable] = {}
    target_searches = searches or NOTABLE_SEARCHES
    for key, name in target_searches.items():
        try:
            rows = _search(client, f'| savedsearch "{name}"')
        except Exception as exc:
            raise TriageError(f"notable search '{name}' failed: {sanitize_text(exc, 300)}") from exc
        for row in rows:
            ident = _first(
                row.get("src_entity")
                if key == "lateral" or "src_entity" in row
                else row.get("risk_object") or row.get("src_user") or row.get("src_host")
            )
            if not is_valid_risk_object(ident):
                LOGGER.warning("skipping notable with invalid identifier (%s)", key)
                continue
            entity = merged.setdefault(ident, EntityNotable(risk_object=ident))
            rtype = _first(row.get("risk_object_type"))
            if rtype and entity.risk_object_type == "unknown":
                entity.risk_object_type = rtype
            entity.sources[key] = dict(row)
    return sorted(
        merged.values(),
        key=lambda p: (-len(p.sources), p.risk_object),
    )


def build_timeline(client: SearchClient, risk_object: str, *, limit: int = MAX_TIMELINE_ENTRIES) -> Timeline:
    """Return chronological kill-chain phases for ``risk_object`` from ``index=risk``."""
    safe = validate_risk_object(risk_object)
    spl = (
        '`risk_data_base` | search risk_object="' + safe + '" '
        "| stats earliest(_time) AS first_seen latest(_time) AS last_seen count AS hit_count "
        "max(risk_score) AS max_risk_score max(signal_fidelity_score) AS max_signal_fidelity_score "
        "max(impact_score) AS max_impact_score max(trust_credit_score) AS max_trust_score "
        "first(raw_summary) AS sample_summary values(src_entity) AS src_entities "
        "first(risk_object_type) AS risk_object_type first(asset_category) AS asset_category "
        "first(criticality_tier) AS criticality_tier max(criticality_multiplier) AS criticality_multiplier "
        "by rule_id mitre_technique_id mitre_tactic kill_chain_phase signal_type "
        f"| sort 0 first_seen | head {int(limit)}"
    )
    rows = _search(client, spl)
    entries: list[TimelineEntry] = []
    meta_type = meta_cat = meta_tier = ""
    meta_cm = 1.0
    for row in rows:
        meta_type = meta_type or _first(row.get("risk_object_type"))
        meta_cat = meta_cat or _first(row.get("asset_category"))
        meta_tier = meta_tier or _first(row.get("criticality_tier"))
        meta_cm = max(meta_cm, _num(row.get("criticality_multiplier"), 1.0))
        entries.append(
            TimelineEntry(
                first_seen=_num(row.get("first_seen")),
                last_seen=_num(row.get("last_seen")),
                hit_count=int(_num(row.get("hit_count"))),
                rule_id=_first(row.get("rule_id")),
                mitre_technique_id=_first(row.get("mitre_technique_id")),
                mitre_tactic=_first(row.get("mitre_tactic")),
                kill_chain_phase=_first(row.get("kill_chain_phase"), "Active Foothold"),
                signal_type=_first(row.get("signal_type"), "Indicator"),
                max_risk_score=_num(row.get("max_risk_score")),
                max_signal_fidelity_score=_num(row.get("max_signal_fidelity_score")),
                max_impact_score=_num(row.get("max_impact_score")),
                max_trust_score=_num(row.get("max_trust_score")),
                sample=sanitize_text(_first(row.get("sample_summary")), 160),
                src_entities=tuple(s for s in _as_list(row.get("src_entities")) if s != safe)[:5],
            )
        )
    entries.sort(key=lambda e: (e.first_seen, e.phase_rank, e.rule_id))
    return Timeline(
        risk_object=safe,
        entries=entries,
        risk_object_type=meta_type,
        asset_category=meta_cat,
        criticality_tier=meta_tier,
        criticality_multiplier=meta_cm,
    )


# --------------------------------------------------------------------------------------
# Enrichment
# --------------------------------------------------------------------------------------


def enrich(
    notable: EntityNotable,
    timeline: Timeline,
    peers: Sequence[EntityNotable] = (),
) -> Enrichment:
    """Synthesize notable search records and timeline events into unified enrichment."""
    entries = timeline.entries

    tactics: list[str] = []
    for entry in entries:
        if entry.mitre_tactic and entry.mitre_tactic not in tactics:
            tactics.append(entry.mitre_tactic)
    for source_key, col in (
        ("co_occurrence", "affected_tactics"),
        ("escalation", "mitre_tactics"),
        ("reconnaissance", "recon_tactics"),
    ):
        for tac in _as_list(notable.sources.get(source_key, {}).get(col)):
            if tac and tac not in tactics:
                tactics.append(tac)
    distinct_tactics = max(
        len(tactics),
        int(_num(notable.sources.get("escalation", {}).get("distinct_tactics"))),
    )

    phases: list[str] = sorted(
        {e.kill_chain_phase for e in entries},
        key=lambda s: KILL_CHAIN_ORDER.get(s, 2),
    )
    if not phases:
        phases = sorted(
            _as_list(notable.sources.get("escalation", {}).get("kill_chain_phases")),
            key=lambda s: KILL_CHAIN_ORDER.get(s, 2),
        )
    max_rank = max((KILL_CHAIN_ORDER.get(s, 2) for s in phases), default=-1)
    max_phase = next((s for s in phases if KILL_CHAIN_ORDER.get(s, 2) == max_rank), "None")

    high_fidelity_hits = sum(e.hit_count for e in entries if e.signal_type == "High-Impact")
    recon_hits = sum(e.hit_count for e in entries if e.signal_type != "High-Impact")
    if not entries:
        high_fidelity_hits = int(_num(notable.value("high_impact_count")))
        recon_hits = int(_num(notable.value("indicator_count")))
    total_events = max(timeline.total_events, high_fidelity_hits + recon_hits)
    baseline_discount_events = sum(e.hit_count for e in entries if e.max_trust_score > 0)
    baseline_score_max = max((e.max_trust_score for e in entries), default=0.0)
    baseline_ratio = round(baseline_discount_events / total_events, 4) if total_events else 0.0

    signal_fidelity_score = max(
        _num(notable.sources.get("co_occurrence", {}).get("signal_fidelity_score"), -1.0),
        max((e.max_signal_fidelity_score for e in entries), default=-1.0),
    )

    lateral_row = notable.sources.get("lateral", {})
    lateral_fanout = _num(lateral_row.get("max_lateral_fanout"))
    downstream_targets = [
        t for t in _as_list(lateral_row.get("downstream_targets"))
        if t != notable.risk_object
    ]
    upstream_sources = sorted(
        p.risk_object
        for p in peers
        if p.risk_object != notable.risk_object
        and notable.risk_object in _as_list(p.sources.get("lateral", {}).get("downstream_targets"))
    )

    rules = sorted({e.rule_id for e in entries if e.rule_id})
    mitre = sorted({e.mitre_technique_id for e in entries if e.mitre_technique_id})
    if not rules:
        rules = sorted(_as_list(notable.value("active_rules")) or _as_list(notable.value("co_occurring_rules")))
    if not mitre:
        mitre = sorted(_as_list(notable.value("mitre_techniques")))

    return Enrichment(
        risk_object=notable.risk_object,
        risk_object_type=(
            notable.risk_object_type if notable.risk_object_type != "unknown" else timeline.risk_object_type or "unknown"
        ),
        asset_category=_first(notable.value("asset_category"), timeline.asset_category or "Standard Workstation"),
        criticality_tier=_first(notable.value("criticality_tier"), timeline.criticality_tier or "Tier-3 (Baseline)"),
        criticality_multiplier=max(
            _num(notable.value("criticality_multiplier"), 1.0),
            timeline.criticality_multiplier,
        ),
        tactics=tactics,
        distinct_tactics=distinct_tactics,
        kill_chain_phases=phases,
        max_kill_chain_phase=max_phase,
        max_phase_rank=max_rank,
        critical_impact="Critical Impact" in phases,
        signal_fidelity_score=round(signal_fidelity_score, 4),
        high_fidelity_hits=high_fidelity_hits,
        recon_hits=recon_hits,
        total_events=total_events,
        baseline_score_max=baseline_score_max,
        baseline_discount_events=baseline_discount_events,
        baseline_ratio=baseline_ratio,
        lateral_fanout=lateral_fanout,
        secondary_entities=int(_num(lateral_row.get("secondary_entities"))),
        downstream_targets=downstream_targets[:10],
        upstream_sources=upstream_sources[:10],
        notable_sources=sorted(notable.sources.keys()),
        rules=rules,
        mitre=mitre,
        notable_priority=_first(notable.sources.get("escalation", {}).get("triage_priority")),
    )


# --------------------------------------------------------------------------------------
# Disposition Logic
# --------------------------------------------------------------------------------------


def _clip(value: float, low: float = 0.0, high: float = 0.99) -> float:
    return round(max(low, min(high, value)), 2)


def disposition(e: Enrichment) -> Disposition:
    """Classify an entity using deterministic, ordered, fully auditable rules."""
    corroboration = 0.0
    corroboration_notes: list[str] = []
    if e.lateral_fanout >= FANOUT_SUPER_SPREADER:
        corroboration += 0.02
        corroboration_notes.append(f"high lateral fanout={e.lateral_fanout:g}")
    if e.criticality_multiplier >= HIGH_CRITICALITY_MULTIPLIER:
        corroboration += 0.02
        corroboration_notes.append(f"high-criticality asset (x{e.criticality_multiplier:g})")
    if e.high_fidelity_hits >= 10:
        corroboration += 0.01
        corroboration_notes.append(f"{e.high_fidelity_hits} high-fidelity detection hits")
    baseline_penalty = 0.2 * e.baseline_ratio

    # Rule 0: No data found.
    if e.total_events == 0 and not e.notable_sources:
        return Disposition("needs_review", 0.2, ("no risk events or notables found for this entity",), "R0_NO_DATA")

    # Rule 1: High-fidelity multi-tactic escalation culminating in critical impact.
    if e.signal_fidelity_score > FIDELITY_MATURE and e.distinct_tactics >= MIN_TACTICS_ESCALATION and e.critical_impact:
        reasons = [
            f"signal fidelity score={e.signal_fidelity_score:g} > {FIDELITY_MATURE}",
            f"{e.distinct_tactics} distinct MITRE tactics observed (>= {MIN_TACTICS_ESCALATION})",
            "Critical Impact kill-chain phase reached",
        ] + corroboration_notes
        return Disposition("true_positive", _clip(0.93 + corroboration - baseline_penalty), tuple(reasons), "R1_MULTI_TACTIC_CRITICAL_IMPACT")

    # Rule 2: Strong partial evidence.
    likely_reasons: list[str] = []
    if e.signal_fidelity_score > FIDELITY_MATURE and e.distinct_tactics >= 2:
        likely_reasons.append(f"fidelity score={e.signal_fidelity_score:g} > {FIDELITY_MATURE} across {e.distinct_tactics} tactics")
    if e.critical_impact and e.signal_fidelity_score > FIDELITY_ELEVATED:
        likely_reasons.append(f"Critical Impact with elevated fidelity score={e.signal_fidelity_score:g} > {FIDELITY_ELEVATED}")
    if e.lateral_fanout >= FANOUT_SUPER_SPREADER and e.max_phase_rank >= KILL_CHAIN_ORDER["Active Foothold"]:
        likely_reasons.append(f"active lateral propagation fanout={e.lateral_fanout:g}")
    if e.signal_fidelity_score > FIDELITY_ELEVATED and e.distinct_tactics >= MIN_TACTICS_ESCALATION and e.high_fidelity_hits >= 1:
        likely_reasons.append(
            f"fidelity score={e.signal_fidelity_score:g} across {e.distinct_tactics} tactics with {e.high_fidelity_hits} high-fidelity hits"
        )
    if likely_reasons:
        reasons = likely_reasons + corroboration_notes
        return Disposition("likely_true_positive", _clip(0.78 + corroboration - baseline_penalty), tuple(reasons), "R2_STRONG_PARTIAL_EVIDENCE")

    # Rule 3: Reconnaissance only with high trusted baseline context.
    recon_only = bool(e.kill_chain_phases) and e.max_phase_rank <= KILL_CHAIN_ORDER["Reconnaissance"]
    if (
        recon_only
        and e.high_fidelity_hits == 0
        and e.lateral_fanout < FANOUT_ACTIVE
        and (e.baseline_score_max >= HIGH_BASELINE_SCORE or e.baseline_ratio >= HIGH_BASELINE_RATIO)
    ):
        reasons = [
            "only Reconnaissance-phase activity observed without escalation or high-fidelity detections",
            f"strong trusted baseline match (max score {e.baseline_score_max:g}, {e.baseline_ratio:.0%} of events discounted)",
        ]
        conf = _clip(0.70 + 0.25 * e.baseline_ratio + (0.05 if e.baseline_score_max >= HIGH_BASELINE_SCORE else 0.0), high=0.95)
        return Disposition("benign_candidate", conf, tuple(reasons), "R3_RECON_TRUSTED_BASELINE")

    # Rule 4: Ambiguous evidence requiring human SOC review.
    reasons4: list[str] = []
    if recon_only:
        reasons4.append("Reconnaissance-phase activity only; insufficient trusted baseline context to dismiss")
        conf4 = 0.55
    else:
        reasons4.append(
            f"ambiguous evidence: fidelity={e.signal_fidelity_score:g}, {e.distinct_tactics} tactic(s), max phase {e.max_kill_chain_phase}"
        )
        conf4 = 0.5 + (0.1 if e.signal_fidelity_score > FIDELITY_ELEVATED else 0.0)
    if e.baseline_ratio > 0:
        reasons4.append(f"{e.baseline_ratio:.0%} of events matched trusted baseline discounts")
    return Disposition("needs_review", _clip(conf4 + corroboration - baseline_penalty), tuple(reasons4 + corroboration_notes), "R4_AMBIGUOUS_EVIDENCE")


def triage_priority(e: Enrichment, d: Disposition) -> str:
    """Map disposition + asset criticality to an operational queue priority."""
    if d.label == "true_positive":
        return "P1-Critical"
    if d.label == "likely_true_positive":
        return "P2-High"
    if d.label == "needs_review" and (
        e.criticality_multiplier >= HIGH_CRITICALITY_MULTIPLIER or e.lateral_fanout >= FANOUT_ACTIVE or e.high_fidelity_hits > 0
    ):
        return "P3-Medium"
    return "P4-Low"


# --------------------------------------------------------------------------------------
# Recommended Actions (Simulation Proposal Only)
# --------------------------------------------------------------------------------------

_APPROVAL_REQUIRED_KINDS: frozenset[str] = frozenset({"baseline_allowlist", "harden_preventive"})


def _mk(idx: int, kind: str, target: str, description: str, destructive: bool) -> Action:
    return Action(
        action_id=f"ACT-{idx}",
        kind=kind,
        target=target,
        description=description,
        destructive=destructive,
        requires_approval=destructive or kind in _APPROVAL_REQUIRED_KINDS,
    )


def recommend_actions(e: Enrichment, d: Disposition) -> list[Action]:
    """Propose containment steps. Destructive or coverage-altering actions require human approval."""
    obj = e.risk_object
    is_ip = bool(_IPV4_RE.fullmatch(obj))
    is_cloud = obj.lower().startswith(("aws-", "azure-", "gcp-")) or "cloud" in e.asset_category.lower()
    is_user = e.risk_object_type.lower() == "user"
    is_tier0 = e.criticality_multiplier >= 2.0 or "domain controller" in e.asset_category.lower()
    steps: list[tuple[str, str, str, bool]] = []

    if d.label in ("true_positive", "likely_true_positive"):
        steps.append(("snapshot_forensics", obj, "Capture memory, disk, and forensic logs of the entity prior to containment.", False))
        if is_ip:
            steps.append(("block_ip", obj, f"Block IP {obj} at the perimeter firewall (ingress and egress).", True))
        elif is_cloud:
            steps.append(("revoke_tokens", obj, "Revoke active IAM sessions/access keys and deny new token generation for the principal.", True))
            steps.append(("rotate_credentials", obj, "Rotate cloud access keys/credentials and audit recent IAM role assumptions.", True))
        elif is_user:
            steps.append(("disable_account", obj, "Disable the user account and terminate active Kerberos/SAML sessions.", True))
            steps.append(("revoke_tokens", obj, "Revoke OAuth/refresh tokens and Kerberos tickets for the identity.", True))
            steps.append(("rotate_credentials", obj, "Force password reset and re-enrol MFA devices.", True))
        else:
            steps.append(("isolate_host", obj, "Network-isolate the host via EDR containment policy (maintain telemetry uplink).", True))
            steps.append(("revoke_tokens", obj, "Revoke active logon sessions and tickets for accounts observed on this host.", True))
            desc = "Rotate credentials of accounts observed on this host."
            if is_tier0:
                desc += " Tier-0 asset: plan KRBTGT double-reset and enterprise identity forest audit."
            steps.append(("rotate_credentials", obj, desc, True))
        if e.downstream_targets:
            steps.append((
                "isolate_lateral_targets",
                ",".join(e.downstream_targets[:10]),
                f"Quarantine and inspect {len(e.downstream_targets)} downstream entity target(s) reached via lateral propagation from {obj}.",
                True,
            ))
        steps.append(("increase_monitoring", obj, "Elevate telemetry auditing verbosity and alert on subsequent events for this entity.", False))
    elif d.label == "needs_review":
        steps.append(("analyst_review", obj, "SOC analyst manual inspection of chronological timeline and evidence snippet.", False))
        steps.append(("increase_monitoring", obj, "Monitor for phase escalation beyond Reconnaissance (Active Foothold, Lateral, Impact).", False))
        if e.max_phase_rank <= KILL_CHAIN_ORDER["Reconnaissance"]:
            steps.append(("harden_preventive", obj, "Enforce strict MFA verification and scoped least-privilege role boundaries.", False))
    else:  # benign_candidate
        steps.append(("analyst_review", obj, "Confirm the observed behavior matches authorized administrative maintenance.", False))
        steps.append((
            "baseline_allowlist",
            obj,
            "Following verification, add the signed maintenance binary to trusted_admin_baselines (adjusts detection threshold).",
            False,
        ))

    return [_mk(i + 1, kind, target, desc, destructive) for i, (kind, target, desc, destructive) in enumerate(steps)]


# --------------------------------------------------------------------------------------
# Incident Narrative
# --------------------------------------------------------------------------------------


class TemplateNarrator:
    """Default deterministic narrator operating fully offline without external LLM dependencies."""

    def narrate(self, ctx: StoryContext) -> str:
        e, d, t = ctx.enrichment, ctx.disposition, ctx.timeline
        parts: list[str] = [
            f"[{d.label.upper()} {d.confidence:.0%}] {e.risk_object} ({e.risk_object_type}) classified as "
            f"{e.asset_category}, {e.criticality_tier}, criticality multiplier x{e.criticality_multiplier:g}."
        ]
        if t.entries:
            chain = []
            for i, entry in enumerate(t.entries[:8], start=1):
                chain.append(
                    f"{i}) {entry.tactic} [{entry.rule_id}/{entry.mitre_technique_id}, {entry.kill_chain_phase}, "
                    f"{entry.hit_count} hit(s)]"
                )
            more = f" (+{len(t.entries) - 8} additional phases)" if len(t.entries) > 8 else ""
            parts.append("Kill chain progression: " + " -> ".join(chain) + more + ".")
        parts.append(
            f"Escalation reached {e.max_kill_chain_phase} across {e.distinct_tactics} MITRE tactic(s); "
            f"signal fidelity={e.signal_fidelity_score:g}, {e.high_fidelity_hits} high-fidelity / {e.recon_hits} recon hit(s)."
        )
        if e.lateral_fanout > 0:
            parts.append(
                f"Lateral propagation fanout={e.lateral_fanout:g} ({e.secondary_entities} secondary entity targets)"
                + (f", including {', '.join(e.downstream_targets[:3])}." if e.downstream_targets else ".")
            )
        if e.upstream_sources:
            parts.append(f"Likely compromised via lateral movement from: {', '.join(e.upstream_sources[:3])}.")
        if e.baseline_discount_events:
            parts.append(
                f"Trusted baseline context: {e.baseline_ratio:.0%} of events discounted (max baseline score {e.baseline_score_max:g})."
            )
        snippets = [en.sample for en in t.entries if en.sample][:3]
        if snippets:
            parts.append("Evidence telemetry: " + " | ".join(f'"{s[:100]}"' for s in snippets) + ".")
        parts.append("Decision rationale: " + "; ".join(d.reasons) + ".")
        return " ".join(parts)


def story(
    e: Enrichment,
    d: Disposition,
    timeline: Timeline,
    narrator: LLMNarrator | None = None,
    *,
    max_chars: int = MAX_STORY_CHARS,
) -> str:
    """Generate human-readable incident narrative. Narrator prose cannot alter mathematical verdict."""
    ctx = StoryContext(enrichment=e, disposition=d, timeline=timeline)
    text = ""
    if narrator is not None:
        try:
            text = sanitize_text(narrator.narrate(ctx), max_chars)
        except Exception as exc:
            LOGGER.warning("narrator hook failed (%s); falling back to deterministic template", type(exc).__name__)
    if not text:
        text = sanitize_text(TemplateNarrator().narrate(ctx), max_chars)
    return text


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------


def make_triage_id(risk_object: str, label: str, created_epoch: int) -> str:
    digest = hashlib.sha256(f"{risk_object}|{label}|{created_epoch}".encode("utf-8")).hexdigest()
    return f"TRG-{digest[:12]}"


def triage_from_parts(
    notable: EntityNotable,
    timeline: Timeline,
    peers: Sequence[EntityNotable] = (),
    *,
    narrator: LLMNarrator | None = None,
    now: Callable[[], float] = time.time,
) -> TriageResult:
    """Pure triage evaluation of one entity from pre-fetched telemetry."""
    enrichment = enrich(notable, timeline, peers)
    verdict = disposition(enrichment)
    created = int(now())
    return TriageResult(
        triage_id=make_triage_id(notable.risk_object, verdict.label, created),
        risk_object=notable.risk_object,
        risk_object_type=enrichment.risk_object_type,
        triage_priority=triage_priority(enrichment, verdict),
        disposition=verdict,
        story=story(enrichment, verdict, timeline, narrator),
        actions=recommend_actions(enrichment, verdict),
        enrichment=enrichment,
        created_epoch=created,
    )


def triage_entity(
    client: SearchClient,
    risk_object: str,
    *,
    notables: Sequence[EntityNotable] | None = None,
    narrator: LLMNarrator | None = None,
    now: Callable[[], float] = time.time,
) -> TriageResult:
    """Fetch read-only telemetry and evaluate deterministic triage for a single entity."""
    safe = validate_risk_object(risk_object)
    all_notables = list(notables) if notables is not None else fetch_notables(client)
    notable = next((p for p in all_notables if p.risk_object == safe), EntityNotable(risk_object=safe))
    timeline = build_timeline(client, safe)
    return triage_from_parts(notable, timeline, all_notables, narrator=narrator, now=now)


PRIORITY_ORDER: dict[str, int] = {"P1-Critical": 0, "P2-High": 1, "P3-Medium": 2, "P4-Low": 3}


def triage_all(
    client: SearchClient,
    *,
    limit: int | None = None,
    narrator: LLMNarrator | None = None,
    now: Callable[[], float] = time.time,
    progress: Callable[[int, int, str], None] | None = None,
) -> list[TriageResult]:
    """Triage all current notable entities; returns results sorted by priority then confidence."""
    notables = fetch_notables(client)
    targets = notables[:limit] if limit else notables
    results: list[TriageResult] = []
    for i, notable in enumerate(targets, start=1):
        if progress:
            progress(i, len(targets), notable.risk_object)
        timeline = build_timeline(client, notable.risk_object)
        results.append(triage_from_parts(notable, timeline, notables, narrator=narrator, now=now))
    results.sort(key=lambda r: (PRIORITY_ORDER.get(r.triage_priority, 9), -r.disposition.confidence, r.risk_object))
    return results
