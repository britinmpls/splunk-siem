"""Approval queue persistence for agentic triage (``index=triage``, append-only).

* Triage results and approval decisions are **appended** as new events; the newest event per
  ``triage_id`` (by ``event_epoch``) wins. Nothing is ever deleted or overwritten in place.
* "approved" records *intent only* (``simulation_only="true"``): no code executes containment
  actions on any host, identity, or cloud infrastructure.
* Reads filter on ``app_version="rba_v2"`` and pass through :class:`ReadOnlyClient`.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable, Sequence

from execution.triage.engine import (
    APP_CONTEXT,
    SearchClient,
    TriageError,
    TriageResult,
    sanitize_text,
    validate_reviewer,
    validate_risk_object,
    validate_triage_id,
)

TRIAGE_INDEX: str = "triage"
APP_VERSION: str = "rba_v2"

#: Exact field names of events in ``index=triage`` (consumed by dashboards and CLI).
TRIAGE_FIELDS: tuple[str, ...] = (
    "triage_id",
    "risk_object",
    "risk_object_type",
    "triage_priority",
    "disposition",
    "confidence",
    "story",
    "recommended_actions",
    "approval_status",
    "reviewer",
    "created_epoch",
    "event_type",
    "event_epoch",
    "decided_via",
    "decision_note",
    "simulation_only",
    "app_version",
    "asset_category",
    "criticality_multiplier",
    "signal_fidelity_score",
    "distinct_tactics",
    "max_kill_chain_phase",
    "max_lateral_fanout",
    "notable_sources",
    "disposition_rule",
    "reasons",
)
_NUMERIC_FIELDS: frozenset[str] = frozenset(
    {
        "confidence",
        "created_epoch",
        "event_epoch",
        "criticality_multiplier",
        "signal_fidelity_score",
        "distinct_tactics",
        "max_lateral_fanout",
    }
)
APPROVAL_STATES: tuple[str, ...] = ("pending", "approved", "rejected")
DECISIONS: tuple[str, ...] = ("approved", "rejected")

SIMULATION_NOTICE: str = (
    "SIMULATION ONLY: approving records analyst intent in index=triage. "
    "Nothing is executed on any host, identity, or cloud account."
)

_MUTATING_SPL_RE = re.compile(
    r"(?:^|[|\[])\s*(?:delete|collect|outputlookup|outputcsv|sendemail|sendalert|script|run|map|"
    r"tscollect|mcollect|meventcollect|dump|sistats|import|crawl|input|loadjob\s+savedsearch)\b",
    re.IGNORECASE,
)


def assert_read_only_spl(spl: str) -> str:
    """Raise ``TriageError`` if ``spl`` contains a state-mutating command."""
    if _MUTATING_SPL_RE.search(spl):
        raise TriageError("refusing non-read-only SPL on a read path")
    return spl


class ReadOnlyClient:
    """Wrap a ``SearchClient`` so only non-mutating SPL passes through."""

    def __init__(self, inner: SearchClient) -> None:
        self._inner = inner

    def run_oneshot_search(self, spl: str, **kwargs: Any) -> list[dict[str, Any]]:
        return self._inner.run_oneshot_search(assert_read_only_spl(spl), **kwargs)


def _spl_str(value: object) -> str:
    """Escape a value for use inside a double-quoted SPL eval string."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    return text.replace("\\", "\\\\").replace('"', '\\"')


def ensure_triage_index(client: Any) -> dict[str, Any]:
    return client.ensure_index(TRIAGE_INDEX)


def result_to_record(result: TriageResult, *, event_epoch: int | None = None) -> dict[str, Any]:
    """Flatten a ``TriageResult`` into ``index=triage`` event fields."""
    e = result.enrichment
    return {
        "triage_id": result.triage_id,
        "risk_object": result.risk_object,
        "risk_object_type": result.risk_object_type,
        "triage_priority": result.triage_priority,
        "disposition": result.disposition.label,
        "confidence": result.disposition.confidence,
        "story": result.story,
        "recommended_actions": json.dumps(result.actions_json(), separators=(",", ":")),
        "approval_status": result.approval_status,
        "reviewer": result.reviewer,
        "created_epoch": result.created_epoch,
        "event_type": "triage_created",
        "event_epoch": event_epoch if event_epoch is not None else result.created_epoch,
        "decided_via": "",
        "decision_note": "",
        "simulation_only": "true",
        "app_version": APP_VERSION,
        "asset_category": e.asset_category,
        "criticality_multiplier": e.criticality_multiplier,
        "signal_fidelity_score": e.signal_fidelity_score,
        "distinct_tactics": e.distinct_tactics,
        "max_kill_chain_phase": e.max_kill_chain_phase,
        "max_lateral_fanout": e.lateral_fanout,
        "notable_sources": ",".join(e.notable_sources),
        "disposition_rule": result.disposition.rule,
        "reasons": json.dumps(list(result.disposition.reasons), separators=(",", ":")),
    }


def build_collect_spl(record: dict[str, Any]) -> str:
    """Build the oneshot ``makeresults | eval ... | collect index=triage`` write statement."""
    unknown = set(record) - set(TRIAGE_FIELDS)
    if unknown:
        raise TriageError(f"unknown triage field(s): {sorted(unknown)}")
    if record.get("approval_status") not in APPROVAL_STATES:
        raise TriageError("approval_status must be pending/approved/rejected")
    validate_triage_id(record.get("triage_id"))
    validate_risk_object(record.get("risk_object"))
    assigns: list[str] = []
    for name in TRIAGE_FIELDS:
        if name not in record:
            continue
        value = record[name]
        if name in _NUMERIC_FIELDS:
            assigns.append(f"{name}={float(value):.6g}" if name not in ("created_epoch", "event_epoch") else f"{name}={int(value)}")
        else:
            assigns.append(f'{name}="{_spl_str(value)}"')
    return (
        "| makeresults | eval " + ", ".join(assigns) + " | fields - _raw "
        f"| collect index={TRIAGE_INDEX}"
    )


def write_record(client: Any, record: dict[str, Any]) -> None:
    """Append one event to ``index=triage`` (the only write operation in Splunk)."""
    client.run_oneshot_search(build_collect_spl(record), earliest="0", latest="now", app=APP_CONTEXT)


def _parse_json_field(raw: Any, default: Any) -> Any:
    try:
        return json.loads(str(raw))
    except (TypeError, ValueError):
        return default


def latest_states(
    client: SearchClient,
    *,
    triage_id: str | None = None,
    risk_object: str | None = None,
    status: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Return newest event per triage_id for app_version='rba_v2'."""
    filters = [f"index={TRIAGE_INDEX}", f'app_version="{APP_VERSION}"']
    if triage_id is not None:
        filters.append(f'triage_id="{validate_triage_id(triage_id)}"')
    if risk_object is not None:
        filters.append(f'risk_object="{validate_risk_object(risk_object)}"')
    spl = "search " + " ".join(filters) + " | eval ev_num=tonumber(event_epoch) | sort 0 - ev_num | dedup triage_id"
    if status is not None:
        if status not in APPROVAL_STATES:
            raise TriageError("status must be pending/approved/rejected")
        spl += f' | search approval_status="{status}"'
    spl += " | fields - _raw ev_num | table " + " ".join(TRIAGE_FIELDS) + f" | head {int(limit)}"
    rows = ReadOnlyClient(client).run_oneshot_search(spl, earliest="0", latest="now", app=APP_CONTEXT)
    states: list[dict[str, Any]] = []
    for row in rows:
        state = {k: (v[0] if isinstance(v, list) and v else v) for k, v in row.items() if not k.startswith("_")}
        state["actions"] = _parse_json_field(state.get("recommended_actions"), [])
        state["reason_list"] = _parse_json_field(state.get("reasons"), [])
        states.append(state)
    return states


def persist_results(
    client: Any,
    results: Sequence[TriageResult],
    *,
    skip_unchanged: bool = True,
) -> tuple[list[TriageResult], list[TriageResult]]:
    """Write new pending triage events. Returns ``(written, skipped_unchanged)``."""
    ensure_triage_index(client)
    existing: dict[str, dict[str, Any]] = {}
    if skip_unchanged:
        for state in latest_states(client, limit=10000):
            obj = str(state.get("risk_object", ""))
            if obj and float(state.get("created_epoch") or 0) >= float(existing.get(obj, {}).get("created_epoch") or 0):
                existing[obj] = state
    written: list[TriageResult] = []
    skipped: list[TriageResult] = []
    for result in results:
        prior = existing.get(result.risk_object)
        if (
            prior
            and prior.get("disposition") == result.disposition.label
            and prior.get("triage_priority") == result.triage_priority
        ):
            skipped.append(result)
            continue
        write_record(client, result_to_record(result))
        written.append(result)
    return written, skipped


def record_decision(
    client: Any,
    triage_id: str,
    decision: str,
    reviewer: str,
    *,
    note: str = "",
    via: str = "cli",
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Append an approval decision event for a pending triage item (simulation only)."""
    tid = validate_triage_id(triage_id)
    who = validate_reviewer(reviewer)
    if decision not in DECISIONS:
        raise TriageError("decision must be 'approved' or 'rejected'")
    if via not in ("cli", "mcp"):
        raise TriageError("via must be 'cli' or 'mcp'")
    states = latest_states(client, triage_id=tid, limit=1)
    if not states:
        raise TriageError(f"triage_id {tid} not found in index={TRIAGE_INDEX}")
    state = states[0]
    if state.get("approval_status") != "pending":
        raise TriageError(f"triage_id {tid} already {state.get('approval_status')}; decisions are final")
    record = {k: state[k] for k in TRIAGE_FIELDS if k in state and state[k] not in (None,)}
    for name in _NUMERIC_FIELDS:
        record[name] = float(record.get(name) or 0)
    record.update(
        {
            "approval_status": decision,
            "reviewer": who,
            "event_type": "approval_decision",
            "event_epoch": max(int(now()), int(float(state.get("event_epoch") or 0)) + 1),
            "decided_via": via,
            "decision_note": sanitize_text(note, 300),
            "simulation_only": "true",
            "app_version": APP_VERSION,
        }
    )
    ensure_triage_index(client)
    write_record(client, record)
    return {
        "triage_id": tid,
        "risk_object": record["risk_object"],
        "approval_status": decision,
        "reviewer": who,
        "simulation_only": True,
        "notice": SIMULATION_NOTICE,
    }
