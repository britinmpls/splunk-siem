"""Triage CLI for the RBA SIEM approval queue.

Examples (PowerShell, from the repo root)::

    python -m execution.triage_cli --run
    python -m execution.triage_cli --run --dry-run --limit 10
    python -m execution.triage_cli --list-pending
    python -m execution.triage_cli --show win-dc-128
    python -m execution.triage_cli --approve TRG-0123456789ab --reviewer soc_analyst --note "confirmed"
    python -m execution.triage_cli --reject  TRG-0123456789ab --reviewer soc_analyst

SIMULATION ONLY: approving records analyst intent in ``index=triage``; nothing is executed on any
host, identity, or cloud account. Secrets are never printed (the client masks them).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any, Callable, Sequence

from execution.triage.engine import (
    TriageError,
    TriageResult,
    sanitize_text,
    triage_all,
    triage_entity,
    validate_reviewer,
    validate_risk_object,
    validate_triage_id,
)
from execution.triage.store import (
    SIMULATION_NOTICE,
    ReadOnlyClient,
    ensure_triage_index,
    latest_states,
    persist_results,
    record_decision,
)


def _build_client() -> Any:
    from execution.utils.env_loader import load_splunk_env
    from execution.utils.splunk_client import SplunkClient

    return SplunkClient(load_splunk_env())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triage_cli",
        description="Agentic triage + human approval queue for RBA notables (simulation only).",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", action="store_true", help="triage all current notables and queue them as pending")
    group.add_argument("--show", metavar="RISK_OBJECT", help="show stored (or freshly computed) triage for an entity")
    group.add_argument("--approve", metavar="TRIAGE_ID", help="approve a pending triage item (records intent only)")
    group.add_argument("--reject", metavar="TRIAGE_ID", help="reject a pending triage item")
    group.add_argument("--list-pending", action="store_true", help="list pending approvals")
    parser.add_argument("--reviewer", help="reviewer name (required for --approve/--reject)")
    parser.add_argument("--note", default="", help="optional decision note")
    parser.add_argument("--limit", type=int, default=None, help="--run: only triage the first N notable entities")
    parser.add_argument("--dry-run", action="store_true", help="--run: compute only, do not write to index=triage")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    return parser


def _fmt_state(state: dict[str, Any]) -> str:
    lines = [
        f"{state.get('triage_id')}  {state.get('risk_object')} ({state.get('risk_object_type')})  "
        f"{state.get('triage_priority')}  {state.get('disposition')} conf={state.get('confidence')}  "
        f"status={state.get('approval_status')}"
        + (f" by {state.get('reviewer')}" if state.get("reviewer") else ""),
        f"  story: {state.get('story')}",
    ]
    for action in state.get("actions", []) or []:
        flag = "APPROVAL" if action.get("requires_approval") else "auto-ok"
        lines.append(f"  - [{flag}] {action.get('kind')} -> {action.get('target')}: {action.get('description')}")
    return "\n".join(lines)


def _fmt_result(result: TriageResult) -> str:
    return _fmt_state(
        {
            "triage_id": result.triage_id,
            "risk_object": result.risk_object,
            "risk_object_type": result.risk_object_type,
            "triage_priority": result.triage_priority,
            "disposition": result.disposition.label,
            "confidence": result.disposition.confidence,
            "approval_status": result.approval_status,
            "story": result.story,
            "actions": result.actions_json(),
        }
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    client_factory: Callable[[], Any] = _build_client,
    out: Any = None,
) -> int:
    stream = out or sys.stdout
    args = build_parser().parse_args(argv)

    def emit(text: str) -> None:
        print(text, file=stream)

    try:
        if (args.approve or args.reject) and not args.reviewer:
            raise TriageError("--reviewer is required for --approve/--reject")
        client = client_factory()

        if args.run:
            def progress(i: int, n: int, obj: str) -> None:
                if not args.json:
                    print(f"[{i}/{n}] triaging {sanitize_text(obj, 60)}", file=sys.stderr)

            results = triage_all(client, limit=args.limit, progress=progress)
            written: list[TriageResult] = []
            skipped: list[TriageResult] = []
            if not args.dry_run:
                ensure_triage_index(client)
                written, skipped = persist_results(client, results)
            summary = {
                "triaged": len(results),
                "written_pending": len(written),
                "skipped_unchanged": len(skipped),
                "dry_run": bool(args.dry_run),
                "by_disposition": dict(Counter(r.disposition.label for r in results)),
                "by_priority": dict(Counter(r.triage_priority for r in results)),
                "notice": SIMULATION_NOTICE,
            }
            emit(json.dumps(summary, indent=2) if args.json else "\n".join(f"{k}: {v}" for k, v in summary.items()))
            return 0

        if args.show:
            obj = validate_risk_object(args.show)
            states = latest_states(client, risk_object=obj, limit=20)
            if states:
                emit(json.dumps(states, indent=2) if args.json else "\n".join(_fmt_state(s) for s in states))
            else:
                result = triage_entity(ReadOnlyClient(client), obj)
                emit(
                    json.dumps({"persisted": False, **_result_dict(result)}, indent=2)
                    if args.json
                    else "(not in approval queue; computed live, not persisted)\n" + _fmt_result(result)
                )
            return 0

        if args.list_pending:
            states = latest_states(client, status="pending")
            emit(json.dumps(states, indent=2) if args.json else "\n".join(_fmt_state(s) for s in states) or "no pending approvals")
            return 0

        triage_id = args.approve or args.reject
        validate_triage_id(triage_id)
        validate_reviewer(args.reviewer)
        outcome = record_decision(
            client,
            triage_id,
            "approved" if args.approve else "rejected",
            args.reviewer,
            note=args.note,
            via="cli",
        )
        emit(json.dumps(outcome, indent=2) if args.json else f"{outcome['triage_id']} -> {outcome['approval_status']} by {outcome['reviewer']}\n{SIMULATION_NOTICE}")
        return 0
    except TriageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _result_dict(result: TriageResult) -> dict[str, Any]:
    return {
        "triage_id": result.triage_id,
        "risk_object": result.risk_object,
        "triage_priority": result.triage_priority,
        "disposition": result.disposition.label,
        "confidence": result.disposition.confidence,
        "reasons": list(result.disposition.reasons),
        "story": result.story,
        "actions": result.actions_json(),
    }


if __name__ == "__main__":
    sys.exit(main())
