"""Minimal stdlib-only MCP (Model Context Protocol) stdio server for RBA triage.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (diagnostic logs to stderr only).
Methods: ``initialize``, ``notifications/initialized``, ``ping``, ``tools/list``, ``tools/call``.

Tools:
- ``get_notables``
- ``get_entity_timeline``
- ``triage_entity``
- ``list_pending_approvals``
- ``record_approval_decision``

Safety model:
* Splunk searches are read-only (``ReadOnlyClient``); the only write is an append to ``index=triage``.
* ``risk_object`` is validated against ``^[A-Za-z0-9._@\\-\\$]{1,128}$`` before any SPL is built.
* ``record_approval_decision`` is **disabled unless** ``RBA_MCP_ALLOW_DECISIONS=true`` so an
  autonomous agent cannot self-approve. Even when enabled, approval is simulation-only.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from typing import Any, Callable, TextIO

from execution.triage.engine import (
    TriageError,
    TriageResult,
    build_timeline,
    fetch_notables,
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

SERVER_NAME = "rba-triage"
SERVER_VERSION = "2.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_RESPONSE_CHARS = 60000
ALLOW_DECISIONS_ENV = "RBA_MCP_ALLOW_DECISIONS"

_RISK_OBJECT_SCHEMA = {
    "type": "string",
    "pattern": r"^[A-Za-z0-9._@\-\$]{1,128}$",
    "description": "Entity identifier (host/user/account). Validated prior to SPL interpolation.",
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_notables",
        "description": "Run RBA Notable correlation searches (read-only) and merge findings per risk_object.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50}},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_entity_timeline",
        "description": "Chronological kill-chain phases (MITRE tactic, phase, technique) for one risk_object from index=risk.",
        "inputSchema": {
            "type": "object",
            "properties": {"risk_object": _RISK_OBJECT_SCHEMA},
            "required": ["risk_object"],
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_entity",
        "description": (
            "Deterministic triage of one entity: disposition, confidence, reasons, story, proposed actions. "
            "Queues a pending item in index=triage (the only Splunk write). Proposed actions are never executed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "risk_object": _RISK_OBJECT_SCHEMA,
                "persist": {"type": "boolean", "default": True, "description": "Append to the approval queue."},
            },
            "required": ["risk_object"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_pending_approvals",
        "description": "List triage items awaiting human approval (latest state per triage_id for rba_v2).",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50}},
            "additionalProperties": False,
        },
    },
    {
        "name": "record_approval_decision",
        "description": (
            "Record a HUMAN reviewer's approve/reject decision (simulation only; executes nothing). "
            f"Disabled unless {ALLOW_DECISIONS_ENV}=true in the server environment."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "triage_id": {"type": "string", "pattern": r"^TRG-[0-9a-f]{12}$"},
                "decision": {"type": "string", "enum": ["approved", "rejected"]},
                "reviewer": {"type": "string", "pattern": r"^[A-Za-z0-9._@\-]{1,64}$"},
                "note": {"type": "string", "maxLength": 300},
            },
            "required": ["triage_id", "decision", "reviewer"],
            "additionalProperties": False,
        },
    },
]


def _result_payload(result: TriageResult) -> dict[str, Any]:
    return {
        "triage_id": result.triage_id,
        "risk_object": result.risk_object,
        "risk_object_type": result.risk_object_type,
        "triage_priority": result.triage_priority,
        "disposition": result.disposition.label,
        "confidence": result.disposition.confidence,
        "disposition_rule": result.disposition.rule,
        "reasons": list(result.disposition.reasons),
        "story": result.story,
        "recommended_actions": result.actions_json(),
        "approval_status": result.approval_status,
        "simulation_only": True,
    }


def _bounded_int(value: Any, default: int, low: int = 1, high: int = 500) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise TriageError("limit must be an integer")
    return max(low, min(high, value))


class McpServer:
    """Protocol handler; transport-agnostic so it can be tested offline without Splunk."""

    def __init__(self, client_factory: Callable[[], Any], *, allow_decisions: bool | None = None) -> None:
        self._client_factory = client_factory
        self._client: Any = None
        self.allow_decisions = (
            os.environ.get(ALLOW_DECISIONS_ENV, "").strip().lower() in ("1", "true", "yes")
            if allow_decisions is None
            else allow_decisions
        )

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = self._client_factory()
        return self._client

    # -- tools -------------------------------------------------------------------------
    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        if not isinstance(arguments, dict):
            raise TriageError("arguments must be an object")
        ro = ReadOnlyClient(self.client)
        if name == "get_notables":
            limit = _bounded_int(arguments.get("limit"), 50)
            notables = fetch_notables(ro)
            return {
                "total_entities": len(notables),
                "entities": [
                    {
                        "risk_object": p.risk_object,
                        "risk_object_type": p.risk_object_type,
                        "sources": sorted(p.sources),
                        "asset_category": p.value("asset_category"),
                        "signal_fidelity_score": p.value("signal_fidelity_score"),
                        "triage_priority": p.value("triage_priority"),
                        "lateral_fanout": p.value("max_lateral_fanout"),
                    }
                    for p in notables[:limit]
                ],
            }
        if name == "get_entity_timeline":
            timeline = build_timeline(ro, validate_risk_object(arguments.get("risk_object")))
            return {
                "risk_object": timeline.risk_object,
                "total_events": timeline.total_events,
                "phases": [{**asdict(e), "tactic": e.tactic} for e in timeline.entries],
            }
        if name == "triage_entity":
            obj = validate_risk_object(arguments.get("risk_object"))
            persist = arguments.get("persist", True)
            if not isinstance(persist, bool):
                raise TriageError("persist must be a boolean")
            result = triage_entity(ro, obj)
            payload = _result_payload(result)
            payload["persisted"] = False
            if persist:
                ensure_triage_index(self.client)
                written, _ = persist_results(self.client, [result])
                payload["persisted"] = bool(written)
                if not written:
                    payload["note"] = "unchanged since last triage; existing queue item kept"
            payload["notice"] = SIMULATION_NOTICE
            return payload
        if name == "list_pending_approvals":
            limit = _bounded_int(arguments.get("limit"), 50)
            states = latest_states(ro, status="pending", limit=limit)
            return {"pending": states, "count": len(states)}
        if name == "record_approval_decision":
            if not self.allow_decisions:
                raise TriageError(
                    f"decisions via MCP are disabled; a human analyst must use triage_cli or set {ALLOW_DECISIONS_ENV}=true"
                )
            return record_decision(
                self.client,
                validate_triage_id(arguments.get("triage_id")),
                str(arguments.get("decision")),
                validate_reviewer(arguments.get("reviewer")),
                note=str(arguments.get("note") or ""),
                via="mcp",
            )
        raise TriageError(f"unknown tool: {name}")

    # -- JSON-RPC ----------------------------------------------------------------------
    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Handle one JSON-RPC message; returns response or ``None`` for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or "method" not in message:
            return self._error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")
        method = message["method"]
        msg_id = message.get("id")
        is_notification = "id" not in message
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return None if is_notification else self._error(msg_id, -32602, "params must be an object")

        if method == "initialize":
            version = params.get("protocolVersion")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": version if isinstance(version, str) else DEFAULT_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "instructions": SIMULATION_NOTICE,
                },
            }
        if method.startswith("notifications/") or is_notification:
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                return self._error(msg_id, -32602, "tools/call requires a string 'name'")
            try:
                data = self.call_tool(name, params.get("arguments") or {})
                text = json.dumps(data, indent=2, default=str)
                is_error = False
            except TriageError as exc:
                text, is_error = f"error: {exc}", True
            except Exception as exc:
                print(f"[mcp] tool {name} failed: {type(exc).__name__}", file=sys.stderr)
                text, is_error = f"error: internal failure ({type(exc).__name__})", True
            if len(text) > MAX_RESPONSE_CHARS:
                text = text[:MAX_RESPONSE_CHARS] + "\n...[truncated]"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
            }
        return self._error(msg_id, -32601, f"Method not found: {method}")

    def serve(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        reader, writer = stdin or sys.stdin, stdout or sys.stdout
        for line in reader:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response: dict[str, Any] | None = self._error(None, -32700, "Parse error")
            else:
                response = self.handle_message(message)
            if response is not None:
                writer.write(json.dumps(response) + "\n")
                writer.flush()


def _build_client() -> Any:
    from execution.utils.env_loader import load_splunk_env
    from execution.utils.splunk_client import SplunkClient

    return SplunkClient(load_splunk_env())


def main() -> int:
    McpServer(_build_client).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
