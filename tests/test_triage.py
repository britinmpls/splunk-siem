"""Offline unit tests for agentic triage, approval queue, CLI, and MCP server (FakeClient only)."""

from __future__ import annotations

import io
import json
import re
import unittest
from pathlib import Path
from typing import Any

from execution.mcp_server import McpServer
from execution.triage import engine
from execution.triage.engine import (
    NOTABLE_SEARCHES,
    EntityNotable,
    TriageError,
    build_timeline,
    disposition,
    enrich,
    fetch_notables,
    is_valid_risk_object,
    recommend_actions,
    story,
    triage_entity,
    triage_from_parts,
    validate_risk_object,
)
from execution.triage.store import (
    ReadOnlyClient,
    build_collect_spl,
    latest_states,
    persist_results,
    record_decision,
    result_to_record,
)
from execution.triage_cli import main as cli_main

PROJECT_ROOT = Path(__file__).resolve().parent.parent
T0 = 1_700_000_000.0

TAC_ACCESS = "Initial Access"
TAC_CREDS = "Credential Access"
TAC_LATERAL = "Lateral Movement"
TAC_IMPACT = "Impact"
TAC_DISCO = "Discovery"


def trow(
    first: float,
    rule: str,
    mitre: str,
    tactic: str,
    phase: str,
    sig: str,
    hits: int = 3,
    fidelity: float = 0.5,
    baseline: float = 0.0,
    sample: str = "cmd.exe /c whoami",
) -> dict[str, Any]:
    return {
        "first_seen": str(T0 + first),
        "last_seen": str(T0 + first + 60),
        "hit_count": str(hits),
        "rule_id": rule,
        "mitre_technique_id": mitre,
        "mitre_tactic": tactic,
        "kill_chain_phase": phase,
        "signal_type": sig,
        "max_risk_score": "55.5",
        "max_signal_fidelity_score": str(fidelity),
        "max_impact_score": "20",
        "max_trust_score": str(baseline),
        "sample_summary": sample,
        "src_entities": ["attacker1"],
        "risk_object_type": "host",
        "asset_category": "Domain Controller (Tier-0)",
        "criticality_tier": "Tier-0 (Critical)",
        "criticality_multiplier": "2.2",
    }


TIMELINES: dict[str, list[dict[str, Any]]] = {
    # Full kill chain ending in impact
    "win-dc-1": [
        trow(300, "RBA-003", "T1003", TAC_CREDS, "Active Foothold", "High-Impact", hits=12, fidelity=0.98),
        trow(0, "RBA-001", "T1190", TAC_ACCESS, "Reconnaissance", "Indicator", fidelity=-0.1),
        trow(900, "RBA-012", "T1486", TAC_IMPACT, "Critical Impact", "High-Impact", fidelity=0.9, sample='del "shadow" \\copies'),
        trow(600, "RBA-009", "T1021.003", TAC_LATERAL, "Lateral Propagation", "Indicator", fidelity=0.2),
    ],
    # Only recon + trusted admin baseline
    "ws-benign": [
        trow(0, "RBA-011", "T1580", TAC_DISCO, "Reconnaissance", "Indicator", hits=20, fidelity=-0.4, baseline=40.0, sample="MsMpEng.exe scan"),
    ],
    # Only recon, unverified baseline
    "ws-recon": [
        trow(0, "RBA-011", "T1580", TAC_DISCO, "Reconnaissance", "Indicator", hits=5, fidelity=-0.1),
        trow(10, "RBA-007", "T1110", TAC_CREDS, "Reconnaissance", "Indicator", hits=5, fidelity=-0.1),
    ],
    # High fidelity across 2 tactics, no critical impact
    "srv-two": [
        trow(0, "RBA-002", "T1059.003", "Execution", "Active Foothold", "Indicator", fidelity=0.4),
        trow(50, "RBA-003", "T1003", TAC_CREDS, "Active Foothold", "High-Impact", fidelity=0.8),
    ],
    "alice": [trow(0, "RBA-008", "T1098", "Persistence", "Active Foothold", "High-Impact", fidelity=0.2)],
}
TIMELINES["alice"][0]["risk_object_type"] = "user"
TIMELINES["alice"][0]["asset_category"] = "Standard User Identity"
TIMELINES["alice"][0]["criticality_multiplier"] = "1.0"
for _name in ("ws-benign", "ws-recon", "srv-two"):
    for _r in TIMELINES[_name]:
        _r["asset_category"] = "Standard Workstation"
        _r["criticality_multiplier"] = "1.0"
        _r["criticality_tier"] = "Tier-3 (Baseline)"

NOTABLE_ROWS: dict[str, list[dict[str, Any]]] = {
    NOTABLE_SEARCHES["co_occurrence"]: [
        {
            "risk_object": "win-dc-1",
            "risk_object_type": "host",
            "asset_category": "Domain Controller (Tier-0)",
            "signal_fidelity_score": "0.9836",
            "indicator_count": "1",
            "high_impact_count": "95",
            "affected_tactics": [TAC_CREDS, TAC_IMPACT],
        },
        {"risk_object": "srv-two", "risk_object_type": "host", "signal_fidelity_score": "0.7"},
        {"risk_object": "bad obj; | delete", "risk_object_type": "host", "signal_fidelity_score": "0.9"},
    ],
    NOTABLE_SEARCHES["escalation"]: [
        {
            "risk_object": "win-dc-1",
            "risk_object_type": "host",
            "triage_priority": "Critical - Active Breach",
            "distinct_tactics": "4",
            "criticality_multiplier": "2.2",
        },
    ],
    NOTABLE_SEARCHES["lateral"]: [
        {
            "src_entity": "win-dc-1",
            "max_lateral_fanout": "6.00",
            "secondary_entities": "6",
            "downstream_targets": ["srv-two", "ws-recon"],
        },
    ],
    NOTABLE_SEARCHES["reconnaissance"]: [
        {"risk_object": "ws-benign", "risk_object_type": "host", "recon_signals": "20"},
        {"risk_object": "ws-recon", "risk_object_type": "host", "recon_signals": "10"},
    ],
}

_KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|[-0-9.e+]+)')


class FakeClient:
    """Offline stand-in for SplunkClient; emulates index=triage collect/search semantics."""

    def __init__(self) -> None:
        self.queries: list[str] = []
        self.events: list[dict[str, str]] = []
        self.indexes: list[str] = []

    def ensure_index(self, name: str = "risk", datatype: str = "event") -> dict[str, Any]:
        self.indexes.append(name)
        return {"name": name, "created": False}

    def run_oneshot_search(
        self,
        spl: str,
        *,
        earliest: str = "0",
        latest: str = "now",
        app: str = "search",
        max_count: int = 10000,
        timeout: float = 180.0,
    ) -> list[dict[str, Any]]:
        self.queries.append(spl)
        m = re.match(r'\| savedsearch "([^"]+)"$', spl)
        if m:
            return [dict(r) for r in NOTABLE_ROWS.get(m.group(1), [])]
        if "| collect index=triage" in spl:
            body = spl.split("| eval ", 1)[1].split(" | fields - _raw", 1)[0]
            event = {}
            for key, raw in _KV_RE.findall(body):
                event[key] = re.sub(r"\\(.)", r"\1", raw[1:-1]) if raw.startswith('"') else raw
            self.events.append(event)
            return []
        if spl.startswith("search index=triage"):
            rows = list(self.events)
            for field_name in ("triage_id", "risk_object", "approval_status", "app_version"):
                fm = re.search(field_name + r'="([^"]+)"', spl.split("| table")[0])
                if fm:
                    if field_name == "approval_status":
                        continue
                    rows = [r for r in rows if r.get(field_name) == fm.group(1)]
            latest_by_id: dict[str, dict[str, str]] = {}
            for r in rows:
                cur = latest_by_id.get(r["triage_id"])
                if cur is None or float(r["event_epoch"]) >= float(cur["event_epoch"]):
                    latest_by_id[r["triage_id"]] = r
            out = list(latest_by_id.values())
            sm = re.search(r'\| search approval_status="(\w+)"', spl)
            if sm:
                out = [r for r in out if r["approval_status"] == sm.group(1)]
            return [dict(r) for r in out]
        if "`risk_data_base`" in spl:
            obj = re.search(r'risk_object="([^"]+)"', spl).group(1)  # type: ignore[union-attr]
            return [dict(r) for r in TIMELINES.get(obj, [])]
        raise AssertionError(f"unexpected SPL: {spl[:120]}")


def clock(value: int = 1_800_000_000):
    return lambda: float(value)


class TestRiskObjectValidation(unittest.TestCase):
    def test_accepts_legit_identifiers(self) -> None:
        for ok in (
            "win-dc-128",
            "aws-acct-111111111111",
            "1.2.3.4",
            "user@corp.local",
            "T1136.001",
            "a$",
            "DOM-x",
            "a" * 128,
        ):
            self.assertTrue(is_valid_risk_object(ok), ok)

    def test_rejects_injection_and_malformed(self) -> None:
        bad = [
            "",
            " ",
            "a b",
            "*",
            "x*",
            'x" | delete',
            "x\n",
            "x\ny",
            "a|b",
            "a;b",
            "a'b",
            'a"b',
            "a\\b",
            "a`b`",
            "[search index=*]",
            "a=b",
            "a" * 129,
            "x\x00",
            None,
            5,
        ]
        for value in bad:
            self.assertFalse(is_valid_risk_object(value), repr(value))
            with self.assertRaises(TriageError):
                validate_risk_object(value)

    def test_trailing_newline_not_accepted(self) -> None:
        self.assertFalse(is_valid_risk_object("host\n"))

    def test_build_timeline_rejects_before_any_search(self) -> None:
        client = FakeClient()
        with self.assertRaises(TriageError):
            build_timeline(client, 'x" | delete index=risk | search risk_object="y')
        self.assertEqual(client.queries, [])

    def test_triage_entity_rejects_before_any_search(self) -> None:
        client = FakeClient()
        with self.assertRaises(TriageError):
            triage_entity(client, "a b")
        self.assertEqual(client.queries, [])


class TestFetchAndTimeline(unittest.TestCase):
    def test_fetch_notables_merges_and_skips_invalid(self) -> None:
        client = FakeClient()
        notables = fetch_notables(client)
        self.assertEqual(len(client.queries), 4)
        for name in NOTABLE_SEARCHES.values():
            self.assertIn(f'| savedsearch "{name}"', client.queries)
        by_name = {p.risk_object: p for p in notables}
        self.assertNotIn("bad obj; | delete", by_name)
        self.assertEqual(set(by_name["win-dc-1"].sources), {"co_occurrence", "escalation", "lateral"})
        self.assertEqual(notables[0].risk_object, "win-dc-1")
        self.assertEqual(by_name["ws-benign"].risk_object_type, "host")

    def test_fetch_notables_fails_loud(self) -> None:
        class Boom(FakeClient):
            def run_oneshot_search(self, spl: str, **kw: Any) -> list[dict[str, Any]]:
                raise RuntimeError("splunk connection failure")

        with self.assertRaises(TriageError):
            fetch_notables(Boom())

    def test_timeline_chronological_with_metadata(self) -> None:
        tl = build_timeline(FakeClient(), "win-dc-1")
        self.assertEqual([e.rule_id for e in tl.entries], ["RBA-001", "RBA-003", "RBA-009", "RBA-012"])
        self.assertEqual(tl.total_events, 12 + 3 + 3 + 3)
        self.assertEqual(tl.asset_category, "Domain Controller (Tier-0)")
        self.assertEqual(tl.entries[0].tactic, "Initial Access")
        self.assertNotIn("\n", tl.entries[2].sample)

    def test_timeline_query_is_read_only(self) -> None:
        client = FakeClient()
        build_timeline(client, "win-dc-1")
        from execution.triage.store import assert_read_only_spl

        for q in client.queries:
            assert_read_only_spl(q)


def _triage(name: str) -> engine.TriageResult:
    client = FakeClient()
    return triage_entity(client, name, now=clock())


class TestDisposition(unittest.TestCase):
    def test_true_positive(self) -> None:
        r = _triage("win-dc-1")
        self.assertEqual(r.disposition.label, "true_positive")
        self.assertGreaterEqual(r.disposition.confidence, 0.9)
        self.assertEqual(r.triage_priority, "P1-Critical")
        self.assertTrue(any("Critical Impact" in x for x in r.disposition.reasons))
        self.assertEqual(r.enrichment.distinct_tactics, 4)
        self.assertEqual(r.enrichment.lateral_fanout, 6.0)
        self.assertEqual(r.enrichment.downstream_targets, ["srv-two", "ws-recon"])

    def test_likely_true_positive_and_upstream_source(self) -> None:
        r = _triage("srv-two")
        self.assertEqual(r.disposition.label, "likely_true_positive")
        self.assertEqual(r.triage_priority, "P2-High")
        self.assertEqual(r.enrichment.upstream_sources, ["win-dc-1"])

    def test_benign_candidate_recon_only_high_baseline(self) -> None:
        r = _triage("ws-benign")
        self.assertEqual(r.disposition.label, "benign_candidate")
        self.assertEqual(r.triage_priority, "P4-Low")
        self.assertTrue(any("trusted baseline" in x for x in r.disposition.reasons))

    def test_recon_only_without_baseline_needs_review(self) -> None:
        r = _triage("ws-recon")
        self.assertEqual(r.disposition.label, "needs_review")
        self.assertLessEqual(r.disposition.confidence, 0.7)

    def test_no_data_needs_review_low_confidence(self) -> None:
        r = _triage("unknown-entity")
        self.assertEqual(r.disposition.label, "needs_review")
        self.assertEqual(r.disposition.rule, "R0_NO_DATA")
        self.assertLess(r.disposition.confidence, 0.3)

    def test_confidence_bounds_and_labels(self) -> None:
        for name in TIMELINES:
            r = _triage(name)
            self.assertIn(r.disposition.label, engine.DISPOSITIONS)
            self.assertTrue(0.0 <= r.disposition.confidence <= 1.0)
            self.assertTrue(r.disposition.reasons)

    def test_lateral_source_with_recon_is_not_benign(self) -> None:
        notable = EntityNotable(
            "ws-benign",
            "host",
            {"lateral": {"max_lateral_fanout": "5", "secondary_entities": "5", "downstream_targets": ["a"]}},
        )
        tl = build_timeline(FakeClient(), "ws-benign")
        self.assertNotEqual(disposition(enrich(notable, tl)).label, "benign_candidate")

    def test_deterministic(self) -> None:
        a, b = _triage("win-dc-1"), _triage("win-dc-1")
        self.assertEqual(a.triage_id, b.triage_id)
        self.assertEqual(a.story, b.story)


class TestActions(unittest.TestCase):
    def test_destructive_requires_approval_and_nothing_executed(self) -> None:
        for name in TIMELINES:
            for action in _triage(name).actions:
                if action.destructive:
                    self.assertTrue(action.requires_approval, action)
                self.assertFalse(action.executed)

    def test_true_positive_host_plan(self) -> None:
        kinds = [a.kind for a in _triage("win-dc-1").actions]
        for k in (
            "snapshot_forensics",
            "isolate_host",
            "revoke_tokens",
            "rotate_credentials",
            "isolate_lateral_targets",
        ):
            self.assertIn(k, kinds)
        rot = next(a for a in _triage("win-dc-1").actions if a.kind == "rotate_credentials")
        self.assertIn("KRBTGT", rot.description)

    def test_user_ip_and_cloud_variants(self) -> None:
        def plan(obj: str, otype: str, role: str = "Standard Workstation") -> list[str]:
            e = enrich(EntityNotable(obj, otype), engine.Timeline(obj))
            e.asset_category = role
            d = engine.Disposition("true_positive", 0.9, ("x",), "T")
            return [a.kind for a in recommend_actions(e, d)]

        self.assertIn("disable_account", plan("alice", "user"))
        self.assertIn("block_ip", plan("1.2.3.4", "host"))
        self.assertNotIn("isolate_host", plan("1.2.3.4", "host"))
        self.assertIn("revoke_tokens", plan("aws-acct-1", "host", "Cloud Infrastructure Account"))

    def test_benign_allowlist_needs_approval_but_not_destructive(self) -> None:
        acts = _triage("ws-benign").actions
        allow = next(a for a in acts if a.kind == "baseline_allowlist")
        self.assertTrue(allow.requires_approval)
        self.assertFalse(allow.destructive)

    def test_review_actions_do_not_need_approval(self) -> None:
        acts = _triage("ws-recon").actions
        self.assertFalse(next(a for a in acts if a.kind == "analyst_review").requires_approval)


class TestStory(unittest.TestCase):
    def test_template_story_content(self) -> None:
        text = _triage("win-dc-1").story
        self.assertIn("TRUE_POSITIVE", text)
        self.assertIn("Domain Controller", text)
        self.assertLess(text.index("Initial Access"), text.index("Credential Access"))
        self.assertLess(text.index("Lateral Movement"), text.index("Impact"))
        self.assertIn("fanout=6", text)
        self.assertNotIn("\n", text)
        text.encode("ascii")
        self.assertLessEqual(len(text), engine.MAX_STORY_CHARS)

    def _parts(self) -> tuple[engine.Enrichment, engine.Disposition, engine.Timeline]:
        tl = build_timeline(FakeClient(), "win-dc-1")
        e = enrich(EntityNotable("win-dc-1", "host"), tl)
        return e, disposition(e), tl

    def test_custom_narrator_used_and_sanitized(self) -> None:
        class Llm:
            def narrate(self, ctx: engine.StoryContext) -> str:
                return "LLM says:\n" + ctx.disposition.label + "\x00 " + "x" * 5000

        e, d, tl = self._parts()
        text = story(e, d, tl, Llm())
        self.assertTrue(text.startswith("LLM says: true_positive"))
        self.assertNotIn("\n", text)
        self.assertLessEqual(len(text), engine.MAX_STORY_CHARS)

    def test_failing_or_empty_narrator_falls_back(self) -> None:
        class Broken:
            def narrate(self, ctx: engine.StoryContext) -> str:
                raise RuntimeError("narrator failed")

        class Empty:
            def narrate(self, ctx: engine.StoryContext) -> str:
                return "   "

        e, d, tl = self._parts()
        self.assertIn("TRUE_POSITIVE", story(e, d, tl, Broken()))
        self.assertIn("TRUE_POSITIVE", story(e, d, tl, Empty()))

    def test_narrator_cannot_change_verdict(self) -> None:
        class Liar:
            def narrate(self, ctx: engine.StoryContext) -> str:
                return "benign_candidate, everything is fine"

        notable = EntityNotable("win-dc-1", "host")
        r = triage_from_parts(notable, build_timeline(FakeClient(), "win-dc-1"), narrator=Liar(), now=clock())
        self.assertEqual(r.disposition.label, "true_positive")
        self.assertEqual(r.triage_priority, "P1-Critical")


class TestApprovalQueue(unittest.TestCase):
    def test_collect_spl_shape_and_escaping(self) -> None:
        result = _triage("win-dc-1")
        spl = build_collect_spl(result_to_record(result))
        self.assertTrue(spl.startswith("| makeresults | eval "))
        self.assertIn("| fields - _raw | collect index=triage", spl)
        self.assertNotIn("\n", spl)
        self.assertIn('approval_status="pending"', spl)
        self.assertIn('simulation_only="true"', spl)
        self.assertIn('app_version="rba_v2"', spl)

    def test_collect_rejects_bad_records(self) -> None:
        record = result_to_record(_triage("win-dc-1"))
        for mutate in (
            {"approval_status": "executed"},
            {"triage_id": "x"},
            {"risk_object": 'a" | delete'},
            {"bogus": "1"},
        ):
            with self.assertRaises(TriageError):
                build_collect_spl({**record, **mutate})

    def test_persist_roundtrip_and_idempotency(self) -> None:
        client = FakeClient()
        results = [_triage("win-dc-1"), _triage("ws-benign")]
        written, skipped = persist_results(client, results)
        self.assertEqual((len(written), len(skipped)), (2, 0))
        self.assertIn("triage", client.indexes)
        state = latest_states(client, triage_id=results[0].triage_id)[0]
        self.assertEqual(state["approval_status"], "pending")
        self.assertEqual(state["disposition"], "true_positive")
        self.assertEqual(state["story"], results[0].story)
        self.assertEqual(state["actions"], results[0].actions_json())
        # Re-run later => unchanged, nothing new written
        later = [triage_entity(client, "win-dc-1", now=clock(1_800_000_500))]
        written2, skipped2 = persist_results(client, later)
        self.assertEqual((len(written2), len(skipped2)), (0, 1))
        self.assertEqual(len(client.events), 2)

    def test_decision_latest_wins_append_only_and_final(self) -> None:
        client = FakeClient()
        r = _triage("win-dc-1")
        persist_results(client, [r])
        out = record_decision(client, r.triage_id, "approved", "soc_analyst", note='ok "go"', now=clock(1_800_000_100))
        self.assertTrue(out["simulation_only"])
        self.assertIn("Nothing is executed", out["notice"])
        self.assertEqual(len(client.events), 2)
        state = latest_states(client, triage_id=r.triage_id)[0]
        self.assertEqual((state["approval_status"], state["reviewer"], state["decided_via"]), ("approved", "soc_analyst", "cli"))
        self.assertEqual(state["event_type"], "approval_decision")
        self.assertEqual(state["decision_note"], 'ok "go"')
        self.assertEqual(state["story"], r.story)
        self.assertEqual(latest_states(client, status="pending"), [])
        with self.assertRaises(TriageError):
            record_decision(client, r.triage_id, "rejected", "analyst2")

    def test_decision_validation(self) -> None:
        client = FakeClient()
        r = _triage("win-dc-1")
        persist_results(client, [r])
        for args in (
            ("TRG-zzz", "approved", "a"),
            (r.triage_id, "executed", "a"),
            (r.triage_id, "approved", "a b"),
            (r.triage_id, "approved", ""),
            ("TRG-000000000000", "approved", "soc_analyst"),
        ):
            with self.assertRaises(TriageError):
                record_decision(client, *args)
        self.assertEqual(len(client.events), 1)

    def test_changed_disposition_queues_new_item(self) -> None:
        client = FakeClient()
        r = _triage("srv-two")
        persist_results(client, [r])
        changed = _triage("srv-two")
        changed.disposition = engine.Disposition("true_positive", 0.9, ("escalated",), "T")
        written, _ = persist_results(client, [changed])
        self.assertEqual(len(written), 1)


class TestReadOnlyGuard(unittest.TestCase):
    def test_blocks_mutating_commands(self) -> None:
        ro = ReadOnlyClient(FakeClient())
        for spl in (
            "| makeresults | collect index=risk",
            "search index=risk | delete",
            "search index=risk | outputlookup x.csv",
            "| savedsearch x | sendemail to=a@b.c",
            "search index=risk [ | delete ]",
            "search index=risk |  script foo",
            "search index=risk | outputcsv x",
        ):
            with self.assertRaises(TriageError, msg=spl):
                ro.run_oneshot_search(spl)

    def test_allows_reads(self) -> None:
        client = FakeClient()
        ReadOnlyClient(client).run_oneshot_search('| savedsearch "' + NOTABLE_SEARCHES["co_occurrence"] + '"')
        self.assertEqual(len(client.queries), 1)


def rpc(server: McpServer, method: str, params: dict[str, Any] | None = None, msg_id: int | None = 1) -> dict[str, Any] | None:
    message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if msg_id is not None:
        message["id"] = msg_id
    if params is not None:
        message["params"] = params
    return server.handle_message(message)


def call(server: McpServer, name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    resp = rpc(server, "tools/call", {"name": name, "arguments": arguments})
    assert resp is not None
    result = resp["result"]
    return result["isError"], result["content"][0]["text"]


class TestMcpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.client = FakeClient()
        self.server = McpServer(lambda: self.client, allow_decisions=False)

    def test_initialize_and_list(self) -> None:
        init = rpc(self.server, "initialize", {"protocolVersion": "2025-03-26"})
        assert init is not None
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertIn("tools", init["result"]["capabilities"])
        self.assertIsNone(rpc(self.server, "notifications/initialized", msg_id=None))
        listing = rpc(self.server, "tools/list")
        assert listing is not None
        self.assertEqual(
            {t["name"] for t in listing["result"]["tools"]},
            {"get_notables", "get_entity_timeline", "triage_entity", "list_pending_approvals", "record_approval_decision"},
        )
        for tool in listing["result"]["tools"]:
            self.assertEqual(tool["inputSchema"]["type"], "object")

    def test_protocol_errors(self) -> None:
        self.assertEqual(rpc(self.server, "nope")["error"]["code"], -32601)  # type: ignore[index]
        self.assertEqual(self.server.handle_message({"id": 1})["error"]["code"], -32600)  # type: ignore[index]
        self.assertEqual(self.server.handle_message([1])["error"]["code"], -32600)  # type: ignore[index]
        self.assertEqual(rpc(self.server, "tools/call", {"arguments": {}})["error"]["code"], -32602)  # type: ignore[index]
        self.assertEqual(rpc(self.server, "ping")["result"], {})  # type: ignore[index]

    def test_serve_stdio_loop_and_parse_error(self) -> None:
        stdin = io.StringIO('not json\n\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        stdout = io.StringIO()
        self.server.serve(stdin, stdout)
        lines = [json.loads(x) for x in stdout.getvalue().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["id"], 7)

    def test_get_notables_and_timeline(self) -> None:
        is_err, text = call(self.server, "get_notables", {"limit": 2})
        self.assertFalse(is_err)
        data = json.loads(text)
        self.assertEqual(len(data["entities"]), 2)
        is_err, text = call(self.server, "get_entity_timeline", {"risk_object": "win-dc-1"})
        self.assertFalse(is_err)
        self.assertEqual(len(json.loads(text)["phases"]), 4)

    def test_spl_injection_blocked_on_every_tool(self) -> None:
        evil = 'x" | delete | search risk_object="y'
        for tool, args in (
            ("get_entity_timeline", {"risk_object": evil}),
            ("triage_entity", {"risk_object": evil}),
            ("triage_entity", {"risk_object": "*"}),
            ("get_entity_timeline", {}),
            ("get_entity_timeline", {"risk_object": ["a"]}),
        ):
            is_err, text = call(self.server, tool, args)
            self.assertTrue(is_err, tool)
            self.assertIn("invalid risk_object", text)
        self.assertEqual(self.client.queries, [])

    def test_triage_entity_persists_pending(self) -> None:
        is_err, text = call(self.server, "triage_entity", {"risk_object": "win-dc-1"})
        self.assertFalse(is_err)
        payload = json.loads(text)
        self.assertEqual(payload["disposition"], "true_positive")
        self.assertTrue(payload["persisted"])
        self.assertTrue(payload["simulation_only"])
        self.assertEqual(self.client.events[0]["approval_status"], "pending")
        reads = [q for q in self.client.queries if "| collect" not in q]
        from execution.triage.store import assert_read_only_spl

        for q in reads:
            assert_read_only_spl(q)
        # Dry persist=false writes nothing
        before = len(self.client.events)
        is_err, text = call(self.server, "triage_entity", {"risk_object": "ws-recon", "persist": False})
        self.assertFalse(is_err)
        self.assertEqual(len(self.client.events), before)
        is_err, _ = call(self.server, "triage_entity", {"risk_object": "ws-recon", "persist": "yes"})
        self.assertTrue(is_err)

    def test_pending_list_and_gated_decisions(self) -> None:
        call(self.server, "triage_entity", {"risk_object": "win-dc-1"})
        tid = self.client.events[0]["triage_id"]
        is_err, text = call(self.server, "list_pending_approvals", {})
        self.assertFalse(is_err)
        self.assertEqual(json.loads(text)["count"], 1)
        is_err, text = call(
            self.server,
            "record_approval_decision",
            {"triage_id": tid, "decision": "approved", "reviewer": "soc_agent"},
        )
        self.assertTrue(is_err)
        self.assertIn("disabled", text)
        self.assertEqual(len(self.client.events), 1)
        enabled = McpServer(lambda: self.client, allow_decisions=True)
        is_err, text = call(
            enabled,
            "record_approval_decision",
            {"triage_id": tid, "decision": "approved", "reviewer": "soc_analyst"},
        )
        self.assertFalse(is_err, text)
        self.assertTrue(json.loads(text)["simulation_only"])
        self.assertEqual(self.client.events[-1]["decided_via"], "mcp")
        is_err, _ = call(
            enabled,
            "record_approval_decision",
            {"triage_id": tid, "decision": "approved", "reviewer": 'a"b'},
        )
        self.assertTrue(is_err)

    def test_internal_errors_do_not_leak(self) -> None:
        class Leaky(FakeClient):
            def run_oneshot_search(self, spl: str, **kw: Any) -> list[dict[str, Any]]:
                raise ValueError("secret_credentials")

        server = McpServer(lambda: Leaky(), allow_decisions=False)
        is_err, text = call(server, "get_entity_timeline", {"risk_object": "a"})
        self.assertTrue(is_err)
        self.assertNotIn("secret_credentials", text)

    def test_unknown_tool(self) -> None:
        is_err, text = call(self.server, "drop_tables", {})
        self.assertTrue(is_err)


class TestCli(unittest.TestCase):
    def run_cli(self, client: FakeClient, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        code = cli_main(list(argv), client_factory=lambda: client, out=out)
        return code, out.getvalue()

    def test_run_dry_run_then_real_then_approve(self) -> None:
        client = FakeClient()
        code, text = self.run_cli(client, "--run", "--dry-run", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(client.events, [])
        self.assertEqual(json.loads(text)["triaged"], 4)
        code, text = self.run_cli(client, "--run", "--json")
        summary = json.loads(text)
        self.assertEqual(summary["written_pending"], 4)
        self.assertIn("SIMULATION ONLY", summary["notice"])
        code, text = self.run_cli(client, "--run", "--json")
        self.assertEqual(json.loads(text)["skipped_unchanged"], 4)
        tid = next(e["triage_id"] for e in client.events if e["risk_object"] == "win-dc-1")
        code, text = self.run_cli(client, "--show", "win-dc-1")
        self.assertIn("pending", text)
        code, text = self.run_cli(client, "--approve", tid, "--reviewer", "soc_analyst")
        self.assertEqual(code, 0)
        self.assertIn("SIMULATION ONLY", text)
        code, text = self.run_cli(client, "--list-pending", "--json")
        self.assertNotIn(tid, text)

    def test_show_unknown_computes_live_without_persisting(self) -> None:
        client = FakeClient()
        code, text = self.run_cli(client, "--show", "ws-recon")
        self.assertEqual(code, 0)
        self.assertIn("not persisted", text)
        self.assertEqual(client.events, [])

    def test_validation_errors_exit_2(self) -> None:
        client = FakeClient()
        self.assertEqual(self.run_cli(client, "--approve", "TRG-0123456789ab")[0], 2)
        self.assertEqual(self.run_cli(client, "--show", 'x" | delete')[0], 2)
        self.assertEqual(self.run_cli(client, "--reject", "bad", "--reviewer", "a")[0], 2)
        self.assertEqual(client.queries, [])


class TestPackaging(unittest.TestCase):
    def test_mcp_config_example_valid(self) -> None:
        cfg = json.loads((PROJECT_ROOT / "docs/mcp_config_example.json").read_text(encoding="utf-8"))
        server = cfg["mcpServers"]["rba-triage"]
        self.assertEqual(server["args"], ["-m", "execution.mcp_server"])
        self.assertEqual(server["env"]["RBA_MCP_ALLOW_DECISIONS"], "false")
        self.assertEqual(server["cwd"], "/path/to/splunk-siem")
        self.assertNotIn("Users", server["cwd"])

    def test_no_secrets_or_todos_in_new_modules(self) -> None:
        for rel in (
            "execution/triage/engine.py",
            "execution/triage/store.py",
            "execution/triage_cli.py",
            "execution/mcp_server.py",
        ):
            body = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("TODO", body)
            self.assertNotIn("get_secret_value", body)


if __name__ == "__main__":
    unittest.main()
