"""Single-shot live Splunk integration, behavioral backfill, triage, replay eval & UI check.

Executes all live pipeline steps in one authenticated/container-loopback session:
  1. Package & validate `dist/rba_siem.spl`
  2. Provision `index=risk` & `index=triage` and deploy `rba_siem.spl`
  3. Build pure-SPL statistical baselines (`[RBA - Baseline Model Build]`)
  4. Backfill behavioral anomaly detections (`RBA-A01`..`RBA-A04`) over raw telemetry into `index=risk`
  5. Run `[RBA - Pipeline Health]` to seed `pipeline_health_lookup`
  6. Run upgraded Notable Correlation Searches (`notable_history_lookup` + `docs/LIVE_VALIDATION_REPORT.md`)
  7. Run Agentic Triage (`execution.triage_cli --run`) to populate `index=triage`
  8. Run Detection-as-Code Replay Evaluation (`execution.replay_eval` -> `docs/DETECTION_QUALITY_REPORT.md`)
  9. Validate every panel across all 7 SimpleXML dashboards (`execution.validate_dashboards`)
"""

from __future__ import annotations

import sys
from typing import Any, Sequence

from execution import replay_eval, triage_cli, validate_dashboards
from execution.deploy_and_backfill import (
    DEFAULT_REPORT_PATH,
    cleanup_legacy_app,
    execute_verification,
    render_validation_report,
)
from execution.package_app import DEFAULT_APP_DIR, DEFAULT_OUTPUT_SPL, build_spl_package
from execution.utils.env_loader import load_splunk_env, mask_sensitive_text
from execution.utils.graph_ppr import sync_ppr_with_splunk
from execution.utils.splunk_client import SplunkClient

BEHAVIORAL_RULES: tuple[tuple[str, str], ...] = (
    ("RBA-A01", "baseline_score_rba_a01"),
    ("RBA-A02", "baseline_score_rba_a02"),
    ("RBA-A03", "baseline_score_rba_a03"),
    ("RBA-A04", "baseline_score_rba_a04"),
    ("RBA-A05", "baseline_score_rba_a05"),
    ("RBA-A06", "baseline_score_rba_a06"),
    ("RBA-A07", "baseline_score_rba_a07"),
    ("RBA-A08", "baseline_score_rba_a08"),
    ("RBA-A09", "baseline_score_rba_a09"),
)


def backfill_behavioral_rules(client: SplunkClient) -> dict[str, int]:
    """Backfill RBA-A01..RBA-A09 over historical telemetry idempotently."""
    existing_rows = client.run_oneshot_search(
        'search index=risk rule_id="RBA-A*" | stats count as c by rule_id',
        earliest="0",
        latest="now",
        app="rba_siem",
    )
    existing = {
        str(r.get("rule_id", "")): int(r.get("c", 0) or 0) for r in existing_rows
    }
    counts: dict[str, int] = {}
    for rule_id, macro_name in BEHAVIORAL_RULES:
        if existing.get(rule_id, 0) > 0:
            counts[rule_id] = existing[rule_id]
            continue
        base_macro = (
            "high_confidence_risk_base" if rule_id == "RBA-A07" else "rba_telemetry_base"
        )
        spl = (
            f"search `{base_macro}` | `{macro_name}` "
            f'| fields - _raw | collect index=risk marker="source_app=rba_siem,rule={rule_id}"'
        )
        client.run_search_job(
            spl,
            earliest="0",
            latest="now",
            app="rba_siem",
            max_wait_sec=300.0,
            max_results=50,
        )
        post = client.run_oneshot_search(
            f'search `risk_data_base` rule_id="{rule_id}" | stats count as c',
            earliest="0",
            latest="now",
            app="rba_siem",
        )
        counts[rule_id] = int((post[0] if post else {}).get("c", 0) or 0)
    return counts


def query_backfill_summary(client: SplunkClient) -> dict[str, Any]:
    """Summarize current deduplicated `risk_data_base` inventory for LIVE_VALIDATION_REPORT.md."""
    summary_rows = client.run_oneshot_search(
        "search `risk_data_base` | stats count as risk_events "
        "dc(risk_object) as distinct_entities dc(rule_id) as distinct_rules "
        "dc(kill_chain_phase) as distinct_phases",
        earliest="0",
        latest="now",
        app="rba_siem",
    )
    summary = summary_rows[0] if summary_rows else {}
    rule_breakdown = client.run_oneshot_search(
        "search `risk_data_base` | stats count as hits avg(risk_score) as avg_risk "
        "dc(risk_object) as entities by rule_id mitre_technique_id mitre_tactic kill_chain_phase "
        "| sort - hits",
        earliest="0",
        latest="now",
        app="rba_siem",
        max_count=50,
    )
    return {
        "saved_search": "RBA - Master Historical Backfill + RBA-A01..A04 Behavioral Backfill",
        "clean_info": {"cleaned": False, "method": "deduplicated_risk_data_base"},
        "before_risk_events": 0,
        "after_risk_events": int(summary.get("risk_events", 0) or 0),
        "distinct_entities": int(summary.get("distinct_entities", 0) or 0),
        "distinct_rules": int(summary.get("distinct_rules", 0) or 0),
        "distinct_phases": int(summary.get("distinct_phases", 0) or 0),
        "job_sid": "rba_integrated",
        "run_duration_sec": 0.0,
        "rule_breakdown": rule_breakdown,
    }


def main(argv: Sequence[str] | None = None) -> int:
    _ = argv
    env_cfg = load_splunk_env()
    try:
        spl_path, pkg_report = build_spl_package(DEFAULT_APP_DIR, DEFAULT_OUTPUT_SPL)
        print(
            f"[1/8 package] {spl_path.name} (confs={len(pkg_report.conf_files_checked)}, "
            f"csvs={len(pkg_report.csv_files_checked)}, xmls={len(pkg_report.xml_files_checked)})"
        )

        client = SplunkClient(env_cfg)
        health = client.check_health()
        schema = client.discover_attack_data_schema()
        cleanup_legacy_app(client)
        risk_idx = client.ensure_index("risk")
        triage_idx = client.ensure_index("triage")
        install_res = client.install_app_package(spl_path, app_name="rba_siem")
        deploy_info = {**install_res, "risk_index": risk_idx, "triage_index": triage_idx}
        print(
            f"[2/9 deploy] Installed via {install_res['method']} | "
            f"risk={risk_idx['created']} triage={triage_idx['created']}"
        )

        existing_ttp = client.run_oneshot_search(
            'search `risk_data_base` rule_id="RBA-0*" | stats count as c dc(rule_id) as dc_r',
            earliest="0",
            latest="now",
            app="rba_siem",
        )
        ttp_count = int((existing_ttp[0] if existing_ttp else {}).get("c", 0) or 0)
        ttp_rules = int((existing_ttp[0] if existing_ttp else {}).get("dc_r", 0) or 0)
        if ttp_count == 0 or ttp_rules < 17:
            bf_job = client.run_search_job(
                '| savedsearch "RBA - Master Historical Backfill to Risk Index"',
                earliest="0",
                latest="now",
                app="rba_siem",
                max_wait_sec=600.0,
                max_results=50,
            )
            print(f"[3/9 backfill] Backfilled RBA-001..RBA-017 ({bf_job['run_duration']:.2f}s)")
        else:
            print(f"[3/9 backfill] RBA-001..RBA-017 already populated ({ttp_count:,} events, {ttp_rules} rules)")

        b_job = client.run_search_job(
            '| savedsearch "RBA - Baseline Model Build"',
            earliest="0",
            latest="now",
            app="rba_siem",
            max_wait_sec=300.0,
            max_results=50,
        )
        ppr_summary = sync_ppr_with_splunk(client, app="rba_siem")
        print(
            f"[4/9 baselines] Built statistical baselines ({b_job['run_duration']:.2f}s) | "
            f"PPR nodes={ppr_summary['nodes_evaluated']} rings={ppr_summary['active_ring_nodes']}"
        )

        beh_counts = backfill_behavioral_rules(client)
        print(f"[5/9 behavioral] Backfilled RBA-A01..A09 into index=risk: {beh_counts}")

        p_job = client.run_search_job(
            '| savedsearch "RBA - Pipeline Health"',
            earliest="0",
            latest="now",
            app="rba_siem",
            max_wait_sec=120.0,
            max_results=10,
        )
        print(f"[6/9 health] Seeded pipeline_health_lookup ({p_job['run_duration']:.2f}s)")

        backfill_info = query_backfill_summary(client)
        verify_info = execute_verification(client, DEFAULT_APP_DIR, app="rba_siem")
        report_md = render_validation_report(
            env_config=env_cfg,
            health=health,
            schema=schema,
            deploy_info=deploy_info,
            backfill_info=backfill_info,
            verify_info=verify_info,
        )
        DEFAULT_REPORT_PATH.write_text(report_md, encoding="utf-8")
        print(
            f"[7/9 notables] High-confidence notables={verify_info['total_notables']} "
            f"({verify_info['noise_reduction_pct']:.4f}% noise reduction) -> {DEFAULT_REPORT_PATH.name}"
        )

        print("[8/9 triage & replay_eval] Running agentic triage queue & replay evaluation...")
        rc_triage = triage_cli.main(["--run", "--json"])
        if rc_triage != 0:
            print(f"[error] triage_cli exited with {rc_triage}", file=sys.stderr)
            return rc_triage

        rc_replay = replay_eval.main([])
        if rc_replay != 0:
            print(f"[error] replay_eval exited with {rc_replay}", file=sys.stderr)
            return rc_replay

        print("[9/9 dashboards] Validating all 7 SimpleXML dashboards against live Splunk...")
        rc_dash = validate_dashboards.main([])
        return rc_dash

    except Exception as exc:  # noqa: BLE001
        print(f"[error] {mask_sensitive_text(str(exc), env_cfg.secrets_list())}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
