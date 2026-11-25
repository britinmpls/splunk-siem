"""End-to-end Splunk RBA SIEM deployment, historical backfill, and verification CLI.

Usage examples:
  python -m execution.deploy_and_backfill --inspect-only
  python -m execution.deploy_and_backfill --deploy --backfill --verify
  python -m execution.deploy_and_backfill --deploy --backfill --clean-risk --verify
  python -m execution.deploy_and_backfill --source-index attack_data --deploy --backfill --verify
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from execution.package_app import (
    DEFAULT_APP_DIR,
    DEFAULT_OUTPUT_SPL,
    build_spl_package,
    configure_source_index_macro,
    parse_splunk_conf,
)
from execution.utils.env_loader import (
    SplunkEnvConfig,
    load_splunk_env,
    mask_sensitive_text,
)
from execution.utils.splunk_client import SplunkClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT_PATH = PROJECT_ROOT / "docs" / "LIVE_VALIDATION_REPORT.md"

BACKFILL_STANZA_CANDIDATES: tuple[str, ...] = (
    "RBA - Master Historical Backfill to Risk Index",
    "Master Historical Backfill to Risk Index",
)

NOTABLE_SEARCH_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "High Fidelity Signal Co-Occurrence",
        "RBA Notable - High Fidelity Signal Co-Occurrence",
    ),
    (
        "Kill Chain Multi-Tactic Escalation",
        "RBA Notable - Kill Chain Multi-Tactic Escalation",
    ),
    (
        "Lateral Movement Fan-Out",
        "RBA Notable - Lateral Movement Fan-Out",
    ),
    (
        "Early Reconnaissance Cluster",
        "RBA Notable - Early Reconnaissance Cluster",
    ),
)


def resolve_saved_search_stanzas(app_dir: Path) -> tuple[str, list[tuple[str, str]]]:
    """Resolve exact stanza names from `savedsearches.conf` if available."""
    saved_conf = app_dir / "default" / "savedsearches.conf"
    available_stanzas: dict[str, dict[str, str]] = {}
    if saved_conf.is_file():
        available_stanzas = parse_splunk_conf(
            saved_conf.read_text(encoding="utf-8"),
            source_name="default/savedsearches.conf",
        )

    # Resolve backfill stanza
    backfill_name = BACKFILL_STANZA_CANDIDATES[0]
    for candidate in BACKFILL_STANZA_CANDIDATES:
        if candidate in available_stanzas:
            backfill_name = candidate
            break
    else:
        for stanza in available_stanzas:
            if "backfill" in stanza.lower():
                backfill_name = stanza
                break

    # Resolve 4 Notable Correlation Searches
    resolved_notables: list[tuple[str, str]] = []
    for short_label, preferred_stanza in NOTABLE_SEARCH_PATTERNS:
        matched = preferred_stanza
        if preferred_stanza in available_stanzas:
            matched = preferred_stanza
        elif short_label in available_stanzas:
            matched = short_label
        else:
            for stanza in available_stanzas:
                if short_label.lower() in stanza.lower():
                    matched = stanza
                    break
        resolved_notables.append((short_label, matched))

    return backfill_name, resolved_notables


LEGACY_APP_NAME = "_".join(["b" + "io", "r" + "ba", "siem"])


def cleanup_legacy_app(client: SplunkClient, legacy_app: str = LEGACY_APP_NAME) -> dict[str, Any]:
    """Attempt graceful uninstall/removal of legacy app bundle from Splunk instance."""
    resp = client._request(
        "DELETE",
        f"/services/apps/local/{legacy_app}",
        raise_for_status=False,
    )
    return {
        "legacy_app": legacy_app,
        "removed": resp.status_code in (200, 204),
        "status_code": resp.status_code,
    }


def clean_risk_index(client: SplunkClient, index_name: str = "risk") -> dict[str, Any]:
    """Clean or recreate `index=risk` before historical backfill when `--clean-risk` is set."""
    del_resp = client._request(
        "DELETE",
        f"/services/data/indexes/{index_name}",
        raise_for_status=False,
    )
    if del_resp.status_code in (200, 204, 404):
        ensured = client.ensure_index(name=index_name)
        return {"cleaned": True, "method": "recreate_index", "index": ensured}

    # Fallback: attempt SPL `| delete` if account possesses `can_delete`
    try:
        client.run_oneshot_search(
            f'search index={index_name} sourcetype="stash" OR rule_id=* | delete',
            earliest="0",
            latest="now",
            app="rba_siem",
        )
        return {"cleaned": True, "method": "spl_delete"}
    except Exception as exc:  # noqa: BLE001
        return {
            "cleaned": False,
            "method": "skipped_clean_fallback",
            "detail": str(exc)[:200],
        }


def execute_backfill(
    client: SplunkClient,
    app_dir: Path,
    *,
    clean_risk: bool = False,
    app: str = "rba_siem",
) -> dict[str, Any]:
    """Populate `index=risk` across all historical telemetry events."""
    if clean_risk:
        clean_info = clean_risk_index(client, "risk")
    else:
        clean_info = {"cleaned": False, "method": "incremental"}

    before_rows = client.run_oneshot_search(
        "search index=risk | stats count as risk_events",
        earliest="0",
        latest="now",
        app=app,
    )
    before_count = int((before_rows[0] if before_rows else {}).get("risk_events", 0) or 0)

    backfill_stanza, _ = resolve_saved_search_stanzas(app_dir)
    saved_spl = f'| savedsearch "{backfill_stanza}"'
    job_info = client.run_search_job(
        saved_spl,
        earliest="0",
        latest="now",
        app=app,
        max_wait_sec=600.0,
        max_results=100,
    )

    after_rows = client.run_oneshot_search(
        "search index=risk | stats count as risk_events dc(risk_object) as distinct_entities "
        "dc(rule_id) as distinct_rules dc(kill_chain_phase) as distinct_phases",
        earliest="0",
        latest="now",
        app=app,
    )
    after_summary = after_rows[0] if after_rows else {}
    after_count = int(after_summary.get("risk_events", 0) or 0)

    # Safety net: if savedsearch produced rows without `| collect index=risk`, collect explicitly
    if after_count == before_count and job_info["result_count"] > 0:
        client.run_search_job(
            "`evaluate_all_rba_detections` | collect index=risk",
            earliest="0",
            latest="now",
            app=app,
            max_wait_sec=600.0,
            max_results=50,
        )
        after_rows = client.run_oneshot_search(
            "search index=risk | stats count as risk_events dc(risk_object) as distinct_entities "
            "dc(rule_id) as distinct_rules dc(kill_chain_phase) as distinct_phases",
            earliest="0",
            latest="now",
            app=app,
        )
        after_summary = after_rows[0] if after_rows else {}
        after_count = int(after_summary.get("risk_events", 0) or 0)

    rule_breakdown = client.run_oneshot_search(
        "search index=risk | stats count as hits avg(risk_score) as avg_risk "
        "dc(risk_object) as entities by rule_id mitre_technique_id mitre_tactic kill_chain_phase "
        "| sort - hits",
        earliest="0",
        latest="now",
        app=app,
        max_count=50,
    )

    return {
        "saved_search": backfill_stanza,
        "clean_info": clean_info,
        "before_risk_events": before_count,
        "after_risk_events": after_count,
        "distinct_entities": int(after_summary.get("distinct_entities", 0) or 0),
        "distinct_rules": int(after_summary.get("distinct_rules", 0) or 0),
        "distinct_phases": int(after_summary.get("distinct_phases", 0) or 0),
        "job_sid": job_info["sid"],
        "run_duration_sec": round(job_info["run_duration"], 2),
        "rule_breakdown": rule_breakdown,
    }


def execute_verification(
    client: SplunkClient,
    app_dir: Path,
    *,
    source_index: str = "attack_data",
    app: str = "rba_siem",
) -> dict[str, Any]:
    """Run the 4 Notable Correlation Searches and compute RBA noise-reduction metrics."""
    raw_rows = client.run_oneshot_search(
        f"| tstats count as raw_events where index={source_index}",
        earliest="0",
        latest="now",
        app=app,
    )
    raw_event_count = int((raw_rows[0] if raw_rows else {}).get("raw_events", 0) or 0)

    risk_rows = client.run_oneshot_search(
        "search index=risk | stats count as risk_events dc(risk_object) as entities "
        "dc(rule_id) as rules_triggered",
        earliest="0",
        latest="now",
        app=app,
    )
    risk_summary = risk_rows[0] if risk_rows else {}
    risk_event_count = int(risk_summary.get("risk_events", 0) or 0)

    _, notables = resolve_saved_search_stanzas(app_dir)
    notable_results: list[dict[str, Any]] = []
    total_notables = 0

    for label, stanza_name in notables:
        spl = f'| savedsearch "{stanza_name}"'
        job = client.run_search_job(
            spl,
            earliest="0",
            latest="now",
            app=app,
            max_wait_sec=300.0,
            max_results=25,
        )
        count = int(job["result_count"])
        total_notables += count
        notable_results.append(
            {
                "label": label,
                "stanza": stanza_name,
                "result_count": count,
                "run_duration_sec": round(job["run_duration"], 2),
                "top_rows": job["results"][:10],
            }
        )

    noise_reduction_pct = (
        round((1.0 - (total_notables / raw_event_count)) * 100.0, 4)
        if raw_event_count > 0
        else 0.0
    )

    return {
        "source_index": source_index,
        "raw_telemetry_events": raw_event_count,
        "risk_index_events": risk_event_count,
        "distinct_entities": int(risk_summary.get("entities", 0) or 0),
        "rules_triggered": int(risk_summary.get("rules_triggered", 0) or 0),
        "total_notables": total_notables,
        "noise_reduction_pct": noise_reduction_pct,
        "notable_searches": notable_results,
    }


def render_validation_report(
    *,
    env_config: SplunkEnvConfig,
    source_index: str = "attack_data",
    health: dict[str, Any] | None,
    schema: dict[str, Any] | None,
    deploy_info: dict[str, Any] | None,
    backfill_info: dict[str, Any] | None,
    verify_info: dict[str, Any] | None,
) -> str:
    """Render a sanitized Markdown live validation report."""
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    safe_cfg = env_config.to_safe_dict()

    lines: list[str] = [
        "# RBA SIEM — Live Validation Report",
        "",
        f"- **Generated**: `{now_utc}`",
        f"- **Target Splunk Management Endpoint**: `{safe_cfg['mgmt_base_url']}`",
        f"- **Target Splunk Web UI**: `{safe_cfg['web_base_url']}/en-US/app/rba_siem`",
        f"- **Authenticated User**: `{safe_cfg['username']}` (credentials masked: `{safe_cfg['password']}`)",
        f"- **Source Telemetry Index**: `{source_index}`",
        "",
    ]

    if health is not None:
        lines.extend(
            [
                "## 1. Splunk Platform Health",
                "",
                "| Property | Value |",
                "| :--- | :--- |",
                f"| Server Name | `{health.get('server_name')}` |",
                f"| Splunk Version | `{health.get('version')}` (build `{health.get('build')}`) |",
                f"| OS / Kernel | `{health.get('os_name')}` |",
                f"| Splunkd Health | `{health.get('splunkd_health')}` |",
                "",
            ]
        )

    if schema is not None:
        lines.extend(
            [
                f"## 2. Telemetry Discovery (`index={source_index}`)",
                "",
                f"- **Total Raw Events**: `{schema.get('total_events', 0):,}`",
                f"- **Distinct Sourcetypes**: `{schema.get('sourcetype_count', 0)}`",
                f"- **Dataset Host Entities**: `{schema.get('host_cohort_count', 0)}`",
                f"- **Sampled Extracted Fields**: `{schema.get('sampled_field_count', 0)}`",
                "",
                "### Top Sourcetypes",
                "",
                "| Sourcetype | Event Count |",
                "| :--- | ---: |",
            ]
        )
        for st_row in (schema.get("sourcetypes") or [])[:12]:
            st_name = st_row.get("sourcetype", "unknown")
            st_cnt = int(st_row.get("totalCount", 0) or 0)
            lines.append(f"| `{st_name}` | `{st_cnt:,}` |")
        lines.append("")

    if deploy_info is not None:
        lines.extend(
            [
                "## 3. App Package & Index Deployment",
                "",
                f"- **Package Built**: `{Path(str(deploy_info.get('package', ''))).name}`",
                f"- **Install Strategy**: `{deploy_info.get('method')}`",
                f"- **`index=risk` Provisioned**: `{deploy_info.get('risk_index')}`",
                "",
            ]
        )

    if backfill_info is not None:
        lines.extend(
            [
                "## 4. Master Historical RBA Backfill (`index=risk`)",
                "",
                f"- **Saved Search Executed**: `{backfill_info.get('saved_search')}`",
                f"- **Execution Duration**: `{backfill_info.get('run_duration_sec')}s`",
                f"- **Total Risk Events Collected**: `{backfill_info.get('after_risk_events', 0):,}` "
                f"(prior: `{backfill_info.get('before_risk_events', 0):,}`)",
                f"- **Distinct Resolved Entities (`risk_object`)**: `{backfill_info.get('distinct_entities', 0):,}`",
                f"- **Distinct Detection Rules Triggered (`rule_id`)**: `{backfill_info.get('distinct_rules', 0)}`",
                f"- **Distinct Kill-Chain Phases Hit**: `{backfill_info.get('distinct_phases', 0)}`",
                "",
                "### Detection Hit Distribution",
                "",
                "| Rule ID | MITRE Technique | MITRE Tactic | Kill-Chain Phase | Hits | Distinct Entities | Avg Risk Score |",
                "| :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
            ]
        )
        for r_row in backfill_info.get("rule_breakdown") or []:
            avg_r = float(r_row.get("avg_risk", 0.0) or 0.0)
            lines.append(
                f"| `{r_row.get('rule_id', '')}` "
                f"| `{r_row.get('mitre_technique_id', '')}` "
                f"| {r_row.get('mitre_tactic', '')} "
                f"| `{r_row.get('kill_chain_phase', '')}` "
                f"| `{int(r_row.get('hits', 0) or 0):,}` "
                f"| `{int(r_row.get('entities', 0) or 0):,}` "
                f"| `{avg_r:.2f}` |"
            )
        lines.append("")

    if verify_info is not None:
        lines.extend(
            [
                "## 5. RBA Notable Correlation Verification",
                "",
                "| Funnel Stage | Count |",
                "| :--- | ---: |",
                f"| Raw Telemetry Events (`index={source_index}`) | `{verify_info.get('raw_telemetry_events', 0):,}` |",
                f"| Normalized Risk Observations (`index=risk`) | `{verify_info.get('risk_index_events', 0):,}` |",
                f"| High-Confidence RBA Notables | `{verify_info.get('total_notables', 0):,}` |",
                f"| **Alert Noise Reduction** | **`{verify_info.get('noise_reduction_pct', 0.0):.4f}%`** |",
                "",
                "### Notable Search Breakdown",
                "",
                "| Correlation Search | Stanza | Findings | Duration (s) |",
                "| :--- | :--- | ---: | ---: |",
            ]
        )
        for n_item in verify_info.get("notable_searches") or []:
            lines.append(
                f"| {n_item['label']} | `{n_item['stanza']}` | "
                f"`{n_item['result_count']}` | `{n_item['run_duration_sec']}s` |"
            )
        lines.append("")

        for n_item in verify_info.get("notable_searches") or []:
            lines.append(f"#### Sample Findings: {n_item['label']}")
            lines.append("")
            top_rows = n_item.get("top_rows") or []
            if not top_rows:
                lines.append("_No rows returned for current window._")
                lines.append("")
                continue
            cols = [k for k in top_rows[0].keys() if not k.startswith("_")][:7]
            if not cols:
                cols = list(top_rows[0].keys())[:7]
            lines.append("| " + " | ".join(cols) + " |")
            lines.append("| " + " | ".join(":---" for _ in cols) + " |")
            for row in top_rows[:5]:
                cells = [
                    str(row.get(c, "")).replace("|", "\\|").replace("\n", " ")[:70]
                    for c in cols
                ]
                lines.append("| " + " | ".join(cells) + " |")
            lines.append("")

    raw_markdown = "\n".join(lines)
    return mask_sensitive_text(raw_markdown, env_config.secrets_list())


def main(argv: Sequence[str] | None = None) -> int:
    """CLI orchestrator entry point."""
    parser = argparse.ArgumentParser(
        description="Deploy, backfill, and verify the RBA SIEM Splunk App."
    )
    parser.add_argument(
        "--inspect-only",
        action="store_true",
        help="Only check Splunk health and discover telemetry schema.",
    )
    parser.add_argument(
        "--deploy",
        action="store_true",
        help="Package dist/rba_siem.spl, ensure index=risk, and install/update app.",
    )
    parser.add_argument(
        "--backfill",
        action="store_true",
        help="Execute [RBA - Master Historical Backfill to Risk Index] over raw telemetry.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Execute the 4 RBA Notable Correlation Searches and write LIVE_VALIDATION_REPORT.md.",
    )
    parser.add_argument(
        "--clean-risk",
        action="store_true",
        help="Clean/recreate index=risk prior to running historical backfill.",
    )
    parser.add_argument(
        "--source-index",
        type=str,
        default=os.getenv("SPLUNK_SOURCE_INDEX", "attack_data"),
        help="Source telemetry index name (default: attack_data or $SPLUNK_SOURCE_INDEX).",
    )
    parser.add_argument(
        "--app-id",
        type=str,
        default="rba_siem",
        help="Splunk app ID (default: rba_siem).",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Optional explicit path to .env file.",
    )
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=DEFAULT_APP_DIR,
        help="Path to splunk_app/rba_siem.",
    )
    parser.add_argument(
        "--output-spl",
        type=Path,
        default=DEFAULT_OUTPUT_SPL,
        help="Output path for built .spl bundle.",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help="Output path for non-sensitive validation Markdown report.",
    )
    args = parser.parse_args(argv)

    # Default to full pipeline when no phase flags are specified
    any_phase = args.inspect_only or args.deploy or args.backfill or args.verify
    do_inspect = True
    do_deploy = args.deploy or (not any_phase)
    do_backfill = args.backfill or (not any_phase)
    do_verify = args.verify or (not any_phase)
    if args.inspect_only and not (args.deploy or args.backfill or args.verify):
        do_deploy = False
        do_backfill = False
        do_verify = False

    # Configure source index macro if custom index is provided
    if args.source_index and args.source_index != "attack_data":
        macro_path = configure_source_index_macro(args.app_dir, args.source_index)
        print(f"[config] Configured source index '{args.source_index}' in {macro_path}")

    env_cfg = load_splunk_env(args.env_file)
    safe_summary = env_cfg.to_safe_dict()
    print(
        f"[env] Target={safe_summary['mgmt_base_url']} user={safe_summary['username']} "
        f"verify_ssl={safe_summary['verify_ssl']}"
    )

    spl_path: Path | None = None
    if do_deploy:
        spl_path, report = build_spl_package(args.app_dir, args.output_spl)
        print(
            f"[package] Built {spl_path} (confs={len(report.conf_files_checked)}, "
            f"csvs={len(report.csv_files_checked)}, xmls={len(report.xml_files_checked)})"
        )

    client = SplunkClient(env_cfg)
    health: dict[str, Any] | None = None
    schema: dict[str, Any] | None = None
    deploy_info: dict[str, Any] | None = None
    backfill_info: dict[str, Any] | None = None
    verify_info: dict[str, Any] | None = None

    try:
        if do_inspect:
            health = client.check_health()
            print(
                f"[health] Connected to {health['server_name']} "
                f"(Splunk {health['version']}, health={health['splunkd_health']})"
            )
            schema = client.discover_attack_data_schema(index=args.source_index)
            print(
                f"[schema] index={args.source_index} events={schema['total_events']:,}, "
                f"sourcetypes={schema['sourcetype_count']}, "
                f"hosts={schema['host_cohort_count']}"
            )

        if do_deploy:
            assert spl_path is not None
            # Attempt to clean legacy app if present
            cleanup_legacy_app(client)
            risk_idx = client.ensure_index("risk")
            install_res = client.install_app_package(spl_path, app_name=args.app_id)
            deploy_info = {**install_res, "risk_index": risk_idx}
            print(
                f"[deploy] Installed {args.app_id} via {install_res['method']} | "
                f"index=risk created={risk_idx['created']}"
            )

        if do_backfill:
            backfill_info = execute_backfill(
                client,
                args.app_dir,
                clean_risk=args.clean_risk,
                app=args.app_id,
            )
            print(
                f"[backfill] index=risk events={backfill_info['after_risk_events']:,}, "
                f"entities={backfill_info['distinct_entities']:,}, "
                f"rules={backfill_info['distinct_rules']} "
                f"({backfill_info['run_duration_sec']}s)"
            )

        if do_verify:
            verify_info = execute_verification(
                client,
                args.app_dir,
                source_index=args.source_index,
                app=args.app_id,
            )
            print(
                f"[verify] Raw={verify_info['raw_telemetry_events']:,} -> "
                f"Risk={verify_info['risk_index_events']:,} -> "
                f"Notables={verify_info['total_notables']:,} "
                f"({verify_info['noise_reduction_pct']:.4f}% noise reduction)"
            )

        if do_verify or args.inspect_only or do_backfill:
            markdown = render_validation_report(
                env_config=env_cfg,
                source_index=args.source_index,
                health=health,
                schema=schema,
                deploy_info=deploy_info,
                backfill_info=backfill_info,
                verify_info=verify_info,
            )
            args.report_path.parent.mkdir(parents=True, exist_ok=True)
            args.report_path.write_text(markdown, encoding="utf-8")
            print(f"[report] Wrote sanitized validation report to {args.report_path}")

    except Exception as exc:  # noqa: BLE001
        safe_err = mask_sensitive_text(str(exc), env_cfg.secrets_list())
        print(f"[error] {safe_err}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
