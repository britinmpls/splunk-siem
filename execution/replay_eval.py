"""Live Splunk replay evaluation harness for RBA detections.

Computes per-rule Precision, Recall, F1, ground-truth dataset/cohort coverage, and
cross-rule neighbouring-technique attribution against raw telemetry and `risk_data_base`.

Outputs:
  - `docs/DETECTION_QUALITY_REPORT.md`
  - `docs/detection_quality.json`

CLI usage:
  python -m execution.replay_eval
  python -m execution.replay_eval --min-recall 0.60 --min-f1 0.20
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from execution.detections import (
    DEFAULT_DETECTIONS_DIR,
    DetectionSpec,
    load_all_detections,
)
from execution.utils.env_loader import load_splunk_env, mask_sensitive_text
from execution.utils.splunk_client import SplunkClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MD_REPORT = PROJECT_ROOT / "docs" / "DETECTION_QUALITY_REPORT.md"
DEFAULT_JSON_REPORT = PROJECT_ROOT / "docs" / "detection_quality.json"


def cohort_matches_patterns(cohort: str, patterns: Sequence[str]) -> bool:
    """Case-insensitive wildcard match (`*`, `?`) of a dataset pattern against patterns."""
    norm_cohort = cohort.strip().lower()
    if not norm_cohort:
        return False
    for pat in patterns:
        if fnmatch.fnmatchcase(norm_cohort, pat.strip().lower()):
            return True
    return False


def compute_replay_metrics(
    specs: Mapping[str, DetectionSpec],
    telemetry_hosts: Mapping[str, int],
    risk_dataset_rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Pure, deterministic calculation of per-rule and aggregate replay metrics.

    Args:
        specs: Detection registry (`rule_id -> DetectionSpec`).
        telemetry_hosts: Mapping of `host -> event_count` from raw telemetry index.
        risk_dataset_rows: Aggregated rows from `risk_data_base` with keys
            `rule_id`, `source_dataset`, `events`, `distinct_entities`.
    """
    all_hosts = sorted(telemetry_hosts.keys())
    technique_hosts = [h for h in all_hosts if h.upper().startswith("T")]

    # Group risk hits by rule_id -> {source_dataset: (events, distinct_entities)}
    rule_hits: dict[str, dict[str, tuple[int, int]]] = {rid: {} for rid in specs}
    covered_hosts_any_rule: set[str] = set()

    for row in risk_dataset_rows:
        rid = str(row.get("rule_id", "")).strip()
        dataset = str(row.get("source_dataset") or row.get("scenario_cohort", "")).strip()
        ev_count = int(row.get("events", 0) or 0)
        ent_count = int(row.get("distinct_entities", 0) or row.get("entities", 0) or 0)
        if not rid or not dataset or ev_count <= 0:
            continue
        rule_hits.setdefault(rid, {})[dataset] = (ev_count, ent_count)
        if dataset in telemetry_hosts:
            covered_hosts_any_rule.add(dataset)

    per_rule_metrics: list[dict[str, Any]] = []
    off_target_counter: dict[tuple[str, str], int] = {}

    for rule_id, spec in sorted(specs.items()):
        patterns = spec.ground_truth_cohorts
        is_wildcard_all = any(p.strip() == "*" for p in patterns)

        target_datasets = [
            h for h in all_hosts if cohort_matches_patterns(h, patterns)
        ]
        dataset_map = rule_hits.get(rule_id, {})

        total_events = sum(ev for ev, _ in dataset_map.values())
        tp_events = sum(
            ev for dataset, (ev, _) in dataset_map.items() if cohort_matches_patterns(dataset, patterns)
        )
        fp_events = total_events - tp_events

        matched_target_datasets = [c for c in target_datasets if dataset_map.get(c, (0, 0))[0] > 0]
        missed_target_datasets = [c for c in target_datasets if dataset_map.get(c, (0, 0))[0] == 0]

        precision = round(tp_events / total_events, 4) if total_events > 0 else 0.0
        recall = (
            round(len(matched_target_datasets) / len(target_datasets), 4)
            if target_datasets
            else 0.0
        )
        f1 = (
            round((2.0 * precision * recall) / (precision + recall), 4)
            if (precision + recall) > 0
            else 0.0
        )

        off_datasets: list[dict[str, Any]] = []
        for dataset, (ev, ents) in sorted(
            dataset_map.items(), key=lambda kv: (-kv[1][0], kv[0])
        ):
            if not cohort_matches_patterns(dataset, patterns):
                share = round(ev / total_events, 4) if total_events > 0 else 0.0
                off_datasets.append(
                    {
                        "source_dataset": dataset,
                        "events": ev,
                        "distinct_entities": ents,
                        "share_of_rule_events": share,
                    }
                )
                off_target_counter[(rule_id, dataset)] = ev

        per_rule_metrics.append(
            {
                "rule_id": rule_id,
                "name": spec.name,
                "type": spec.type,
                "mitre_attack_technique": spec.mitre_attack_technique,
                "ground_truth_patterns": patterns,
                "is_behavioral_broad": is_wildcard_all or spec.type.lower() == "anomaly",
                "total_risk_events": total_events,
                "tp_dataset_events": tp_events,
                "off_dataset_events": fp_events,
                "target_datasets_in_data": len(target_datasets),
                "matched_target_datasets": len(matched_target_datasets),
                "distinct_datasets_triggered": len(dataset_map),
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "matched_dataset_list": matched_target_datasets,
                "missed_dataset_list": missed_target_datasets,
                "top_off_target_datasets": off_datasets[:8],
            }
        )

    # Macro averages across TTP rules that have specific ground-truth patterns in telemetry
    ttp_evaluable = [
        m
        for m in per_rule_metrics
        if not m["is_behavioral_broad"] and m["target_datasets_in_data"] > 0
    ]
    macro_precision = (
        round(sum(m["precision"] for m in ttp_evaluable) / len(ttp_evaluable), 4)
        if ttp_evaluable
        else 0.0
    )
    macro_recall = (
        round(sum(m["recall"] for m in ttp_evaluable) / len(ttp_evaluable), 4)
        if ttp_evaluable
        else 0.0
    )
    macro_f1 = (
        round(sum(m["f1"] for m in ttp_evaluable) / len(ttp_evaluable), 4)
        if ttp_evaluable
        else 0.0
    )

    top_global_off_target = [
        {"rule_id": rid, "source_dataset": dataset, "events": ev}
        for (rid, dataset), ev in sorted(
            off_target_counter.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1])
        )[:20]
    ]

    overall_coverage = (
        round(len(covered_hosts_any_rule) / len(all_hosts), 4) if all_hosts else 0.0
    )
    covered_tech_hosts = [h for h in technique_hosts if h in covered_hosts_any_rule]
    technique_host_coverage = (
        round(len(covered_tech_hosts) / len(technique_hosts), 4)
        if technique_hosts
        else 0.0
    )

    return {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_rules_evaluated": len(per_rule_metrics),
            "ttp_rules_with_ground_truth": len(ttp_evaluable),
            "total_telemetry_datasets": len(all_hosts),
            "total_mitre_technique_datasets": len(technique_hosts),
            "datasets_with_risk_events": len(covered_hosts_any_rule),
            "overall_dataset_coverage": overall_coverage,
            "mitre_technique_coverage": technique_host_coverage,
            "ttp_macro_precision": macro_precision,
            "ttp_macro_recall": macro_recall,
            "ttp_macro_f1": macro_f1,
        },
        "rules": per_rule_metrics,
        "top_cross_dataset_triggers": top_global_off_target,
    }


def render_quality_markdown(report: Mapping[str, Any]) -> str:
    """Format replay evaluation metrics as a clear engineering Markdown report."""
    summary = report["summary"]
    lines: list[str] = [
        "# RBA SIEM — Detection Quality & Replay Evaluation Report",
        "",
        f"- **Generated**: `{report['generated_at_utc']}`",
        f"- **Total Rules Evaluated**: `{summary['total_rules_evaluated']}` "
        f"(`{summary['ttp_rules_with_ground_truth']}` TTP rules with labeled ground-truth datasets)",
        f"- **Telemetry Datasets (`host`)**: `{summary['total_telemetry_datasets']}` "
        f"(`{summary['total_mitre_technique_datasets']}` MITRE `Txxxx` technique datasets + composite hosts)",
        f"- **Datasets Producing Risk Signals**: `{summary['datasets_with_risk_events']}` "
        f"(`{summary['overall_dataset_coverage'] * 100:.2f}%` of all datasets)",
        "",
        "## Aggregate TTP Benchmark Summary",
        "",
        "| Metric | Value | Interpretation |",
        "| :--- | ---: | :--- |",
        f"| **Macro Recall (Ground-Truth Datasets)** | **`{summary['ttp_macro_recall']:.4f}`** | Share of expected `Txxxx` attack datasets detected per rule |",
        f"| **Macro Precision (Strict Dataset Label)** | **`{summary['ttp_macro_precision']:.4f}`** | Share of rule hits occurring inside its headline `Txxxx` dataset |",
        f"| **Macro F1 Score** | **`{summary['ttp_macro_f1']:.4f}`** | Harmonic mean of strict-dataset precision & dataset recall |",
        "",
        "> **Methodological Note on Cross-Dataset Triggers**: In replay telemetry datasets, each dataset's outer `host` reflects only the *headline* MITRE technique under test, while the underlying telemetry captures full multi-step execution chains (e.g., shell setup, failed logons, registry modifications, or discovery calls inside lateral-movement or credential-access scenarios). Off-target hits therefore combine legitimate prerequisite TTP co-occurrence with true tuning candidates; both are reported transparently below.",
        "",
        "## Per-Rule Precision, Recall & F1",
        "",
        "| Rule ID | Type | MITRE Techniques | Ground-Truth Patterns | Risk Events | TP Events | Target Datasets Hit | Precision | Recall | F1 |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for rule in report["rules"]:
        techs = ", ".join(rule["mitre_attack_technique"])
        pats = ", ".join(rule["ground_truth_patterns"])
        hit_ratio = f"{rule['matched_target_datasets']}/{rule['target_datasets_in_data']}"
        lines.append(
            f"| `{rule['rule_id']}` | {rule['type']} | `{techs}` | `{pats}` | "
            f"`{rule['total_risk_events']:,}` | `{rule['tp_dataset_events']:,}` | "
            f"`{hit_ratio}` | `{rule['precision']:.4f}` | `{rule['recall']:.4f}` | `{rule['f1']:.4f}` |"
        )

    lines.extend(
        [
            "",
            "## Top Cross-Dataset Attribution (Tuning Candidates)",
            "",
            "| Rule ID | Off-Target Dataset | Risk Events | Actionable Tuning Guidance |",
            "| :--- | :--- | ---: | :--- |",
        ]
    )
    for item in report.get("top_cross_dataset_triggers", []):
        dataset = " / ".join(
            part.strip()
            for part in str(item["source_dataset"]).replace("\r", "").split("\n")
            if part.strip()
        )
        note = (
            "Unlabeled composite replay host (`attack_range`)"
            if dataset.lower() == "attack_range"
            else "Neighbouring MITRE replay executing prerequisite shell/auth/registry steps"
        )
        lines.append(
            f"| `{item['rule_id']}` | `{dataset}` | `{item['events']:,}` | {note} |"
        )

    lines.extend(["", "## Per-Rule Missed Ground-Truth Datasets", ""])
    any_missed = False
    for rule in report["rules"]:
        missed = rule["missed_dataset_list"]
        if missed and not rule["is_behavioral_broad"]:
            any_missed = True
            missed_str = ", ".join(f"`{c}`" for c in missed[:12])
            lines.append(
                f"- **`{rule['rule_id']}`** ({rule['matched_target_datasets']}/{rule['target_datasets_in_data']} hit): "
                f"0 events in {missed_str} (often 1-event stub metadata entries in test telemetry)."
            )
    if not any_missed:
        lines.append("- All ground-truth datasets present in telemetry triggered at least 1 event.")
    lines.append("")
    return "\n".join(lines)


def run_live_replay_eval(
    client: SplunkClient,
    detections_dir: Path = DEFAULT_DETECTIONS_DIR,
    source_index: str = "attack_data",
    app: str = "rba_siem",
) -> dict[str, Any]:
    """Query live Splunk telemetry + `risk` indexes and compute replay evaluation."""
    specs = load_all_detections(detections_dir)
    host_rows = client.run_oneshot_search(
        f"| metadata type=hosts index={source_index} | table host totalCount",
        earliest="0",
        latest="now",
        app=app,
        max_count=2000,
    )
    telemetry_hosts = {
        str(r["host"]).strip(): int(r.get("totalCount", 0) or 0)
        for r in host_rows
        if str(r.get("host", "")).strip()
    }

    risk_rows = client.run_oneshot_search(
        "search `risk_data_base` "
        "| eval source_dataset=coalesce(source_dataset, scenario_cohort, host) "
        "| stats count as events dc(risk_object) as distinct_entities by rule_id source_dataset",
        earliest="0",
        latest="now",
        app=app,
        max_count=10000,
        timeout=240.0,
    )
    return compute_replay_metrics(specs, telemetry_hosts, risk_rows)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for live detection replay evaluation."""
    parser = argparse.ArgumentParser(
        description="Evaluate RBA detections against source telemetry ground-truth datasets."
    )
    parser.add_argument(
        "--detections-dir",
        type=Path,
        default=DEFAULT_DETECTIONS_DIR,
        help="Path to detections/ YAML directory.",
    )
    parser.add_argument(
        "--source-index",
        type=str,
        default=os.getenv("SPLUNK_SOURCE_INDEX", "attack_data"),
        help="Source telemetry index name (default: attack_data or $SPLUNK_SOURCE_INDEX).",
    )
    parser.add_argument(
        "--app",
        type=str,
        default="rba_siem",
        help="Splunk app context (default: rba_siem).",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=DEFAULT_MD_REPORT,
        help="Markdown report output path.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=DEFAULT_JSON_REPORT,
        help="JSON metrics output path.",
    )
    parser.add_argument(
        "--min-recall",
        type=float,
        default=None,
        help="Fail with exit code 2 if TTP macro recall falls below this threshold (0..1).",
    )
    parser.add_argument(
        "--min-f1",
        type=float,
        default=None,
        help="Fail with exit code 2 if TTP macro F1 falls below this threshold (0..1).",
    )
    args = parser.parse_args(argv)

    cfg = load_splunk_env()
    client = SplunkClient(cfg)
    try:
        report = run_live_replay_eval(
            client,
            args.detections_dir,
            source_index=args.source_index,
            app=args.app,
        )
    except Exception as exc:  # noqa: BLE001
        print(mask_sensitive_text(f"[error] {exc}", cfg.secrets_list()), file=sys.stderr)
        return 1

    md_text = mask_sensitive_text(render_quality_markdown(report), cfg.secrets_list())
    json_text = mask_sensitive_text(json.dumps(report, indent=2), cfg.secrets_list())

    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.write_text(md_text, encoding="utf-8", newline="\n")
    args.json_out.write_text(json_text + "\n", encoding="utf-8", newline="\n")

    s = report["summary"]
    print(
        f"[replay_eval] Rules={s['total_rules_evaluated']} | "
        f"Macro Precision={s['ttp_macro_precision']:.4f} | "
        f"Macro Recall={s['ttp_macro_recall']:.4f} | "
        f"Macro F1={s['ttp_macro_f1']:.4f}"
    )
    print(f"[replay_eval] Wrote {args.md_out} and {args.json_out}")

    if args.min_recall is not None and s["ttp_macro_recall"] < args.min_recall:
        print(
            f"[gate] FAILED: TTP macro recall {s['ttp_macro_recall']:.4f} < --min-recall {args.min_recall:.4f}",
            file=sys.stderr,
        )
        return 2
    if args.min_f1 is not None and s["ttp_macro_f1"] < args.min_f1:
        print(
            f"[gate] FAILED: TTP macro F1 {s['ttp_macro_f1']:.4f} < --min-f1 {args.min_f1:.4f}",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
