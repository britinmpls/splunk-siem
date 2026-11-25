"""Unit tests for Phase-3 continuous scheduling, dataset-agnostic pipeline, and entity-quality normalization.

Verifies:
  1. Scheduled stanzas ([RBA - Incremental Risk Scoring], [RBA - Pipeline Health],
     and 15-minute scheduled RBA Notable - * searches writing to notable_history_lookup).
  2. Per-rule searches RBA-001..RBA-012 remain enableSched = 0 with fields - _raw before collect.
  3. Lookup schemas and wildcard ordering for entity_allowlist.csv, notable_history.csv,
     pipeline_health.csv, and incremental_scored_ids.csv.
  4. Canonical entity resolution, attribution_type, entity_confidence, credential_shared,
     and src_entity_type excluding 1.2.3.4, 127.0.0.53, T1136.001, and not available
     from notables while tracking shared credentials (administrator, root, ubuntu) as
     shared_credential_spread.
"""

from __future__ import annotations

import csv
import fnmatch
import re
import unittest
from pathlib import Path

from execution.package_app import parse_splunk_conf, validate_csv_file

PROJECT_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = PROJECT_ROOT / "splunk_app" / "rba_siem"


def _load_allowlist() -> list[dict[str, str]]:
    csv_path = APP_DIR / "lookups" / "entity_allowlist.csv"
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _match_allowlist(entity: str, rows: list[dict[str, str]]) -> dict[str, str]:
    target = entity.lower()
    for row in rows:
        if fnmatch.fnmatchcase(target, row["entity_pattern"].lower()):
            return row
    raise AssertionError(f"Wildcard fallback '*' missing for {entity!r}")


def _simulate_enrich_entity(
    risk_object: str,
    risk_object_type: str,
    src_entity: str,
    allowlist_rows: list[dict[str, str]],
) -> dict[str, str | int]:
    """Mirror [enrich_risk_entities] SPL logic deterministically for regression testing."""
    ro_in = re.sub(r"^/+", "", risk_object.replace("\\", "/").strip().lower())
    is_ro_ds = bool(
        re.match(r"^t\d{4}(?:\.\d{3})?$", ro_in)
        or ro_in
        in {
            "",
            "-",
            "not available",
            "n/a",
            "na",
            "unknown",
            "unknown_dataset",
            "none",
            "null",
            "unspecified",
        }
    )
    is_ro_ip = bool(
        re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ro_in)
        or (re.match(r"^[0-9a-f:]+:[0-9a-f:]+$", ro_in) and not ro_in.startswith("arn:"))
    )
    is_ro_cloud = bool(re.match(r"^(?:aws-acct-)?\d{12}$", ro_in))

    if re.match(r"^arn:aws:[^:]*:[^:]*:\d*:root$", ro_in):
        ro_arn = "root"
    else:
        ro_arn = re.sub(r"^arn:aws:[^:]*:[^:]*:\d*:(?:user/|role/|assumed-role/)?", "", ro_in)
    ro_dom = ro_arn if ro_in.startswith("arn:aws:") else re.sub(r"^[^/@]+/", "", ro_arn)
    ro_upn = re.sub(r"@.*$", "", ro_dom)
    ro_fqdn = ro_upn if risk_object_type == "user" else re.sub(r"\.[a-z0-9._-]+$", "", ro_upn)

    if is_ro_cloud:
        canon_ro = f"aws-acct-{ro_in}" if re.match(r"^\d{12}$", ro_in) else ro_in
    elif is_ro_ds or is_ro_ip:
        canon_ro = ro_in
    else:
        canon_ro = ro_fqdn

    ro_allow = _match_allowlist(canon_ro, allowlist_rows)
    ro_class = ro_allow["entity_class"]
    ro_action = ro_allow["action"]

    if is_ro_ds or risk_object_type == "dataset_pattern":
        attr_type = "dataset_pattern"
    elif is_ro_ip:
        attr_type = "ip"
    elif is_ro_cloud or risk_object_type == "cloud_account":
        attr_type = "cloud_account"
    elif risk_object_type == "user":
        attr_type = "user"
    else:
        attr_type = "host"

    if (
        attr_type in {"ip", "dataset_pattern"}
        or ro_class == "loopback/internal_noise"
        or ro_action == "suppress"
        or canon_ro in {"localhost", "local"}
        or canon_ro.endswith("$")
    ):
        confidence = "low"
    elif ro_class in {"shared_credential", "scanner/known_benign"} or canon_ro in {"windows", "linux"}:
        confidence = "medium"
    else:
        confidence = "high"

    se_in = re.sub(r"^/+", "", (src_entity or "unknown").replace("\\", "/").strip().lower())
    se_is_ds = bool(
        re.match(r"^(?:dataset:)?t\d{4}(?:\.\d{3})?$", se_in)
        or se_in.startswith("dataset:")
        or se_in in {"", "-", "unknown", "not available", "n/a", "na", "none", "null", "local", "localhost"}
    )
    se_is_ip = bool(
        re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", se_in)
        or (re.match(r"^[0-9a-f:]+:[0-9a-f:]+$", se_in) and not se_in.startswith("arn:"))
    )
    if re.match(r"^arn:aws:[^:]*:[^:]*:\d*:root$", se_in):
        se_arn = "root"
    else:
        se_arn = re.sub(r"^arn:aws:[^:]*:[^:]*:\d*:(?:user/|role/|assumed-role/)?", "", se_in)
    se_dom = se_arn if se_in.startswith("arn:aws:") else re.sub(r"^[^/@]+/", "", se_arn)
    se_upn = re.sub(r"@.*$", "", se_dom)
    se_clean = (
        se_in
        if (se_is_ds or se_is_ip)
        else re.sub(r"\.(attackrange\.local|local|corp|internal|lan)$", "", se_upn)
    )
    se_allow = _match_allowlist(se_clean, allowlist_rows)
    se_class = se_allow["entity_class"]
    se_action = se_allow["action"]

    if se_is_ds or se_class == "loopback/internal_noise" or se_action == "suppress" or se_clean.endswith("$"):
        se_type = "none"
    elif se_is_ip:
        se_type = "ip"
    elif re.match(r"^(?:aws-acct-)?\d{12}$", se_clean):
        se_type = "cloud_account"
    elif re.match(r"^(win-|mswin|dc-|srv-|wkstn|host-|desktop-|laptop-|ip-\d|ar-|kali|splunk-)", se_clean):
        se_type = "host"
    else:
        se_type = "user"

    canon_se = se_clean if se_type in {"host", "user"} else "unknown"
    cred_shared = 1 if (se_class == "shared_credential" or (canon_se == "unknown" and ro_class == "shared_credential")) else 0

    return {
        "risk_object": canon_ro,
        "attribution_type": attr_type,
        "entity_confidence": confidence,
        "entity_allowlist_class": ro_class,
        "entity_allowlist_action": ro_action,
        "src_entity": canon_se,
        "src_entity_type": se_type,
        "credential_shared": cred_shared,
    }


class TestEntityQualityAndScheduling(unittest.TestCase):
    """Validate Phase-3 scheduling, lookups, and entity-quality filtering."""

    def test_phase3_lookups_and_transforms(self) -> None:
        transforms = parse_splunk_conf(
            (APP_DIR / "default" / "transforms.conf").read_text(encoding="utf-8"),
            "transforms.conf",
        )
        for stanza in (
            "detection_severity_lookup",
            "asset_criticality_lookup",
            "control_suppressions_lookup",
            "log_source_mappings_lookup",
            "entity_allowlist_lookup",
            "notable_history_lookup",
            "pipeline_health_lookup",
            "incremental_scored_ids_lookup",
        ):
            self.assertIn(stanza, transforms)

        self.assertEqual(
            transforms["entity_allowlist_lookup"].get("match_type"),
            "WILDCARD(entity_pattern)",
        )

        expected_schemas: dict[str, list[str]] = {
            "entity_allowlist.csv": ["entity_pattern", "entity_class", "action", "reason"],
            "notable_history.csv": ["notable_id", "triggered_epoch", "search_name", "risk_object", "score"],
            "pipeline_health.csv": [
                "checked_epoch",
                "source_events",
                "risk_events",
                "source_max_indextime",
                "risk_max_indextime",
                "source_ingest_lag_sec",
                "risk_scoring_lag_sec",
                "pipeline_delta_lag_sec",
                "pipeline_status",
            ],
            "incremental_scored_ids.csv": ["risk_event_id", "scored_epoch"],
        }
        for filename, cols in expected_schemas.items():
            require_data_rows = filename not in {
                "incremental_scored_ids.csv",
                "notable_history.csv",
                "pipeline_health.csv",
            }
            count = validate_csv_file(
                APP_DIR / "lookups" / filename,
                expected_header=cols,
                require_data_rows=require_data_rows,
            )
            self.assertGreaterEqual(count, 0)

    def test_continuous_schedules_and_notable_outputlookup(self) -> None:
        macros = parse_splunk_conf(
            (APP_DIR / "default" / "macros.conf").read_text(encoding="utf-8"),
            "macros.conf",
        )
        for required_macro in (
            "rba_telemetry_base",
            "rba_telemetry_incremental",
            "normalize_telemetry",
            "resolve_entity",
            "enrich_risk_entities",
            "high_confidence_risk_base",
            "evaluate_incremental_rba_detections",
        ):
            self.assertIn(required_macro, macros)
        self.assertIn("_index_earliest=-20m@m", macros["rba_telemetry_incremental"]["definition"])

        saved = parse_splunk_conf(
            (APP_DIR / "default" / "savedsearches.conf").read_text(encoding="utf-8"),
            "savedsearches.conf",
        )
        inc = saved["RBA - Incremental Risk Scoring"]
        self.assertEqual(inc.get("enableSched"), "1")
        self.assertEqual(inc.get("cron_schedule"), "*/10 * * * *")
        self.assertIn("collect index=risk", inc["search"])
        self.assertIn("fields - _already_scored, _raw", inc["search"])

        health = saved["RBA - Pipeline Health"]
        self.assertEqual(health.get("enableSched"), "1")
        self.assertIn("outputlookup pipeline_health_lookup", health["search"])
        self.assertIn("source_events", health["search"])

        for idx in range(1, 13):
            rule_stanzas = [k for k in saved if k.startswith(f"RBA - RBA-{idx:03d} ")]
            self.assertEqual(len(rule_stanzas), 1)
            st = saved[rule_stanzas[0]]
            self.assertEqual(st.get("enableSched"), "0")
            self.assertIn("fields - _raw", st["search"])

        notable_names = [
            "RBA Notable - High Fidelity Signal Co-Occurrence",
            "RBA Notable - Kill Chain Multi-Tactic Escalation",
            "RBA Notable - Lateral Movement Fan-Out",
            "RBA Notable - Early Reconnaissance Cluster",
        ]
        for name in notable_names:
            st = saved[name]
            self.assertEqual(st.get("enableSched"), "1")
            self.assertEqual(st.get("cron_schedule"), "*/15 * * * *")
            self.assertNotIn("collect index=risk", st["search"])
            self.assertIn("outputlookup append=true notable_history_lookup", st["search"])
            self.assertIn("`high_confidence_risk_base`", st["search"])

    def test_junk_and_shared_credential_entity_rules(self) -> None:
        rows = _load_allowlist()

        # 1. Loopback and internal noise entities -> Low confidence, suppress action
        noise_cases = [
            ("127.0.0.1", "host"),
            ("127.0.0.53", "host"),
            ("::1", "host"),
            ("0.0.0.0", "host"),
            ("169.254.1.1", "host"),
            ("not available", "host"),
            ("system", "user"),
            ("local service", "user"),
            ("network service", "user"),
            ("dwm-1", "user"),
            ("umfd-0", "user"),
            ("DESKTOP-123$", "user"),
        ]
        for ent, etype in noise_cases:
            res = _simulate_enrich_entity(ent, etype, "unknown", rows)
            self.assertEqual(
                res["entity_confidence"],
                "low",
                f"Expected low confidence for noise entity {ent}",
            )
            self.assertEqual(
                res["entity_allowlist_action"],
                "suppress",
                f"Expected suppress action for noise entity {ent}",
            )

        # 2. MITRE T-code cohort fallbacks and IP addresses -> Low confidence attribution
        attr_low_cases = [
            ("T1136.001", "dataset_pattern"),
            ("t1059", "dataset_pattern"),
            ("1.2.3.4", "host"),
            ("10.0.0.5", "host"),
            ("192.168.1.50", "host"),
        ]
        for ent, etype in attr_low_cases:
            res = _simulate_enrich_entity(ent, etype, "unknown", rows)
            self.assertEqual(
                res["entity_confidence"],
                "low",
                f"Expected low confidence for IP/dataset fallback {ent}",
            )
            self.assertIn(res["attribution_type"], {"ip", "dataset_pattern"})

        # 3. Shared credentials -> Medium confidence, credential_shared=1
        shared_creds = ["root", "administrator", "admin", "ubuntu", "ec2-user"]
        for cred in shared_creds:
            res = _simulate_enrich_entity(cred, "user", "unknown", rows)
            self.assertEqual(res["entity_confidence"], "medium")
            self.assertEqual(res["credential_shared"], 1)
            self.assertEqual(res["entity_allowlist_class"], "shared_credential")

        # 4. Scanner accounts/hosts -> Dampen action
        scanners = ["qualys_scanner", "nessus_agent", "rapid7_engine"]
        for sc in scanners:
            res = _simulate_enrich_entity(sc, "host", "unknown", rows)
            self.assertEqual(res["entity_allowlist_action"], "dampen")
            self.assertEqual(res["entity_confidence"], "medium")

        # 5. Legitimate corporate endpoints and user identities -> High confidence, allow action
        legit_cases = [
            ("hr-workstation-01.corp.local", "host", "hr-workstation-01"),
            ("CORP\\jsmith", "user", "jsmith"),
            ("alice.smith@enterprise.com", "user", "alice.smith"),
            ("srv-app-prod01.internal", "host", "srv-app-prod01"),
            ("arn:aws:iam::123456789012:user/secops-analyst", "user", "secops-analyst"),
            ("123456789012", "cloud_account", "aws-acct-123456789012"),
        ]
        for raw_ent, etype, expected_canon in legit_cases:
            res = _simulate_enrich_entity(raw_ent, etype, "unknown", rows)
            self.assertEqual(res["risk_object"], expected_canon)
            self.assertEqual(res["entity_confidence"], "high")
            self.assertEqual(res["entity_allowlist_action"], "allow")
            self.assertEqual(res["credential_shared"], 0)

        # 6. Source entity vector resolution
        src_cases = [
            ("10.1.2.3", "ip", "unknown"),
            ("t1021.003", "none", "unknown"),
            ("SYSTEM", "none", "unknown"),
            ("CORP\\alice", "user", "alice"),
            ("wkstn-09.attackrange.local", "host", "wkstn-09"),
            ("root", "user", "root"),
        ]
        for raw_src, exp_type, exp_src in src_cases:
            res = _simulate_enrich_entity("target-host", "host", raw_src, rows)
            self.assertEqual(res["src_entity_type"], exp_type)
            self.assertEqual(res["src_entity"], exp_src)
            if raw_src == "root":
                self.assertEqual(res["credential_shared"], 1)


if __name__ == "__main__":
    unittest.main()
