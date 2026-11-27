"""Unit tests for Detection-as-Code YAML registry, lookup generation, and replay harness."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from execution.detections import (
    DEFAULT_DETECTIONS_DIR,
    DetectionSpec,
    YamlFormatError,
    check_detections_drift,
    dump_yaml,
    generate_ground_truth_csv,
    load_all_detections,
    load_yaml,
)
from execution.package_app import (
    DEFAULT_APP_DIR,
    validate_app_directory,
    validate_csv_file,
)
from execution.replay_eval import (
    cohort_matches_patterns,
    compute_replay_metrics,
    render_quality_markdown,
)


class TestYamlSubsetAndDetections(unittest.TestCase):
    """Verify stdlib YAML parser/emitter and drift checks."""

    def test_yaml_round_trip_scalars_lists_and_nested_maps(self) -> None:
        sample: dict[str, Any] = {
            "name": "RBA - RBA-001 Exploit Public-Facing Application",
            "id": "RBA-001",
            "version": 1,
            "status": "production",
            "type": "TTP",
            "description": 'Detects "quoted" & colon: patterns safely',
            "mitre_attack_technique": ["T1190", "T1059.003"],
            "data_source": ["Sysmon EventID 1", "Zeek HTTP"],
            "search": '`rba_telemetry_base` | where `cond_rba_001` | `calculate_rba_score("RBA-001")`',
            "risk_score": {
                "mitre_tactic": "Initial Access",
                "kill_chain_phase": "Initial Compromise",
                "signal_type": "Indicator",
                "base_severity": 28,
                "impact_weight": 0.35,
                "decay_halflife_hrs": 24,
            },
            "ground_truth_cohorts": ["T1190", "T1003*"],
            "tests": [
                {
                    "name": "Web exploit test",
                    "attack_data_cohort": "T1190",
                    "expected_fire": True,
                }
            ],
        }
        serialized = dump_yaml(sample)
        reloaded = load_yaml(serialized)
        self.assertEqual(reloaded, sample)

    def test_yaml_rejects_tabs_and_bom(self) -> None:
        with self.assertRaises(YamlFormatError):
            load_yaml("\ufeffname: bad\n")
        with self.assertRaises(YamlFormatError):
            load_yaml("name: ok\n\tbad: tab\n")

    def test_drift_detector_catches_description_and_severity_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            det_dir = root / "detections"
            app_dir = root / "rba_siem"
            (app_dir / "default").mkdir(parents=True)
            (app_dir / "lookups").mkdir(parents=True)

            spec = DetectionSpec(
                name="RBA - RBA-001 Demo",
                id="RBA-001",
                version=1,
                status="production",
                type="TTP",
                description="Canonical description",
                mitre_attack_technique=["T1190"],
                data_source=["Sysmon EventID 1"],
                search='`rba_telemetry_base` | `calculate_rba_score("RBA-001")`',
                risk_score={
                    "mitre_tactic": "Initial Access",
                    "kill_chain_phase": "Initial Compromise",
                    "signal_type": "Indicator",
                    "base_severity": 28,
                    "impact_weight": 0.35,
                    "decay_halflife_hrs": 24,
                },
                ground_truth_cohorts=["T1190"],
                tests=[{"name": "t1", "attack_data_cohort": "T1190", "expected_fire": True}],
            )
            det_dir.mkdir()
            (det_dir / "RBA-001.yml").write_text(dump_yaml(spec.to_dict()), encoding="utf-8")

            (app_dir / "default" / "savedsearches.conf").write_text(
                "[RBA - RBA-001 Demo]\n"
                "description = Canonical description\n"
                'search = `rba_telemetry_base` | `calculate_rba_score("RBA-001")`\n',
                encoding="utf-8",
            )
            (app_dir / "lookups" / "detection_severity.csv").write_text(
                "rule_id,mitre_technique_id,detection_name,mitre_tactic,kill_chain_phase,"
                "signal_type,base_severity,impact_weight,decay_halflife_hrs,description\n"
                "RBA-001,T1190,Demo,Initial Access,Initial Compromise,Indicator,28,0.35,24,desc\n",
                encoding="utf-8",
            )
            generate_ground_truth_csv(det_dir, app_dir / "lookups" / "rule_ground_truth.csv")

            # Clean state -> zero drift
            self.assertEqual(check_detections_drift(det_dir, app_dir), [])

            # Introduce description drift in savedsearches.conf
            (app_dir / "default" / "savedsearches.conf").write_text(
                "[RBA - RBA-001 Demo]\n"
                "description = DRIFTED DESCRIPTION\n"
                'search = `rba_telemetry_base` | `calculate_rba_score("RBA-001")`\n',
                encoding="utf-8",
            )
            drift_errs = check_detections_drift(det_dir, app_dir)
            self.assertTrue(any("description drift" in e for e in drift_errs))

    def test_repository_detections_load_and_match_savedsearches(self) -> None:
        specs = load_all_detections(DEFAULT_DETECTIONS_DIR)
        for idx in range(1, 18):
            self.assertIn(f"RBA-{idx:03d}", specs)
        for idx in range(1, 10):
            self.assertIn(f"RBA-A{idx:02d}", specs)
        drift = check_detections_drift(DEFAULT_DETECTIONS_DIR, DEFAULT_APP_DIR)
        self.assertEqual(drift, [], msg="Repository detection drift:\n  - " + "\n  - ".join(drift))


class TestPackageAppExtensions(unittest.TestCase):
    """Verify lookup & transforms.conf validation extensions."""

    def test_header_only_dynamic_csv_allowed_while_static_requires_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hdr_only = Path(tmp) / "notable_history.csv"
            hdr_only.write_text("notable_id,triggered_epoch,search_name,risk_object,score\n", encoding="utf-8")
            self.assertEqual(validate_csv_file(hdr_only, require_data_rows=False), 0)

    def test_transforms_missing_lookup_file_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cloned = Path(tmp) / "rba_siem"
            shutil.copytree(DEFAULT_APP_DIR, cloned)
            with (cloned / "default" / "transforms.conf").open("a", encoding="utf-8") as fh:
                fh.write("\n[ghost_lookup]\nfilename = does_not_exist.csv\n")
            report = validate_app_directory(cloned, require_complete_mvp=True)
            self.assertFalse(report.is_valid)
            self.assertTrue(any("does_not_exist.csv" in err for err in report.errors))


class TestReplayEvalHarness(unittest.TestCase):
    """Verify Precision, Recall, F1, cross-dataset attribution, and Markdown rendering."""

    def test_cohort_wildcard_and_metrics_computation(self) -> None:
        self.assertTrue(cohort_matches_patterns("T1003.001", ["T1003*"]))
        self.assertFalse(cohort_matches_patterns("T1059.003", ["T1003*"]))

        spec_a = DetectionSpec(
            name="RBA - RBA-003 Demo",
            id="RBA-003",
            version=1,
            status="production",
            type="TTP",
            description="desc",
            mitre_attack_technique=["T1003"],
            data_source=["Sysmon"],
            search="`cond_rba_003`",
            risk_score={
                "mitre_tactic": "Credential Access",
                "kill_chain_phase": "Active Foothold",
                "signal_type": "High-Impact",
                "base_severity": 32,
                "impact_weight": 0.8,
                "decay_halflife_hrs": 48,
            },
            ground_truth_cohorts=["T1003*"],
            tests=[{"name": "t", "attack_data_cohort": "T1003", "expected_fire": True}],
        )
        attack_hosts = {"T1003": 3000, "T1003.001": 16, "T1059.003": 1000, "attack_range": 5000}
        risk_rows = [
            {"rule_id": "RBA-003", "source_dataset": "T1003", "events": 80, "distinct_entities": 4},
            {"rule_id": "RBA-003", "source_dataset": "T1059.003", "events": 20, "distinct_entities": 2},
        ]

        report = compute_replay_metrics({"RBA-003": spec_a}, attack_hosts, risk_rows)
        r_m = report["rules"][0]
        # TP events = 80 / 100 => precision 0.8; target datasets hit = 1 / 2 (T1003 hit, T1003.001 missed) => recall 0.5
        self.assertAlmostEqual(r_m["precision"], 0.8)
        self.assertAlmostEqual(r_m["recall"], 0.5)
        # F1 = 2 * 0.8 * 0.5 / 1.3 = 0.6154
        self.assertAlmostEqual(r_m["f1"], 0.6154, places=4)
        self.assertEqual(r_m["missed_dataset_list"], ["T1003.001"])
        self.assertEqual(r_m["top_off_target_datasets"][0]["source_dataset"], "T1059.003")

        md = render_quality_markdown(report)
        self.assertIn("RBA-003", md)
        self.assertIn("0.6154", md)


if __name__ == "__main__":
    unittest.main()
