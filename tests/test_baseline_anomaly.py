"""Unit and static validation suite for Baseline Anomaly Detection (RBA-A01..RBA-A04).

Covers:
  1. Non-parametric Median/MAD robust z-score, Empirical Bayes peer-group shrinkage,
     EWMA baseline drift updates, and per-entity daily flood-cap reference math.
  2. Baseline lookup CSV schemas, seed priors, and wildcard ordering
     (`baseline_entity_stats.csv`, `baseline_peer_stats.csv`, `baseline_proc_seen.csv`).
  3. `detection_severity.csv` `RBA-A01..RBA-A04` and `*` fallback rows.
  4. Splunk configuration contracts, `fields - _raw` guards, and absence of unary-minus pitfalls.
"""

from __future__ import annotations

import csv
import re
import statistics
import unittest
from pathlib import Path

from execution.package_app import (
    DEFAULT_APP_DIR,
    parse_splunk_conf,
    validate_app_directory,
)


def compute_robust_z(
    value: float,
    samples: list[float],
    peer_median: float,
    peer_mad: float,
    credibility_k: float = 6.0,
) -> float:
    """Reference implementation of Empirical Bayes Median/MAD robust z-score."""
    n_ent = len(samples)
    alpha = n_ent / (n_ent + credibility_k)
    ent_med = statistics.median(samples) if samples else peer_median
    ent_mad = (
        statistics.median([abs(x - ent_med) for x in samples]) if samples else peer_mad
    )
    eff_med = (alpha * ent_med) + ((1.0 - alpha) * peer_median)
    eff_mad = (alpha * ent_mad) + ((1.0 - alpha) * peer_mad)
    scale_mad = max(eff_mad, 1.0, 0.05 * eff_med)
    return round((0.6745 * (value - eff_med)) / scale_mad, 2)


def ewma_update(old_val: float, obs_val: float, lam: float = 0.20) -> float:
    """Exponentially weighted baseline update for gradual concept drift."""
    return round(((1.0 - lam) * old_val) + (lam * obs_val), 2)


class TestBaselineAnomalyMathAndConfigs(unittest.TestCase):
    """Verify mathematical invariants and Splunk configuration contracts for RBA-A01..RBA-A04."""

    def test_robust_z_cold_start_and_shrinkage(self) -> None:
        z_cold_normal = compute_robust_z(24.0, [], peer_median=20.0, peer_mad=7.0)
        self.assertLess(z_cold_normal, 1.0)

        z_cold_spike = compute_robust_z(95.0, [], peer_median=20.0, peer_mad=7.0)
        self.assertGreaterEqual(z_cold_spike, 3.5)

        z_zero_mad = compute_robust_z(60.0, [10.0] * 12, peer_median=15.0, peer_mad=5.0)
        self.assertGreater(z_zero_mad, 3.5)

    def test_ewma_drift_adaptation(self) -> None:
        updated = ewma_update(20.0, 35.0, lam=0.20)
        self.assertEqual(updated, 23.0)

    def test_baseline_lookup_csvs_and_severity_rows(self) -> None:
        lookups_dir = DEFAULT_APP_DIR / "lookups"

        # 1. detection_severity.csv contains RBA-A01..RBA-A04 + DEFAULT
        with (lookups_dir / "detection_severity.csv").open("r", encoding="utf-8", newline="") as fh:
            pv_rows = list(csv.DictReader(fh))
        by_rule = {r["rule_id"]: r for r in pv_rows}
        for code in ("RBA-A01", "RBA-A02", "RBA-A03", "RBA-A04"):
            self.assertIn(code, by_rule)
            self.assertEqual(by_rule[code]["mitre_tactic"], "Behavioral Anomaly")
            self.assertEqual(by_rule[code]["kill_chain_phase"], "Reconnaissance")
            self.assertEqual(by_rule[code]["signal_type"], "Indicator")
            self.assertGreater(float(by_rule[code]["base_severity"]), 0.0)
        self.assertIn("DEFAULT", by_rule)

        # 2. baseline_peer_stats.csv has exact header and wildcard * last
        with (lookups_dir / "baseline_peer_stats.csv").open("r", encoding="utf-8", newline="") as fh:
            peer_rows = list(csv.DictReader(fh))
        self.assertGreaterEqual(len(peer_rows), 5)
        self.assertEqual(
            list(peer_rows[0].keys()),
            [
                "peer_group",
                "criticality_tier",
                "peer_sample_buckets",
                "peer_median_hr",
                "peer_mad_hr",
                "peer_p95_hr",
                "updated_epoch",
            ],
        )
        self.assertEqual(peer_rows[-1]["peer_group"], "*")

        # 3. baseline_entity_stats.csv has exact header and wildcard * last
        with (lookups_dir / "baseline_entity_stats.csv").open("r", encoding="utf-8", newline="") as fh:
            ent_rows = list(csv.DictReader(fh))
        self.assertGreaterEqual(len(ent_rows), 1)
        self.assertEqual(
            list(ent_rows[0].keys()),
            [
                "risk_object",
                "risk_object_type",
                "peer_group",
                "sample_hours",
                "entity_median_hr",
                "entity_mad_hr",
                "entity_p95_hr",
                "total_events",
                "distinct_procs",
                "known_sources",
                "active_hours_bitmap",
                "dominant_hours_count",
                "updated_epoch",
            ],
        )
        self.assertEqual(ent_rows[-1]["risk_object"], "*")

        # 4. baseline_proc_seen.csv has exact header and baseline priors
        with (lookups_dir / "baseline_proc_seen.csv").open("r", encoding="utf-8", newline="") as fh:
            proc_rows = list(csv.DictReader(fh))
        self.assertGreaterEqual(len(proc_rows), 10)
        self.assertEqual(
            list(proc_rows[0].keys()),
            [
                "host_proc_key",
                "risk_object",
                "norm_image_lc",
                "exec_count",
                "first_seen_epoch",
                "last_seen_epoch",
            ],
        )

    def test_baseline_transforms_macros_and_savedsearches_syntax(self) -> None:
        report = validate_app_directory(DEFAULT_APP_DIR, require_complete_mvp=True)
        self.assertTrue(report.is_valid, msg=f"App validation errors: {report.errors}")

        transforms = parse_splunk_conf(
            (DEFAULT_APP_DIR / "default" / "transforms.conf").read_text(encoding="utf-8"),
            "transforms.conf",
        )
        for lkp in (
            "baseline_entity_stats_lookup",
            "baseline_peer_stats_lookup",
            "baseline_proc_seen_lookup",
        ):
            self.assertIn(lkp, transforms)

        macros = parse_splunk_conf(
            (DEFAULT_APP_DIR / "default" / "macros.conf").read_text(encoding="utf-8"),
            "macros.conf",
        )
        expected_macros = (
            "baseline_incremental_base",
            "baseline_filter_valid_entity",
            "baseline_resolve_user_entity",
            "baseline_build_all_models",
            "baseline_score_rba_a01",
            "baseline_score_rba_a02",
            "baseline_score_rba_a03",
            "baseline_score_rba_a04",
        )
        unary_minus_re = re.compile(r"(?:=|\(|,)\s*-[a-zA-Z_]")
        for m_name in expected_macros:
            self.assertIn(m_name, macros)
            defn = macros[m_name]["definition"]
            self.assertEqual(defn.count("("), defn.count(")"), f"Unbalanced () in [{m_name}]")
            self.assertEqual(defn.count("["), defn.count("]"), f"Unbalanced [] in [{m_name}]")
            self.assertEqual(defn.count('"') % 2, 0, f"Unbalanced quotes in [{m_name}]")
            self.assertIsNone(
                unary_minus_re.search(defn),
                f"Potential unary minus found in [{m_name}]",
            )

        saved = parse_splunk_conf(
            (DEFAULT_APP_DIR / "default" / "savedsearches.conf").read_text(encoding="utf-8"),
            "savedsearches.conf",
        )
        self.assertIn("RBA - Baseline Model Build", saved)
        self.assertEqual(saved["RBA - Baseline Model Build"].get("enableSched"), "1")

        for stanza in (
            "RBA - RBA-A01 Entity Event Volume Anomaly",
            "RBA - RBA-A02 Rare Process Execution on Host",
            "RBA - RBA-A03 Rare Network Source for User",
            "RBA - RBA-A04 Off-Hours User Activity Anomaly",
        ):
            self.assertIn(stanza, saved)
            self.assertEqual(saved[stanza].get("enableSched"), "1")
            search_str = saved[stanza]["search"]
            self.assertIn("fields - _raw", search_str)
            self.assertIn("collect index=risk", search_str)

        spec_doc = Path(__file__).resolve().parents[1] / "docs" / "BASELINE_ANOMALY_SPEC.md"
        self.assertTrue(spec_doc.is_file())
        self.assertIn("0.6745", spec_doc.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
