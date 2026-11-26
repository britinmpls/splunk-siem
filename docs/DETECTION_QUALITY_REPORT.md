# RBA SIEM — Detection Quality & Replay Evaluation Report

- **Generated**: `2026-11-26T04:34:24Z`
- **Total Rules Evaluated**: `16` (`12` TTP rules with labeled ground-truth datasets)
- **Telemetry Datasets (`host`)**: `292` (`291` MITRE `Txxxx` technique datasets + composite hosts)
- **Datasets Producing Risk Signals**: `85` (`29.11%` of all datasets)

## Aggregate TTP Benchmark Summary

| Metric | Value | Interpretation |
| :--- | ---: | :--- |
| **Macro Recall (Ground-Truth Datasets)** | **`0.6194`** | Share of expected `Txxxx` attack datasets detected per rule |
| **Macro Precision (Strict Dataset Label)** | **`0.2848`** | Share of rule hits occurring inside its headline `Txxxx` dataset |
| **Macro F1 Score** | **`0.3018`** | Harmonic mean of strict-dataset precision & dataset recall |

> **Methodological Note on Cross-Dataset Triggers**: In replay telemetry datasets, each dataset's outer `host` reflects only the *headline* MITRE technique under test, while the underlying telemetry captures full multi-step execution chains (e.g., shell setup, failed logons, registry modifications, or discovery calls inside lateral-movement or credential-access scenarios). Off-target hits therefore combine legitimate prerequisite TTP co-occurrence with true tuning candidates; both are reported transparently below.

## Per-Rule Precision, Recall & F1

| Rule ID | Type | MITRE Techniques | Ground-Truth Patterns | Risk Events | TP Events | Target Datasets Hit | Precision | Recall | F1 |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `RBA-001` | TTP | `T1190` | `T1190` | `256` | `15` | `1/1` | `0.0586` | `1.0000` | `0.1107` |
| `RBA-002` | TTP | `T1059.003, T1059` | `T1059, T1059.003` | `250` | `1` | `1/2` | `0.0040` | `0.5000` | `0.0079` |
| `RBA-003` | TTP | `T1003, T1003.001` | `T1003*` | `59` | `11` | `4/8` | `0.1864` | `0.5000` | `0.2716` |
| `RBA-004` | TTP | `T1548.003, T1548` | `T1548*` | `102` | `10` | `2/4` | `0.0980` | `0.5000` | `0.1639` |
| `RBA-005` | TTP | `T1562.007, T1562.008` | `T1562*` | `32` | `22` | `2/10` | `0.6875` | `0.2000` | `0.3099` |
| `RBA-006` | TTP | `T1112` | `T1112` | `156` | `7` | `1/1` | `0.0449` | `1.0000` | `0.0859` |
| `RBA-007` | TTP | `T1110, T1621` | `T1110*, T1621` | `1,160` | `822` | `4/6` | `0.7086` | `0.6667` | `0.6870` |
| `RBA-008` | TTP | `T1098, T1136, T1136.003` | `T1098*, T1136*` | `106` | `43` | `4/10` | `0.4057` | `0.4000` | `0.4028` |
| `RBA-009` | TTP | `T1021.003` | `T1021.003` | `98` | `21` | `1/1` | `0.2143` | `1.0000` | `0.3530` |
| `RBA-010` | TTP | `T1021.006` | `T1021.006` | `289` | `218` | `1/1` | `0.7543` | `1.0000` | `0.8599` |
| `RBA-011` | TTP | `T1580, T1526, T1530` | `T1580, T1526, T1530` | `15,312` | `3,900` | `2/3` | `0.2547` | `0.6667` | `0.3686` |
| `RBA-012` | TTP | `T1486, T1490` | `T1486, T1490` | `84` | `0` | `0/2` | `0.0000` | `0.0000` | `0.0000` |
| `RBA-A01` | Anomaly | `T1499` | `*` | `0` | `0` | `0/292` | `0.0000` | `0.0000` | `0.0000` |
| `RBA-A02` | Anomaly | `T1204.002` | `*` | `0` | `0` | `0/292` | `0.0000` | `0.0000` | `0.0000` |
| `RBA-A03` | Anomaly | `T1078` | `T1078*` | `0` | `0` | `0/5` | `0.0000` | `0.0000` | `0.0000` |
| `RBA-A04` | Anomaly | `T1078.004` | `T1078*` | `0` | `0` | `0/5` | `0.0000` | `0.0000` | `0.0000` |

## Top Cross-Dataset Attribution (Tuning Candidates)

| Rule ID | Off-Target Dataset | Risk Events | Actionable Tuning Guidance |
| :--- | :--- | ---: | :--- |
| `RBA-011` | `T1562.007` | `11,395` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1048.003` | `131` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1556` | `130` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1114` | `129` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-012` | `attack_range` | `84` | Unlabeled composite replay host (`attack_range`) |
| `RBA-001` | `T1489` | `77` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-006` | `attack_range` | `71` | Unlabeled composite replay host (`attack_range`) |
| `RBA-001` | `T1136.001` | `44` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-001` | `T1548.003` | `43` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-001` | `T1003.008` | `41` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-004` | `T1053.003` | `37` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-010` | `T1547.010` | `34` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1547.010` | `33` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1562.007` | `32` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-004` | `T1489` | `28` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-003` | `T1550` | `27` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1090.003` | `26` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1078` | `26` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-009` | `T1048.003` | `24` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1546.008` | `23` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |

## Per-Rule Missed Ground-Truth Datasets

- **`RBA-002`** (1/2 hit): 0 events in `T1059` (often 1-event stub metadata entries in test telemetry).
- **`RBA-003`** (4/8 hit): 0 events in `T1003.003`, `T1003.004`, `T1003.006`, `T1003.008` (often 1-event stub metadata entries in test telemetry).
- **`RBA-004`** (2/4 hit): 0 events in `T1548`, `T1548.001` (often 1-event stub metadata entries in test telemetry).
- **`RBA-005`** (2/10 hit): 0 events in `T1562`, `T1562.001`, `T1562.002`, `T1562.003`, `T1562.004`, `T1562.009`, `T1562.010`, `T1562.012` (often 1-event stub metadata entries in test telemetry).
- **`RBA-007`** (4/6 hit): 0 events in `T1110.002`, `T1110.004` (often 1-event stub metadata entries in test telemetry).
- **`RBA-008`** (4/10 hit): 0 events in `T1098.001`, `T1098.002`, `T1098.004`, `T1098.005`, `T1136`, `T1136.002` (often 1-event stub metadata entries in test telemetry).
- **`RBA-011`** (2/3 hit): 0 events in `T1530` (often 1-event stub metadata entries in test telemetry).
- **`RBA-012`** (0/2 hit): 0 events in `T1486`, `T1490` (often 1-event stub metadata entries in test telemetry).
