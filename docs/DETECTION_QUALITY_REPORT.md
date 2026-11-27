# RBA SIEM — Detection Quality & Replay Evaluation Report

- **Generated**: `2026-11-27T05:24:06Z`
- **Total Rules Evaluated**: `26` (`17` TTP rules with labeled ground-truth datasets)
- **Telemetry Datasets (`host`)**: `292` (`291` MITRE `Txxxx` technique datasets + composite hosts)
- **Datasets Producing Risk Signals**: `148` (`50.68%` of all datasets)

## Aggregate TTP Benchmark Summary

| Metric | Value | Interpretation |
| :--- | ---: | :--- |
| **Macro Recall (Ground-Truth Datasets)** | **`0.6487`** | Share of expected `Txxxx` attack datasets detected per rule |
| **Macro Precision (Strict Dataset Label)** | **`0.3506`** | Share of rule hits occurring inside its headline `Txxxx` dataset |
| **Macro F1 Score** | **`0.3690`** | Harmonic mean of strict-dataset precision & dataset recall |

> **Methodological Note on Cross-Dataset Triggers**: In replay telemetry datasets, each dataset's outer `host` reflects only the *headline* MITRE technique under test, while the underlying telemetry captures full multi-step execution chains (e.g., shell setup, failed logons, registry modifications, or discovery calls inside lateral-movement or credential-access scenarios). Off-target hits therefore combine legitimate prerequisite TTP co-occurrence with true tuning candidates; both are reported transparently below.

## Per-Rule Precision, Recall & F1

| Rule ID | Type | MITRE Techniques | Ground-Truth Patterns | Risk Events | TP Events | Target Datasets Hit | Precision | Recall | F1 |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `RBA-001` | TTP | `T1190` | `T1190` | `256` | `15` | `1/1` | `0.0586` | `1.0000` | `0.1107` |
| `RBA-002` | TTP | `T1059.003, T1059` | `T1059, T1059.003` | `250` | `1` | `1/2` | `0.0040` | `0.5000` | `0.0079` |
| `RBA-003` | TTP | `T1003, T1003.001` | `T1003*` | `59` | `11` | `4/8` | `0.1864` | `0.5000` | `0.2716` |
| `RBA-004` | TTP | `T1548.003, T1548` | `T1548*` | `104` | `12` | `2/4` | `0.1154` | `0.5000` | `0.1875` |
| `RBA-005` | TTP | `T1562.007, T1562.008` | `T1562*` | `32` | `22` | `2/10` | `0.6875` | `0.2000` | `0.3099` |
| `RBA-006` | TTP | `T1112` | `T1112` | `156` | `7` | `1/1` | `0.0449` | `1.0000` | `0.0859` |
| `RBA-007` | TTP | `T1110, T1621` | `T1110*, T1621` | `1,160` | `822` | `4/6` | `0.7086` | `0.6667` | `0.6870` |
| `RBA-008` | TTP | `T1098, T1136, T1136.003` | `T1098*, T1136*` | `158` | `93` | `4/10` | `0.5886` | `0.4000` | `0.4763` |
| `RBA-009` | TTP | `T1021.003` | `T1021.003` | `98` | `21` | `1/1` | `0.2143` | `1.0000` | `0.3530` |
| `RBA-010` | TTP | `T1021.006` | `T1021.006` | `289` | `218` | `1/1` | `0.7543` | `1.0000` | `0.8599` |
| `RBA-011` | TTP | `T1580, T1526, T1530` | `T1580, T1526, T1530` | `15,312` | `3,900` | `2/3` | `0.2547` | `0.6667` | `0.3686` |
| `RBA-012` | TTP | `T1486, T1490` | `T1486, T1490` | `84` | `0` | `0/2` | `0.0000` | `0.0000` | `0.0000` |
| `RBA-013` | TTP | `T1053.003, T1543.002, T1098.004, T1574.006, T1059.004` | `T1053.003, T1543.002, T1098.004, T1574.006` | `108` | `57` | `4/4` | `0.5278` | `1.0000` | `0.6909` |
| `RBA-014` | TTP | `T1528, T1098.001, T1098.003, T1484.002, T1556` | `T1528, T1098.001, T1098.003, T1484.002, T1556*, T1561.001` | `103` | `59` | `6/9` | `0.5728` | `0.6667` | `0.6162` |
| `RBA-015` | TTP | `T1190, T1595.002, T1212` | `T1190, T1212, T1595*` | `82` | `17` | `2/4` | `0.2073` | `0.5000` | `0.2931` |
| `RBA-016` | TTP | `T1071.004, T1568.002, T1048.003` | `T1071.004, T1568*` | `20` | `5` | `1/1` | `0.2500` | `1.0000` | `0.4000` |
| `RBA-017` | TTP | `T1071, T1046, T1571, T1021.001, T1048` | `T1071*, T1021.001, T1048, T1046` | `28` | `22` | `3/7` | `0.7857` | `0.4286` | `0.5546` |
| `RBA-A01` | Anomaly | `T1499` | `*` | `27` | `27` | `15/292` | `1.0000` | `0.0514` | `0.0978` |
| `RBA-A02` | Anomaly | `T1204.002` | `*` | `50` | `50` | `22/292` | `1.0000` | `0.0753` | `0.1401` |
| `RBA-A03` | Anomaly | `T1078` | `T1078*` | `57` | `2` | `2/5` | `0.0351` | `0.4000` | `0.0645` |
| `RBA-A04` | Anomaly | `T1078.004` | `T1078*` | `22` | `2` | `1/5` | `0.0909` | `0.2000` | `0.1250` |
| `RBA-A05` | Anomaly | `T1059, T1204` | `*` | `116` | `116` | `71/292` | `1.0000` | `0.2432` | `0.3912` |
| `RBA-A06` | Anomaly | `T1110.003, T1078` | `*` | `10` | `10` | `8/292` | `1.0000` | `0.0274` | `0.0533` |
| `RBA-A07` | Anomaly | `T1090, T1021` | `*` | `73` | `73` | `26/292` | `1.0000` | `0.0890` | `0.1635` |
| `RBA-A08` | Anomaly | `T1071.001, T1059` | `*` | `49` | `49` | `25/292` | `1.0000` | `0.0856` | `0.1577` |
| `RBA-A09` | Anomaly | `T1048, T1071` | `*` | `22` | `22` | `9/292` | `1.0000` | `0.0308` | `0.0598` |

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
| `RBA-015` | `T1059.003 / lab` | `63` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-001` | `T1136.001` | `44` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-001` | `T1548.003` | `43` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-001` | `T1003.008` | `41` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-004` | `T1053.003` | `37` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-013` | `T1548.003` | `36` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-010` | `T1547.010` | `34` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1547.010` | `33` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1562.007` | `32` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-004` | `T1489` | `28` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-003` | `T1550` | `27` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-002` | `T1090.003` | `26` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |
| `RBA-007` | `T1078` | `26` | Neighbouring MITRE replay executing prerequisite shell/auth/registry steps |

## Per-Rule Missed Ground-Truth Datasets

- **`RBA-002`** (1/2 hit): 0 events in `T1059` (often 1-event stub metadata entries in test telemetry).
- **`RBA-003`** (4/8 hit): 0 events in `T1003.003`, `T1003.004`, `T1003.006`, `T1003.008` (often 1-event stub metadata entries in test telemetry).
- **`RBA-004`** (2/4 hit): 0 events in `T1548`, `T1548.001` (often 1-event stub metadata entries in test telemetry).
- **`RBA-005`** (2/10 hit): 0 events in `T1562`, `T1562.001`, `T1562.002`, `T1562.003`, `T1562.004`, `T1562.009`, `T1562.010`, `T1562.012` (often 1-event stub metadata entries in test telemetry).
- **`RBA-007`** (4/6 hit): 0 events in `T1110.002`, `T1110.004` (often 1-event stub metadata entries in test telemetry).
- **`RBA-008`** (4/10 hit): 0 events in `T1098.001`, `T1098.002`, `T1098.004`, `T1098.005`, `T1136`, `T1136.002` (often 1-event stub metadata entries in test telemetry).
- **`RBA-011`** (2/3 hit): 0 events in `T1530` (often 1-event stub metadata entries in test telemetry).
- **`RBA-012`** (0/2 hit): 0 events in `T1486`, `T1490` (often 1-event stub metadata entries in test telemetry).
- **`RBA-014`** (6/9 hit): 0 events in `T1556.001`, `T1556.002`, `T1556.006` (often 1-event stub metadata entries in test telemetry).
- **`RBA-015`** (2/4 hit): 0 events in `T1595`, `T1595.001` (often 1-event stub metadata entries in test telemetry).
- **`RBA-017`** (3/7 hit): 0 events in `T1046`, `T1071`, `T1071.001`, `T1071.004` (often 1-event stub metadata entries in test telemetry).
