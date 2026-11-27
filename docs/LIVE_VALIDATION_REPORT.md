# RBA SIEM — Live Validation Report

- **Generated**: `2026-11-27 05:12:04 UTC`
- **Target Splunk Management Endpoint**: `https://127.0.0.1:8089`
- **Target Splunk Web UI**: `http://127.0.0.1:8000/en-US/app/rba_siem`
- **Authenticated User**: `admin` (credentials masked: `********`)
- **Source Telemetry Index**: `attack_data`

## 1. Splunk Platform Health

| Property | Value |
| :--- | :--- |
| Server Name | `b6b9ef279520` |
| Splunk Version | `10.2.0` (build `d749cb17ea65`) |
| OS / Kernel | `Linux` |
| Splunkd Health | `green` |

## 2. Telemetry Discovery (`index=attack_data`)

- **Total Raw Events**: `237,711`
- **Distinct Sourcetypes**: `29`
- **Dataset Host Entities**: `292`
- **Sampled Extracted Fields**: `18`

### Top Sourcetypes

| Sourcetype | Event Count |
| :--- | ---: |
| `XmlWinEventLog` | `167,716` |
| `sysmon:linux` | `30,993` |
| `aws:cloudtrail` | `19,828` |
| `auditd` | `7,806` |
| `o365:management:activity` | `7,648` |
| `zeek:http` | `1,745` |
| `azure:monitor:aad` | `637` |
| `suricata` | `442` |
| `cisco:cloud_security:firewall` | `345` |
| `linux_secure` | `155` |
| `vmw-syslog` | `122` |
| `osquery:results` | `112` |

## 3. App Package & Index Deployment

- **Package Built**: `rba_siem.spl`
- **Install Strategy**: `docker_stage_plus_rest (f1beb4f551ec)`
- **`index=risk` Provisioned**: `{'name': 'risk', 'created': False, 'disabled': False, 'total_event_count': 91412}`

## 4. Master Historical RBA Backfill (`index=risk`)

- **Saved Search Executed**: `RBA - Master Historical Backfill + RBA-A01..A04 Behavioral Backfill`
- **Execution Duration**: `0.0s`
- **Total Risk Events Collected**: `18,725` (prior: `0`)
- **Distinct Resolved Entities (`risk_object`)**: `230`
- **Distinct Detection Rules Triggered (`rule_id`)**: `26`
- **Distinct Kill-Chain Phases Hit**: `5`

### Detection Hit Distribution

| Rule ID | MITRE Technique | MITRE Tactic | Kill-Chain Phase | Hits | Distinct Entities | Avg Risk Score |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| `RBA-011` | `T1580` | Discovery | `Reconnaissance` | `15,312` | `14` | `30.90` |
| `RBA-007` | `T1110` | Credential Access | `Reconnaissance` | `1,160` | `66` | `24.95` |
| `RBA-010` | `T1021.006` | Lateral Movement | `Lateral Propagation` | `289` | `5` | `80.69` |
| `RBA-001` | `T1190` | Initial Access | `Initial Compromise` | `256` | `28` | `33.05` |
| `RBA-002` | `T1059.003` | Execution | `Active Foothold` | `250` | `17` | `44.48` |
| `RBA-008` | `T1098` | Persistence | `Active Foothold` | `158` | `26` | `60.04` |
| `RBA-006` | `T1112` | Defense Evasion | `Active Foothold` | `156` | `20` | `80.37` |
| `RBA-A05` | `T1059` | Behavioral Anomaly | `Active Foothold` | `116` | `71` | `42.64` |
| `RBA-013` | `T1053.003` | Persistence | `Active Foothold` | `108` | `9` | `52.25` |
| `RBA-004` | `T1548.003` | Privilege Escalation | `Active Foothold` | `104` | `13` | `49.79` |
| `RBA-014` | `T1528` | Credential Access | `Active Foothold` | `103` | `18` | `59.29` |
| `RBA-009` | `T1021.003` | Lateral Movement | `Lateral Propagation` | `98` | `14` | `67.80` |
| `RBA-012` | `T1486` | Impact | `Critical Impact` | `84` | `1` | `198.00` |
| `RBA-015` | `T1190` | Initial Access | `Initial Compromise` | `82` | `10` | `44.20` |
| `RBA-A07` | `T1090` | Behavioral Anomaly | `Lateral Propagation` | `73` | `73` | `44.93` |
| `RBA-003` | `T1003` | Credential Access | `Active Foothold` | `59` | `11` | `130.29` |
| `RBA-A03` | `T1078` | Behavioral Anomaly | `Reconnaissance` | `57` | `19` | `24.03` |
| `RBA-A02` | `T1204.002` | Behavioral Anomaly | `Reconnaissance` | `50` | `22` | `42.26` |
| `RBA-A08` | `T1071.001` | Behavioral Anomaly | `Active Foothold` | `49` | `47` | `53.15` |
| `RBA-005` | `T1562.007` | Defense Evasion | `Active Foothold` | `32` | `4` | `72.01` |
| `RBA-017` | `T1071` | Command and Control | `Lateral Propagation` | `28` | `5` | `35.00` |
| `RBA-A01` | `T1499` | Behavioral Anomaly | `Reconnaissance` | `27` | `26` | `22.17` |
| `RBA-A04` | `T1078.004` | Behavioral Anomaly | `Reconnaissance` | `22` | `9` | `17.78` |
| `RBA-A09` | `T1048` | Behavioral Anomaly | `Active Foothold` | `22` | `22` | `51.09` |
| `RBA-016` | `T1071.004` | Command and Control | `Active Foothold` | `20` | `9` | `70.38` |
| `RBA-A06` | `T1110.003` | Behavioral Anomaly | `Reconnaissance` | `10` | `3` | `26.40` |

## 5. RBA Notable Correlation Verification

| Funnel Stage | Count |
| :--- | ---: |
| Raw Telemetry Events (`index=attack_data`) | `237,711` |
| Normalized Risk Observations (`index=risk`) | `110,137` |
| High-Confidence RBA Notables | `339` |
| **Alert Noise Reduction** | **`99.8574%`** |

### Notable Search Breakdown

| Correlation Search | Stanza | Findings | Duration (s) |
| :--- | :--- | ---: | ---: |
| High Fidelity Signal Co-Occurrence | `RBA Notable - High Fidelity Signal Co-Occurrence` | `101` | `2.12s` |
| Kill Chain Multi-Tactic Escalation | `RBA Notable - Kill Chain Multi-Tactic Escalation` | `166` | `2.89s` |
| Lateral Movement Fan-Out | `RBA Notable - Lateral Movement Fan-Out` | `9` | `4.22s` |
| Early Reconnaissance Cluster | `RBA Notable - Early Reconnaissance Cluster` | `63` | `2.1s` |

#### Sample Findings: High Fidelity Signal Co-Occurrence

| risk_object | risk_object_type | attribution_type | entity_confidence | asset_category | criticality_tier | criticality_multiplier |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| win-dc-385 | host | host | high | Domain Controller | Tier-0 (Critical) | 2.2 |
| win-dc-128 | host | host | high | Domain Controller | Tier-0 (Critical) | 2.2 |
| win-host-987 | host | host | high | Standard Workstation | Tier-3 (Standard) | 1.15 |
| win-dc-444 | host | host | high | Domain Controller | Tier-0 (Critical) | 2.2 |
| win-dc-690 | host | host | high | Domain Controller | Tier-0 (Critical) | 2.2 |

#### Sample Findings: Kill Chain Multi-Tactic Escalation

| triage_priority | risk_object | risk_object_type | attribution_type | entity_confidence | asset_category | criticality_tier |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Critical - Active Breach | win-dc-385 | host | host | high | Domain Controller | Tier-0 (Critical) |
| Critical - Active Breach | win-dc-128 | host | host | high | Domain Controller | Tier-0 (Critical) |
| Critical - Active Breach | win-dc-tcontreras-attack-range-492 | host | host | high | Domain Controller | Tier-0 (Critical) |
| Critical - Active Breach | win-dc-638 | host | host | high | Domain Controller | Tier-0 (Critical) |
| Critical - Active Breach | win-host-987 | host | host | high | Standard Workstation | Tier-3 (Standard) |

#### Sample Findings: Lateral Movement Fan-Out

| propagation_status | src_entity | src_entity_type | pivot_role | max_lateral_fanout | secondary_entities | shared_credential_spread |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| CRITICAL LATERAL PROPAGATION (Fan-Out >= 3.0) | fc69e276-e9e8-4af9-9002-1e410d77244e | host | Pivot Entity (Compromised -> Lateral Propagator) | 71.75 | 41 | 54 |
| CRITICAL LATERAL PROPAGATION (Fan-Out >= 3.0) | 75243ab2-44f8-435c-a7a6-b479385df6d4 | host | Pivot Entity (Compromised -> Lateral Propagator) | 57.75 | 33 | 54 |
| CRITICAL LATERAL PROPAGATION (Fan-Out >= 3.0) | user | user | Originating Source Entity | 6.25 | 5 | 54 |
| CRITICAL LATERAL PROPAGATION (Fan-Out >= 3.0) | eks | host | Originating Source Entity | 3.00 | 3 | 54 |
| CRITICAL LATERAL PROPAGATION (Fan-Out >= 3.0) | 8f3b2a91-6e4d-4b7a-9c1e-2d5f8a3b6c47 | host | Originating Source Entity | 3.00 | 2 | 54 |

#### Sample Findings: Early Reconnaissance Cluster

| recon_stage_window | risk_object | risk_object_type | attribution_type | entity_confidence | asset_category | criticality_multiplier |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Stage 1: Pure Reconnaissance Phase | kubernetes-admin | user | user | high | Privileged Admin Account | 1.85 |
| Stage 1: Pure Reconnaissance Phase | kubernetes_rodckeyp20201006215709609400000001 | user | user | high | Domain Controller | 2.2 |
| Stage 1: Pure Reconnaissance Phase | awsserviceroleforamazoneksnodegroup | user | user | high | Cloud Control Plane | 1.65 |
| Stage 1: Pure Reconnaissance Phase | awsserviceroleforautoscaling | user | user | high | Cloud Control Plane | 1.65 |
| Stage 1: Pure Reconnaissance Phase | badguy | user | user | high | Standard Enterprise Asset | 1.0 |
