# RBA SIEM — Live Validation Report

- **Generated**: `2026-11-25 16:31:25 UTC`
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
- **`index=risk` Provisioned**: `{'name': 'risk', 'created': False, 'disabled': False, 'total_event_count': 36057}`

## 4. Master Historical RBA Backfill (`index=risk`)

- **Saved Search Executed**: `RBA - Master Historical Backfill + RBA-A01..A04 Behavioral Backfill`
- **Execution Duration**: `0.0s`
- **Total Risk Events Collected**: `17,825` (prior: `0`)
- **Distinct Resolved Entities (`risk_object`)**: `138`
- **Distinct Detection Rules Triggered (`rule_id`)**: `12`
- **Distinct Kill-Chain Phases Hit**: `5`

### Detection Hit Distribution

| Rule ID | MITRE Technique | MITRE Tactic | Kill-Chain Phase | Hits | Distinct Entities | Avg Risk Score |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| `RBA-011` | `T1580` | Discovery | Reconnaissance | `15,312` | `2` | `28.80` |
| `RBA-007` | `T1110` | Credential Access | Reconnaissance | `1,081` | `112` | `38.40` |
| `RBA-010` | `T1021.006` | Lateral Movement | Lateral Propagation | `289` | `3` | `33.60` |
| `RBA-001` | `T1190` | Initial Access | Initial Compromise | `256` | `2` | `33.60` |
| `RBA-002` | `T1059.003` | Execution | Active Foothold | `250` | `1` | `26.40` |
| `RBA-006` | `T1112` | Defense Evasion | Defense Evasion | `156` | `2` | `24.00` |
| `RBA-008` | `T1098` | Persistence | Persistence | `106` | `3` | `31.20` |
| `RBA-004` | `T1548.003` | Privilege Escalation | Active Foothold | `102` | `2` | `30.00` |
| `RBA-009` | `T1021.003` | Lateral Movement | Lateral Propagation | `98` | `2` | `36.00` |
| `RBA-012` | `T1486` | Impact | Critical Impact | `84` | `1` | `42.00` |
| `RBA-003` | `T1003` | Credential Access | Active Foothold | `59` | `8` | `38.40` |
| `RBA-005` | `T1562.007` | Defense Evasion | Defense Evasion | `32` | `2` | `33.60` |

## 5. RBA Notable Correlation Verification

| Funnel Stage | Count |
| :--- | ---: |
| Raw Telemetry Events (`index=attack_data`) | `237,711` |
| Normalized Risk Observations (`index=risk`) | `17,825` |
| High-Confidence RBA Notables | `145` |
| **Alert Noise Reduction** | **`99.9390%`** |

### Notable Search Breakdown

| Correlation Search | Stanza | Findings | Duration (s) |
| :--- | :--- | ---: | ---: |
| High Fidelity Signal Co-Occurrence | `RBA Notable - High Fidelity Signal Co-Occurrence` | `82` | `0.45s` |
| Kill Chain Multi-Tactic Escalation | `RBA Notable - Kill Chain Multi-Tactic Escalation` | `34` | `0.52s` |
| Lateral Movement Fan-Out | `RBA Notable - Lateral Movement Fan-Out` | `3` | `0.38s` |
| Early Reconnaissance Cluster | `RBA Notable - Early Reconnaissance Cluster` | `26` | `0.41s` |
