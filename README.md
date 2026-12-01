# Enterprise Risk-Based Alerting (RBA) SIEM for Splunk (`rba_siem`)

A dataset-agnostic, zero-dependency **Risk-Based Alerting (RBA) SIEM** built for **Splunk Enterprise on Docker**. It replaces noisy single-signature alerting with quantitative signal fidelity scoring, MITRE ATT&CK multi-tactic escalation, non-parametric behavioral anomaly baselines, Detection-as-Code replay benchmarking, human-in-the-loop agentic triage (CLI + MCP server), and 7 dark-mode SOC dashboards.

This application is free for non-commercial use under the PolyForm Noncommercial License 1.0.0 <https://polyformproject.org/licenses/noncommercial/1.0.0>

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Quantitative RBA Scoring Model](#2-quantitative-rba-scoring-model)
3. [Detection & Correlation Catalog](#3-detection--correlation-catalog)
4. [SOC Dashboards (7 Views)](#4-soc-dashboards-7-views)
5. [Quickstart (Docker + CLI)](#5-quickstart-docker--cli)
6. [Deploying to Any Dataset](#6-deploying-to-any-dataset)
7. [Onboarding New Log Sources](#7-onboarding-new-log-sources)
8. [Creating & Testing New Detections](#8-creating--testing-new-detections)
9. [Agentic Incident Triage & MCP Server](#9-agentic-incident-triage--mcp-server)
10. [Repository Layout & Documentation Index](#10-repository-layout--documentation-index)
11. [Testing, Drift Validation & CI](#11-testing-drift-validation--ci)

---

## 1. Architecture Overview

Traditional SIEM rule sets generate severe alert fatigue by paging analysts on isolated low-context signature hits while missing slow, multi-stage intrusions. `rba_siem` decouples **detection** from **alerting**:

- Individual **TTP rules (`RBA-001`–`RBA-017`)** and **behavioral & cross-domain statistical detectors (`RBA-A01`–`RBA-A09`)** never page the SOC directly; they write enriched, entity-normalized risk observations into `index=risk`.
- Scheduled **Notable Correlation Searches** aggregate `index=risk` across MITRE ATT&CK tactics and kill-chain phases, elevating an entity (`risk_object`) only when cumulative, temporally decayed, multi-tactic evidence crosses high-confidence thresholds.
- **Zero external Splunk Add-ons or Python packages required**: runs on vanilla Splunk Enterprise (including Splunk Free License on Docker) and Python 3.10+ standard library.

```mermaid
flowchart LR
    subgraph Sources["Enterprise Telemetry Sources"]
      S1["Windows & Linux Endpoints (Sysmon / EventLog / Auditd)"]
      S2["Azure Entra ID / AWS CloudTrail / M365 / Okta"]
      S3["WAF & Reverse Proxy (AWS / Cloudflare / NGINX)"]
      S4["DNS & Next-Gen Firewall (Zeek / Suricata / PAN / Cisco)"]
    end

    Sources --> Base["rba_telemetry_base (Configurable Source Index)"]
    Base --> Norm["normalize_telemetry & resolve_entity (CIM + Raw)"]
    Norm --> TTP["17 TTP Detections (RBA-001 .. RBA-017)"]
    Norm --> BaseModels["Statistical, Markov, CUSUM, PPR, Hawkes & Benford Rules (RBA-A01 .. RBA-A09)"]
    TTP --> RiskIdx[("index=risk Scored Observations")]
    BaseModels --> RiskIdx
    RiskIdx --> Notables["4 Scheduled Notable Correlation Searches"]
    Notables --> Triage["Agentic Triage Engine (index=triage + MCP Server)"]
    RiskIdx --> UI["7 Dark-Mode SimpleXML SOC Dashboards"]
    Triage --> UI
```

---

## 2. Quantitative RBA Scoring Model

Full mathematical derivations are documented in [`docs/RBA_ARCHITECTURE.md`](docs/RBA_ARCHITECTURE.md) and [`docs/BASELINE_ANOMALY_SPEC.md`](docs/BASELINE_ANOMALY_SPEC.md).

1. **Per-Event Risk Score (`calculate_rba_score`)**
   Combines rule base severity ($V_0$), impact weight ($w_I$), asset criticality multiplier ($M_{\text{asset}} \in [1.0, 2.2]$ from `asset_criticality.csv`), control suppression discount ($\gamma_{\text{ctrl}}$ and trust credit $T$ from `control_suppressions.csv`), and allowlist dampening ($\alpha_{\text{allow}}$) to compute `risk_score` ($R_{\text{event}}$):

$$
R_{\text{event}} = \max\Big(1.0, \text{round}\big((V_0 \cdot M_{\text{asset}} \cdot \gamma_{\text{ctrl}} \cdot (1 + 0.5 w_I) - T) \cdot \alpha_{\text{allow}}, 2\big)\Big)
$$

2. **Signal Fidelity Index ($F \in [-1, +1]$)**
   Separates high-impact adversary actions ($I = V_0 \cdot w_I$) from authorized administrative maintenance ($T$):

$$
F = \frac{1.0 I - 1.2 T}{1.0 + 0.5 P + 1.0 I + 1.2 T}
$$

3. **Exponential Temporal Half-Life Decay & Alert-Storm Deduplication**
   Each rule defines a half-life $t_{1/2}$ (`8h` for reconnaissance up to `72h` for destructive impact). Repeated triggers of the same rule on an entity are compressed logarithmically:

$$
R_{\text{dedup}}(e, r) = \overline{R_{\text{decayed}}(e, r)} \cdot \ln(1 + c_{e,r})
$$

4. **Multi-Tactic Kill-Chain Escalation ($\Phi$)**
   Rewards adversary breadth across distinct MITRE ATT&CK tactics ($N_{\text{tactics}}$) while keeping single-tactic noise bounded:

$$
\Phi(N_{\text{tactics}}) = 1.0 + 0.35 \cdot (N_{\text{tactics}} - 1)
$$

5. **Non-Parametric & Cross-Disciplinary Statistical Detections (`RBA-A01`–`RBA-A09`)**
   Combines Median/MAD robust z-scores ($Z_{\text{robust}} = 0.6745 (x - \text{med}) / \text{MAD}$), Empirical Bayes shrinkage ($\alpha = n / (n + 6)$), first-order Markov transition surprisal, stateful Page CUSUM smurfing drift, Personalized PageRank multi-hop graph diffusion, Hawkes self-exciting cadence profiling, and Newcomb-Benford / Jensen-Shannon divergence.

---

## 3. Detection & Correlation Catalog

### 3.1 Core TTP Detections (`RBA-001` – `RBA-017`)

| Rule ID | Domain | MITRE ID | Detection Title | MITRE Tactic | Kill-Chain Phase | Signal Type | Base Severity | Half-Life |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: |
| `RBA-001` | WAF / Web | `T1190` | Exploit Public-Facing Application | Initial Access | Initial Compromise | Indicator | 28 | 24h |
| `RBA-002` | Windows | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | Execution | Active Foothold | Indicator | 20 | 12h |
| `RBA-003` | Windows | `T1003` | OS Credential Dumping | Credential Access | Active Foothold | High-Impact | 48 | 48h |
| `RBA-004` | Linux | `T1548.003` | Sudo and Sudo Caching Abuse | Privilege Escalation | Active Foothold | High-Impact | 36 | 24h |
| `RBA-005` | Cloud (AWS/Azure) | `T1562.007` | Disable Cloud Security Controls | Defense Evasion | Active Foothold | High-Impact | 42 | 36h |
| `RBA-006` | Windows | `T1112` | Modify Registry | Defense Evasion | Active Foothold | High-Impact | 30 | 24h |
| `RBA-007` | Identity / Linux / Azure | `T1110` / `T1621` | Brute Force & MFA Fatigue | Credential Access | Reconnaissance | Indicator | 22 | 12h |
| `RBA-008` | Windows / Linux / Azure | `T1098` / `T1136` | Account Manipulation | Persistence | Active Foothold | High-Impact | 38 | 48h |
| `RBA-009` | Windows / Network | `T1021.003` | Distributed Component Object Model Lateral Movement | Lateral Movement | Lateral Propagation | Indicator | 34 | 24h |
| `RBA-010` | Windows / Network | `T1021.006` | Windows Remote Management Lateral Movement | Lateral Movement | Lateral Propagation | Indicator | 32 | 24h |
| `RBA-011` | Cloud (AWS/Azure) | `T1580` / `T1526` | Cloud Infrastructure Discovery | Discovery | Reconnaissance | Indicator | 18 | 8h |
| `RBA-012` | Windows | `T1486` / `T1490` | Data Encrypted for Impact | Impact | Critical Impact | High-Impact | 60 | 72h |
| `RBA-013` | Linux | `T1053.003` | Linux Persistence and Reverse Shell Execution | Persistence | Active Foothold | High-Impact | 38 | 36h |
| `RBA-014` | Azure / M365 | `T1528` | Azure Entra ID OAuth Consent and Federation Tampering | Credential Access | Active Foothold | High-Impact | 42 | 36h |
| `RBA-015` | WAF / Web Proxy | `T1190` / `T1595.002` | WAF and Web Gateway Exploit Payload Detection | Initial Access | Initial Compromise | High-Impact | 34 | 24h |
| `RBA-016` | DNS | `T1071.004` / `T1568` | DNS Tunneling Encoded Subdomain and DGA C2 Activity | Command and Control | Active Foothold | Indicator | 30 | 24h |
| `RBA-017` | Firewall / Network | `T1071` / `T1046` | Firewall C2 Port Egress and Unauthorized External Protocol Exposure | Command and Control | Lateral Propagation | Indicator | 28 | 24h |

### 3.2 Behavioral & Cross-Disciplinary Anomaly Detections (`RBA-A01` – `RBA-A09`)

| Rule ID | MITRE ID | Detection Title | Cross-Domain Statistical Method & Rate Cap |
| :--- | :--- | :--- | :--- |
| `RBA-A01` | `T1499` | Entity Event Volume Anomaly | Peer-group + entity Median/MAD robust z-score ($Z_{\text{robust}} \ge 3.5$, $\le 2$/day cap) |
| `RBA-A02` | `T1204.002` | Rare Process Execution on Host | First-seen / rare binary vs. 30-day host repertoire (`baseline_proc_seen.csv`, $\le 3$/day cap) |
| `RBA-A03` | `T1078` | Rare Network Source for User | Unseen source host/IP vs. user baseline (`known_sources`, $\le 2$/day cap) |
| `RBA-A04` | `T1078.004` | Off-Hours User Activity Anomaly | Dirichlet-smoothed time-of-day profile excluding 24x7 service accounts ($\le 2$/day cap) |
| `RBA-A05` | `T1059` | Markov Chain Process and API Transition Surprisal | Payment-fraud / NLP Dirichlet first-order Markov transition surprisal ($S \ge 3.35\text{ nats}$, $\le 2$/day cap) |
| `RBA-A06` | `T1110.003` | CUSUM Sub-Threshold Slow Drift and Smurfing Anomaly | AML smurfing / SPC stateful Page tabular CUSUM ($C_t \ge 4.5$ over $\ge 2$ drift buckets, $\le 1$/day cap) |
| `RBA-A07` | `T1090` | Personalized PageRank Multi-Hop Stepping-Stone Diffusion | Mule-ring graph Personalized PageRank ($\alpha = 0.75$) stepping-stone amplification ($\ge 1.25\times$, $\le 1$/day cap) |
| `RBA-A08` | `T1071.001` | Hawkes Self-Exciting Cascade and Beaconing Cadence Anomaly | Seismology Hawkes branching ($\hat{\eta} \ge 0.72$) & radar inter-arrival $\text{CV} \le 0.35$ ($\le 2$/day cap) |
| `RBA-A09` | `T1048` | Benford Leading-Digit and Jensen-Shannon Divergence Anomaly | Forensic accounting Newcomb-Benford $\text{MAD} \ge 0.085$ & $D_{\text{JS}} \ge 0.22\text{ nats}$ ($\le 1$/day cap) |

### 3.3 Scheduled Notable Correlation Searches (`*/15 * * * *`)

1. **`RBA Notable - High Fidelity Signal Co-Occurrence`** — Alerts when indicator and high-impact detections co-occur on a high/medium-confidence entity with Signal Fidelity $F > 0.35$ exceeding control trust credits.
2. **`RBA Notable - Kill Chain Multi-Tactic Escalation`** — Ranks entities via temporally decayed, deduplicated, multi-tactic escalated risk (`Critical - Active Breach`, `High - Multi-Stage Intrusion`, `Medium - Suspicious Activity`).
3. **`RBA Notable - Lateral Movement Fan-Out`** — Detects lateral propagation (`max_lateral_fanout >= 1.5`) across secondary destination entities while segregating shared administrative credentials (`shared_credential_spread`).
4. **`RBA Notable - Early Reconnaissance Cluster`** — Surfaces clustered `Reconnaissance`-phase signals before progression into `Critical Impact`.

---

## 4. SOC Dashboards (7 Views)

Accessible in Splunk Web at `http://127.0.0.1:8000/en-US/app/rba_siem`:

| View | File | Operational Purpose |
| :--- | :--- | :--- |
| **SOC Command Center** *(default)* | `soc_command_center.xml` | Executive KPIs (raw telemetry, correlated signals, alert compression %, escalated entities, peak lateral fan-out), kill-chain timeline, fidelity vs. impact bubble chart, lateral surveillance table. |
| **Entity Risk Queue** | `entity_risk_queue.xml` | Prioritized SOC queue by triage tier with interactive drilldown into incident response prescriptions and raw evidence logs. |
| **Risk Event Timeline** | `risk_event_timeline.xml` | Entity selector showing asset criticality profile, tactic swimlane chart, gross vs. decayed risk curves, and chronological telemetry table. |
| **Agentic Triage Queue** | `triage_queue.xml` | Human-in-the-loop review queue over `index=triage` (`app_version="rba_v2"`) displaying dispositions, confidence, narratives, and proposed containment plans. |
| **MITRE Kill-Chain Matrix** | `mitre_killchain_matrix.xml` | MITRE Tactic $\times$ Kill-Chain Phase risk heatmap, rule hit distribution (`RBA-001`..`RBA-A04`), and log source dataset coverage table. |
| **Detection Quality Benchmark** | `detection_quality.xml` | Live Precision, Recall, and Macro F1 evaluation against `rule_ground_truth_lookup` plus cross-dataset tuning candidates. |
| **Platform Health & Pipeline Status** | `platform_health.xml` | Ingestion-to-scoring delta lag (`pipeline_health_lookup`), hourly scoring throughput, scheduled search status, and notable audit history (`notable_history_lookup`). |

---

## 5. Quickstart (Docker + CLI)

### Prerequisites
- **Docker** (with Splunk Enterprise container or `docker compose`)
- **Python 3.10+** (standard library only — zero `pip install` needed)

### Step 1: Configure `.env`
```powershell
Copy-Item .env.example .env
# Edit .env and set SPLUNK_PASSWORD=<your_splunk_admin_password>
```

### Step 2: Start Splunk (if not already running)
```powershell
docker compose up -d
```

### Step 3: Deploy App, Backfill Historical Telemetry & Verify
```powershell
# Full deployment + historical backfill + notable correlation verification:
python -m execution.deploy_and_backfill --deploy --backfill --verify

# Single-command full integration (deploy + TTP & anomaly backfill + baselines + triage + replay eval + 55-panel dashboard check):
python -m execution.integrate_phase2
```

> **Splunk Free License Compatibility**: If your Docker Splunk instance runs under the Free License (which rejects external bridge-NAT REST logins with `HTTP 401 Remote login disabled`), `SplunkClient` automatically falls back to an authenticated container-internal loopback relay (`127.0.0.1:8089`) with zero manual configuration.

---

## 6. Deploying to Any Dataset

`rba_siem` contains **zero hardcoded references** to `index=attack_data` inside its detections, notables, or dashboards. Every search routes through the central macro `` `rba_telemetry_base` ``.

### Option A: Deploy Directly Against Your Production Index(es) via CLI
```powershell
# Single index:
python -m execution.deploy_and_backfill --source-index security_logs --deploy --backfill --verify

# Multi-index SPL expression:
python -m execution.deploy_and_backfill --source-index "index=windows OR index=cloudtrail OR index=linux" --deploy --backfill --verify
```

### Option B: Build a Customized `.spl` Tarball for Air-Gapped / Enterprise Deployment
```powershell
python -m execution.package_app --source-index "index=endpoint OR index=iam" --output dist/rba_siem.spl
```
This embeds `rba_siem/local/macros.conf` inside `dist/rba_siem.spl` overriding `[rba_telemetry_base]`.

### Option C: Environment Variable (`SPLUNK_SOURCE_INDEX`)
Set `SPLUNK_SOURCE_INDEX=your_index` in `.env` prior to running `execution.deploy_and_backfill`.

---

## 7. Onboarding New Log Sources

`normalize_telemetry` automatically extracts **Splunk Common Information Model (CIM)** fields first (`user`, `dest`, `src`, `process_name`, `process`, `parent_process`, `registry_path`, `file_path`, `signature`, `action`) and falls back to built-in Sysmon XML, Windows EventLog, CloudTrail/Azure JSON, and firewall extractors.

To onboard a custom or proprietary log source in 3 steps (detailed in [`docs/ONBOARDING_AND_DETECTION_GUIDE.md`](docs/ONBOARDING_AND_DETECTION_GUIDE.md)):

1. **Map Custom Fields in `splunk_app/rba_siem/default/props.conf` (or `local/props.conf`)**:
   Alias vendor fields to either CIM fields or `norm_*` canonical fields (`norm_image`, `norm_cmd`, `norm_parent`, `norm_dest`, `norm_src`, `norm_user`, `norm_event_id`, `norm_event_name`, `norm_target_obj`, `norm_granted_access`, `norm_action`):
   ```ini
   [crowdstrike:events:process]
   FIELDALIAS-rba_image = ImageFileName AS norm_image
   FIELDALIAS-rba_cmd = CommandLine AS norm_cmd
   FIELDALIAS-rba_parent = ParentBaseFileName AS norm_parent
   FIELDALIAS-rba_dest = ComputerName AS dest
   FIELDALIAS-rba_user = UserName AS user
   ```

2. **Register Sourcetype in `splunk_app/rba_siem/lookups/log_source_mappings.csv`**:
   Set `entity_field_preference` (`host` for endpoint/network logs, `user` for identity/SSO/cloud logs):
   ```csv
   crowdstrike:events:*,CrowdStrike Falcon EDR,host,Endpoint,true,EDR process telemetry
   ```

3. **Tune Asset Criticality & Control Suppressions (Optional)**:
   - Add crown-jewel naming patterns (`*dc*`, `*prod-db*`, `*tier0*`) to `splunk_app/rba_siem/lookups/asset_criticality.csv`.
   - Add approved administrative binaries/scanners to `splunk_app/rba_siem/lookups/control_suppressions.csv` and `entity_allowlist.csv`.

---

## 8. Creating & Testing New Detections

All detections follow a strict **Detection-as-Code** workflow validated against configuration drift:

1. **Scaffold the Detection Manifest**:
   ```powershell
   python -m execution.detections --scaffold RBA-018 --title "Suspicious PowerShell Download Cradle" --mitre T1059.001 --tactic "Execution"
   ```
   Generates `detections/RBA-018.yml` and updates `splunk_app/rba_siem/lookups/rule_ground_truth.csv`.

2. **Add the Predicate Macro & Saved Search**:
   - Define `[cond_rba_013]` in `splunk_app/rba_siem/default/macros.conf` (and append `if(`cond_rba_013`, "RBA-018", null())` to `[evaluate_all_rba_detections]` and `[evaluate_incremental_rba_detections]`).
   - Add `[RBA - RBA-018 Suspicious PowerShell Download Cradle]` to `splunk_app/rba_siem/default/savedsearches.conf`.
   - Add the severity row for `RBA-018` to `splunk_app/rba_siem/lookups/detection_severity.csv`.

3. **Validate Zero Drift & Package**:
   ```powershell
   python -m execution.detections --check
   python -m execution.package_app --validate-only
   ```

4. **Benchmark Precision, Recall & F1 (Live Replay)**:
   ```powershell
   python -m execution.replay_eval
   ```

---

## 9. Agentic Incident Triage & MCP Server

The deterministic triage engine (`execution/triage/`) evaluates correlated notables, reconstructs chronological kill-chain timelines, assigns auditable dispositions (`true_positive`, `likely_true_positive`, `needs_review`, `benign_candidate`), and queues human-approval containment plans in `index=triage` (**simulation-only** — zero automated host changes).

```powershell
# Triage all active notables and queue pending records in index=triage:
python -m execution.triage_cli --run

# Inspect an entity's chronological timeline and disposition:
python -m execution.triage_cli --show win-dc-128

# List pending analyst approvals:
python -m execution.triage_cli --list-pending

# Approve or reject a triage case (records analyst intent in index=triage):
python -m execution.triage_cli --approve TRG-0123456789ab --reviewer soc_lead --note "Confirmed credential access"
```

### Model Context Protocol (MCP) Stdio Server
Connect AI assistants safely using [`docs/mcp_config_example.json`](docs/mcp_config_example.json) (`python -m execution.mcp_server`). Exposes read-only tools `get_notables`, `get_entity_timeline`, `triage_entity`, `list_pending_approvals`, and env-gated `record_approval_decision` (`RBA_MCP_ALLOW_DECISIONS=true`). See [`docs/AGENTIC_TRIAGE.md`](docs/AGENTIC_TRIAGE.md).

---

## 10. Repository Layout & Documentation Index

```text
Splunk_siem/
├── docker-compose.yml                      # Local Splunk Enterprise stack
├── .env.example                            # Connection & SPLUNK_SOURCE_INDEX template
├── detections/                             # 26 Detection-as-Code YAML manifests (RBA-001..017, RBA-A01..A09)
├── docs/
│   ├── RBA_ARCHITECTURE.md                 # Signal Fidelity, Multi-Tactic Escalation & Decay math spec
│   ├── BASELINE_ANOMALY_SPEC.md            # Median/MAD, Markov, CUSUM, PPR, Hawkes & Benford spec
│   ├── ONBOARDING_AND_DETECTION_GUIDE.md   # Log source onboarding, rule authoring & SOC runbook
│   ├── AGENTIC_TRIAGE.md                   # Deterministic triage engine, index=triage schema & MCP spec
│   ├── mcp_config_example.json             # Sample MCP client configuration
│   ├── LIVE_VALIDATION_REPORT.md           # Sanitized live Splunk deployment & notable audit report
│   └── DETECTION_QUALITY_REPORT.md         # Per-rule Precision, Recall & F1 replay report
├── splunk_app/rba_siem/                    # Self-contained Splunk App (packaged to dist/rba_siem.spl)
│   ├── default/                            # app, indexes, transforms, props, macros, savedsearches & 7 XML views
│   ├── lookups/                            # 15 static & dynamic CSV lookup tables
│   └── metadata/default.meta               # System export permissions
├── execution/                              # Typed Python 3.10+ stdlib CLI & orchestration SDK
│   ├── package_app.py                      # Static validator & deterministic .spl builder
│   ├── deploy_and_backfill.py              # Deployment, backfill & notable verification CLI
│   ├── integrate_phase2.py                 # End-to-end live integration & verification runner
│   ├── detections.py                       # YAML parser, --scaffold generator & --check drift validator
│   ├── replay_eval.py                      # Benchmark Precision/Recall/F1 evaluation harness
│   ├── validate_dashboards.py              # Live SimpleXML panel query validator
│   ├── diag_search.py                      # Ad-hoc oneshot SPL diagnostic helper
│   ├── triage_cli.py                       # Analyst triage & approval CLI
│   ├── mcp_server.py                       # JSON-RPC 2.0 MCP stdio server
│   ├── triage/                             # engine.py & store.py
│   └── utils/                              # quota_guard.py, env_loader.py, splunk_client.py, graph_ppr.py
└── tests/                                  # 75 offline unit, schema, security & terminology tests
```

---

## 11. Testing, Drift Validation & CI

Run all offline unit tests, schema checks, Detection-as-Code drift checks, and repository-wide terminology enforcement (`.github/workflows/ci.yml`):

```powershell
python -m unittest discover -s tests -v
python -m execution.detections --check
python -m execution.package_app --validate-only
```
