# Risk-Based Alerting (RBA) SIEM Architecture Specification
## Quantitative Multi-Tactic Risk Attribution, Signal Fidelity & Kill-Chain Correlation

**App Namespace:** `rba_siem`  
**Universal Source Telemetry Macro:** `` `rba_telemetry_base` `` (default: `index=attack_data`, configurable to any index or event stream)  
**Normalized Observation Index:** `index=risk`

---

## 1. Executive Summary: The Modern RBA Paradigm

Traditional SIEM architectures rely on static, binary alert thresholds. When applied to modern enterprise environments featuring Living-off-the-Land Binaries (LOLBins), hybrid cloud orchestration, and credential attacks, static rules fail across two primary dimensions:
1. **Alert Fatigue (False Positives):** High-volume administrative operations repeatedly trigger atomic rules, inundating Security Operations Center (SOC) analysts with noisy notifications.
2. **Stealth Evasion (False Negatives):** Sophisticated adversaries fragment attacks into subtle, low-frequency actions across multiple phases of the MITRE ATT&CK matrix. Each isolated event sits beneath atomic thresholds, remaining entirely undetected.

**Risk-Based Alerting (RBA)** fundamentally alters this dynamic. Instead of directly alerting analysts on single events, individual detections score and log normalized observations to an intermediate telemetry store (`index=risk`). High-fidelity notable incidents are generated only when risk accumulates contextually across:
- **Signal Fidelity Verification ($F$):** Co-occurrence of suspicious execution indicators with high-impact system tampering, balanced against authorized administrative controls.
- **Multi-Tactic Kill-Chain Correlation:** Exponential risk amplification when an asset or account exhibits activity across multiple distinct MITRE ATT&CK tactical categories.
- **Lateral Movement Fan-Out:** Graph-based propagation metrics tracking source-to-target entity spread.
- **Logarithmic Deduplication:** Nonlinear score dampening that prevents repetitive scanner noise from triggering alert storms.
- **Continuous Half-Life Decay:** Continuous temporal decay that clears historic risk without manual database purges.

```mermaid
flowchart LR
    A["Enterprise Telemetry<br/>`rba_telemetry_base`"] --> B["CIM & Universal Normalization<br/>`normalize_telemetry`"]
    B --> C["Entity & Asset Context<br/>`resolve_entity`"]
    C --> D["Risk Scoring Engine<br/>RBA-001..012, RBA-A01..A04"]
    D --> E["Risk Observation Store<br/>index=risk"]
    E --> F1["Notable 1: High-Fidelity Compromise<br/>Signal Fidelity Score F > 0.35"]
    E --> F2["Notable 2: Multi-Tactic Escalation<br/>Kill-Chain Breadth + Temporal Decay"]
    E --> F3["Notable 3: Lateral Movement Fan-Out<br/>Outbound Target Expansion"]
    E --> F4["Notable 4: Early-Stage Reconnaissance<br/>Pre-Exploitation Probing Cluster"]
```

---

## 2. Pillar I: Signal Fidelity & Risk Attribution Engine

### 2.1 Signal Categorization and Control Credits

Security events logged by detection rules are decomposed into three operational telemetry classes:

| Class | Definition | Enterprise Examples in `rba_siem` | Lookup Configuration |
| :--- | :--- | :--- | :--- |
| **Indicators ($I$)** | Contextual anomalies that suggest potential attack activity but frequently occur in benign administrative workflows. | Web application exploit attempts (`RBA-001`), command interpreter invocation (`RBA-002`), authentication brute-force (`RBA-007`), cloud discovery (`RBA-011`), remote RPC/WinRM execution (`RBA-009`, `RBA-010`). | `signal_type="Indicator"`, moderate `impact_weight` ($0.15\text{–}0.50$). |
| **High-Impact Actions ($H$)** | Severe operational disruptions or high-privilege manipulations that directly compromise system integrity. | LSASS memory access (`RBA-003`), shadow copy deletion (`RBA-012`, `T1490`), cloud firewall/audit tampering (`RBA-005`), unauthorized registry modifications (`RBA-006`), privileged account creation (`RBA-008`). | `signal_type="High-Impact"`, high `impact_weight` ($0.65\text{–}1.00$). |
| **Control Credits ($T$)** | Verified administrative baselines, signed software management tools, and authorized maintenance routines. | Microsoft Defender servicing (`MsMpEng.exe`), Windows Update (`wuauclt.exe`, `TrustedInstaller.exe`), enterprise deployment agents (`ccmexec.exe`, `splunkd.exe`), cloud internal maintenance (`aws-internal*`). | `control_suppressions.csv`: `trust_credit_score` ($30\text{–}45$), `suppression_multiplier` ($0.25\text{–}0.40$). |

### 2.2 Mathematical Definition of the Signal-to-Noise Fidelity Index ($F$)

For an observation window or individual event with baseline severity $V_0 = \text{base\_severity}$, impact factor $w_{\text{impact}} = \text{impact\_weight} \in [0, 1]$, and trust credit score $T = \text{trust\_credit\_score} \ge 0$, we calculate the components:

$$H_e = V_0 \cdot w_{\text{impact}}, \qquad I_e = \begin{cases} V_0 & \text{if } \text{signal\_type} = \text{Indicator} \\ V_0 \cdot (1 - w_{\text{impact}}) & \text{if } \text{signal\_type} = \text{High-Impact} \end{cases}$$

The **Signal Fidelity Score** $F$ evaluates the net confidence that an event represents genuine adversarial action rather than authorized administrative churn:

$$F = \frac{w_H \cdot H_e - w_T \cdot T}{1 + w_I \cdot I_e + w_H \cdot H_e + w_T \cdot T}$$

with standard weighting coefficients $w_I = 0.50$, $w_H = 1.00$, and $w_T = 1.20$.

#### Mathematical Characteristics of $F$:
1. **Bounded Domain:** $F \in (-1.0, +1.0)$ with no division-by-zero singularities.
2. **Sub-Threshold Isolation:** Standalone indicators (such as isolated administrative command shell execution `RBA-002`) yield $F \approx 0.31 \le 0.35$, preventing high-priority paging in the absence of corroborating high-impact activity.
3. **High-Confidence Correlation:** An indicator followed by high-impact activity (such as shell execution leading to LSASS memory access `RBA-003`) achieves $F \ge 0.75 > 0.35$, immediately activating `[RBA Notable - Correlated High-Fidelity Compromise]`.
4. **Authorized Suppression:** Routine administrative servicing (e.g., `TrustedInstaller.exe` modifying registry keys) achieves $F < 0$, suppressing alert generation during scheduled maintenance.

### 2.3 Composite Event Risk Calculation

Each matched event is scored and recorded to `index=risk` using:

$$R_e = \max\!\left(1.00,\; \text{round}\!\left(V_0 \cdot M_{\text{asset}} \cdot \gamma_{\text{suppress}} \cdot \left(1 + 0.5 \cdot w_{\text{impact}}\right) - T,\; 2\right)\right)$$

where $M_{\text{asset}} \in [1.0, 2.2]$ reflects asset criticality from `asset_criticality.csv` and $\gamma_{\text{suppress}} \in [0.25, 1.0]$ reflects control suppression from `control_suppressions.csv`.

---

## 3. Pillar II: Multi-Tactic Kill-Chain Correlation & Half-Life Decay

### 3.1 Five-Phase Cyber Kill-Chain Progression

Events are mapped into standard tactical kill-chain phases:
1. **Reconnaissance:** Initial discovery, credential stuffing, and external scanning (`RBA-001`, `RBA-007`, `RBA-011`).
2. **Initial Compromise:** External service exploitation and preliminary entry.
3. **Active Foothold:** Local command execution, privilege escalation, defense tampering, and persistence (`RBA-002`, `RBA-003`, `RBA-004`, `RBA-005`, `RBA-006`, `RBA-008`).
4. **Lateral Propagation:** Internal remote management and lateral movement between assets (`RBA-009`, `RBA-010`).
5. **Critical Impact:** Ransomware encryption, backup destruction, and severe denial of service (`RBA-012`, `T1490`).

### 3.2 Continuous Half-Life Risk Decay

To avoid arbitrary sliding time windows, historic risk observations decay exponentially based on the detection rule's configured half-life $t_{1/2}$:

$$R_e(t_{\text{ref}}) = R_e \cdot 2^{-\frac{\Delta t}{3600 \cdot t_{1/2}}}, \qquad \Delta t = \max(0,\; t_{\text{ref}} - t_e)$$

- In streaming live deployments, $t_{\text{ref}} = \text{now}()$.
- In historical replay or dataset evaluation, $t_{\text{ref}} = \max(\text{\_time})$ across the evaluation cohort, providing time-shift invariance.

### 3.3 Logarithmic Alert-Storm Deduplication

Repetitive occurrences of the same detection rule on an entity undergo logarithmic dampening to prevent alert storms from overwhelming the SOC:

$$R_{\text{dampened}}(p, r) = \bar{R}_{\text{decayed}}(p, r) \cdot \ln(1 + c_{p, r})$$

where $c_{p, r}$ is the event count for rule $r$ on entity $p$. A rule firing 100 times has its linear impact compressed by over 95%, ensuring that noisy repetitive tasks do not drown out multi-stage intrusion signals.

### 3.4 Multi-Tactic Breadth Escalation

Adversaries crossing multiple MITRE ATT&CK tactics exhibit a significantly higher probability of active compromise. For an entity affecting $N_{\text{tactics}}$ distinct MITRE tactics, the total risk is scaled by the **Multi-Tactic Escalation Multiplier**:

$$\Phi(N_{\text{tactics}}) = 1 + 0.35 \cdot \max(0, N_{\text{tactics}} - 1)$$

$$\text{Total Score} = \Phi(N_{\text{tactics}}) \cdot \sum_{r} R_{\text{dampened}}(p, r)$$

- Single Tactic ($N=1$): $\Phi = 1.0\times$ (pure volume is restrained by logarithmic dampening).
- Three Tactics ($N=3$, e.g., Execution $\to$ Credential Access $\to$ Lateral Movement): $\Phi = 1.70\times$.
- Five Tactics ($N=5$): $\Phi = 2.40\times$.

---

## 4. Pillar III: Lateral Movement Fan-Out & Propagation Detection

When an entity $u = \text{src\_entity}$ moves laterally or propagates commands across distinct destination targets $v = \text{risk\_object}$, the **Lateral Movement Fan-Out Score** tracks secondary expansion:

$$\text{FanOut}(u) = \left|\left\{ v \in \mathcal{V} \setminus \{u\} \;\middle|\; (u \to v) \in \mathcal{E}_{\text{lateral}} \right\}\right|$$

- **$\text{FanOut} < 1.0$:** Isolated single-host activity.
- **$1.0 \le \text{FanOut} < 2.0$:** Localized multi-system administration.
- **$\text{FanOut} \ge 2.0$:** Critical lateral propagation, activating `[RBA Notable - Lateral Movement Fan-Out]`.

---

## 5. Architectural Summary Table

| Operational Function | Configuration / Lookup | Purpose |
| :--- | :--- | :--- |
| **Detection Severity** | `lookups/detection_severity.csv` | Defines $V_0$, $w_{\text{impact}}$, $t_{1/2}$, `mitre_tactic`, `kill_chain_phase`, and `signal_type` across `RBA-001`–`RBA-012` and `RBA-A01`–`RBA-A04`. |
| **Asset Criticality** | `lookups/asset_criticality.csv` | Ordered wildcard matching assigning `criticality_multiplier` ($1.0\text{–}2.2$) based on asset role. |
| **Control Suppressions** | `lookups/control_suppressions.csv` | Approved administrative tooling discounts and trust credits. |
| **Log Source Mapping** | `lookups/log_source_mappings.csv` | Sourcetype matching for vendor normalization and field prioritization. |
| **Entity Allowlist** | `lookups/entity_allowlist.csv` | Filtering loopback noise and segregating shared administrative credentials. |
