# Homeostatic Baseline & Statistical Behavioral Anomaly Specification
## Pure-SPL Non-Parametric Anomaly Profiling for Enterprise RBA

**App Namespace:** `rba_siem`  
**Behavioral Detection Series:** `RBA-A01` .. `RBA-A04` (`mitre_tactic = "Behavioral Anomaly"`, `kill_chain_phase = "Reconnaissance"`, `signal_type = "Indicator"`)  
**Persisted Baseline Tables:** `baseline_entity_stats.csv`, `baseline_peer_stats.csv`, `baseline_proc_seen.csv`  
**Model Build Search:** `[RBA - Baseline Model Build]` (daily execution, `enableSched = 1`)

---

## 1. Technical Rationale: Statistical Baselines Without Splunk MLTK

Predefined signature rules (`RBA-001` through `RBA-012`) identify known attack patterns and high-impact administrative actions. However, internal threat actors, compromised credentials (`T1078`), and novel evasion techniques frequently execute benign binaries or valid operations in abnormal volumes, unusual times, or rare contexts.

Because standard Splunk deployments often operate without the Splunk Machine Learning Toolkit (MLTK), `rba_siem` implements an enterprise-grade non-parametric statistical baseline engine directly in standard Search Processing Language (SPL) using `stats`, `eventstats`, `streamstats`, `appendpipe`, and `outputlookup`.

---

## 2. Non-Parametric Statistical Methodology

### 2.1 Robust Modified Z-Score (Median / MAD)

Parametric metrics based on mean and standard deviation $(\mu, \sigma)$ are heavily distorted by security telemetry spikes: an attack burst inflates $\sigma$, paradoxically lowering the resulting $z$-score and masking the anomaly.

`rba_siem` utilizes the **Median Absolute Deviation (MAD)** robust scale estimator:

$$\text{Median} = \operatorname{median}(X), \qquad \operatorname{MAD} = \operatorname{median}\!\left(|x_i - \operatorname{median}(X)|\right)$$

Under normal distribution equivalents, the robust scale estimate is $\hat{\sigma}_{\text{robust}} = \operatorname{MAD} / 0.6745$. To prevent division by zero in discrete or low-volume environments where over 50% of intervals have identical event counts ($\text{MAD} = 0$), a positive scale floor is applied:

$$\epsilon_{\text{scale}} = \max\!\left(1.0,\; 0.10 \cdot (Q_{75} - Q_{25}),\; 0.05 \cdot \text{Median}\right)$$

$$Z_{\text{robust}}(x) = \frac{0.6745 \cdot (x - m_{\text{eff}})}{\max\!\left(\operatorname{MAD}_{\text{eff}},\; \epsilon_{\text{scale}}\right)}$$

### 2.2 Peer-Group Shrinkage (Empirical Bayes)

Entities inherit peer groups $g = \text{asset\_category}$ from `asset_criticality.csv` (e.g., Domain Controllers, Database Servers, Standard Workstations). For an entity $e$ with $n_e$ historical hourly observations, individual entity statistics are blended with peer-group baselines using credibility shrinkage ($\kappa = 6$ hours):

$$\alpha_e = \frac{n_e}{n_e + \kappa} \in [0, 1)$$

$$m_{\text{eff}} = \alpha_e m_e + (1 - \alpha_e) m_{\text{peer}}, \qquad \operatorname{MAD}_{\text{eff}} = \alpha_e \operatorname{MAD}_e + (1 - \alpha_e) \operatorname{MAD}_{\text{peer}}$$

- **Cold Start ($n_e = 0$):** $\alpha_e = 0$; the entity is evaluated immediately against its asset category peer group.
- **Mature History ($n_e \gg 6$):** $\alpha_e \to 1$; scoring converges strictly to the entity's individual profile.

### 2.3 Gradual Concept Drift via Exponential Smoothing (EWMA)

Daily baseline updates execute `[RBA - Baseline Model Build]`, blending newly observed metrics with existing lookup values using exponential smoothing ($\lambda = 0.20$):

$$m_{\text{updated}} = (1 - \lambda)\, m_{\text{stored}} + \lambda\, m_{\text{observed}}$$

Process execution baselines (`baseline_proc_seen.csv`) enforce a 30-day window (`2,592,000` seconds) and require multi-hour execution history (`exec_count >= 2`), preventing malicious one-off operations from poisoning baseline lookups.

---

## 3. Behavioral Detection Specifications

| Rule ID | Technique | Title | Evaluation Logic | Daily Cap | Base Severity / $t_{1/2}$ |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`RBA-A01`** | `T1499` | Entity Event Volume Anomaly | Hourly volume exceeds peer $P_{95}$, $Z_{\text{robust}} \ge 3.5$, volume $\ge 40$. | $\le 2$ / day | $16$ / $12\text{h}$ |
| **`RBA-A02`** | `T1204.002` | Rare Process Execution on Host | Executable image unseen in 30-day host baseline, low fleet frequency, host diversity $\ge 4$. | $\le 3$ / day | $22$ / $24\text{h}$ |
| **`RBA-A03`** | `T1078` | Rare Network Source for User | User authenticating from an unrecorded IP/hostname source with high overall activity. | $\le 2$ / day | $20$ / $18\text{h}$ |
| **`RBA-A04`** | `T1078.004` | Off-Hours User Activity Anomaly | Activity outside established diurnal hours (Dirichlet smoothed probability $< 0.04$). | $\le 2$ / day | $15$ / $12\text{h}$ |
