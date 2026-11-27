# Homeostatic Baseline & Statistical Behavioral Anomaly Specification
## Pure-SPL Non-Parametric Anomaly Profiling for Enterprise RBA

**App Namespace:** `rba_siem`  
**Behavioral Detection Series:** `RBA-A01` .. `RBA-A09` (`mitre_tactic = "Behavioral Anomaly"`)  
**Persisted Baseline Tables:** `baseline_entity_stats.csv`, `baseline_peer_stats.csv`, `baseline_proc_seen.csv`, `baseline_markov_transitions.csv`, `baseline_cusum_state.csv`, `baseline_graph_ppr.csv`  
**Model Build Search:** `[RBA - Baseline Model Build]` (daily execution, `enableSched = 1`) + `execution/utils/graph_ppr.py`

---

## 1. Technical Rationale: Statistical Baselines Without Splunk MLTK

Predefined signature rules (`RBA-001` through `RBA-012`) identify known attack patterns and high-impact administrative actions. However, internal threat actors, compromised credentials (`T1078`), and novel evasion techniques frequently execute benign binaries or valid operations in abnormal volumes, unusual times, or rare contexts.

Because standard Splunk deployments often operate without the Splunk Machine Learning Toolkit (MLTK), `rba_siem` implements an enterprise-grade non-parametric statistical baseline engine directly in standard Search Processing Language (SPL) using `stats`, `eventstats`, `streamstats`, `appendpipe`, and `outputlookup`.

---

## 2. Non-Parametric Statistical Methodology

### 2.1 Robust Modified Z-Score (Median / MAD)

Parametric metrics based on mean and standard deviation $(\mu, \sigma)$ are heavily distorted by security telemetry spikes: an attack burst inflates $\sigma$, paradoxically lowering the resulting $z$-score and masking the anomaly.

`rba_siem` utilizes the **Median Absolute Deviation (MAD)** robust scale estimator:

$$
\text{Median} = \text{median}(X), \qquad \text{MAD} = \text{median}\big(|x_i - \text{median}(X)|\big)
$$

Under normal distribution equivalents, the robust scale estimate is $\hat{\sigma}_{\text{robust}} = \text{MAD} / 0.6745$. To prevent division by zero in discrete or low-volume environments where over 50% of intervals have identical event counts ($\text{MAD} = 0$), a positive scale floor is applied:

$$
\epsilon_{\text{scale}} = \max\big(1.0, 0.10 \cdot (Q_{75} - Q_{25}), 0.05 \cdot \text{Median}\big)
$$

$$
Z_{\text{robust}}(x) = \frac{0.6745 \cdot (x - m_{\text{eff}})}{\max(\text{MAD}_{\text{eff}}, \epsilon_{\text{scale}})}
$$

### 2.2 Peer-Group Shrinkage (Empirical Bayes)

Entities inherit peer groups $g$ (`asset_category`) from `asset_criticality.csv` (e.g., Domain Controllers, Database Servers, Standard Workstations). For an entity $e$ with $n_e$ historical hourly observations, individual entity statistics are blended with peer-group baselines using credibility shrinkage ($\kappa = 6$ hours):

$$
\alpha_e = \frac{n_e}{n_e + \kappa} \in [0, 1)
$$

$$
m_{\text{eff}} = \alpha_e m_e + (1 - \alpha_e) m_{\text{peer}}, \qquad \text{MAD}_{\text{eff}} = \alpha_e \text{MAD}_e + (1 - \alpha_e) \text{MAD}_{\text{peer}}
$$

- **Cold Start ($n_e = 0$):** $\alpha_e = 0$; the entity is evaluated immediately against its asset category peer group.
- **Mature History ($n_e \gg 6$):** $\alpha_e \to 1$; scoring converges strictly to the entity's individual profile.

### 2.3 Gradual Concept Drift via Exponential Smoothing (EWMA)

Daily baseline updates execute `[RBA - Baseline Model Build]`, blending newly observed metrics with existing lookup values using exponential smoothing ($\lambda = 0.20$):

$$
m_{\text{updated}} = (1 - \lambda) m_{\text{stored}} + \lambda m_{\text{observed}}
$$

Process execution baselines (`baseline_proc_seen.csv`) enforce a 30-day window (`2,592,000` seconds) and require multi-hour execution history (`exec_count >= 2`), preventing malicious one-off operations from poisoning baseline lookups.

---

## 3. Behavioral Detection Specifications

| Rule ID | Technique | Title | Evaluation Logic | Daily Cap | Base Severity / $t_{1/2}$ |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`RBA-A01`** | `T1499` | Entity Event Volume Anomaly | Hourly volume exceeds peer $P_{95}$, $Z_{\text{robust}} \ge 3.5$, volume $\ge 40$. | $\le 2$ / day | $16$ / $12\text{h}$ |
| **`RBA-A02`** | `T1204.002` | Rare Process Execution on Host | Executable image unseen in 30-day host baseline, low fleet frequency, host diversity $\ge 4$. | $\le 3$ / day | $22$ / $24\text{h}$ |
| **`RBA-A03`** | `T1078` | Rare Network Source for User | User authenticating from an unrecorded IP/hostname source with high overall activity. | $\le 2$ / day | $20$ / $18\text{h}$ |
| **`RBA-A04`** | `T1078.004` | Off-Hours User Activity Anomaly | Activity outside established diurnal hours (Dirichlet smoothed probability $< 0.04$). | $\le 2$ / day | $15$ / $12\text{h}$ |
| **`RBA-A05`** | `T1059` | Markov Chain Process & API Transition Surprisal | Dirichlet-smoothed first-order Markov transition probability $\le 0.035$ and Shannon surprisal $\ge 3.35\text{ nats}$ from established origin state ($N \ge 12$). | $\le 2$ / day | $24$ / $24\text{h}$ |
| **`RBA-A06`** | `T1110.003` | CUSUM Sub-Threshold Slow Drift & Smurfing | Stateful Page tabular CUSUM ($k = 0.50$, single-bucket cap $z \le 4.0$) exceeding $h = 4.5$ across $\ge 2$ sustained drift buckets. | $\le 1$ / day | $22$ / $24\text{h}$ |
| **`RBA-A07`** | `T1090` | Personalized PageRank Stepping-Stone Diffusion | Power-iteration Personalized PageRank ($\alpha = 0.75$) diffused risk $\ge 22.0$ with amplification ratio $\ge 1.25$ across $\ge 2$ non-shared neighbors. | $\le 1$ / day | $30$ / $36\text{h}$ |
| **`RBA-A08`** | `T1071.001` | Hawkes Cascade & Beaconing Cadence Anomaly | Periodic callback regularity ($\text{CV}_{\Delta t} \le 0.35$, IQR dispersion $\le 0.40$) or Hawkes self-exciting branching $\hat{\eta} \ge 0.72$ across $\ge 5$ distinct actions. | $\le 2$ / day | $26$ / $24\text{h}$ |
| **`RBA-A09`** | `T1048` | Benford Leading-Digit & Jensen-Shannon Divergence | Newcomb-Benford first-digit $\text{MAD} \ge 0.085$ and symmetric Jensen-Shannon divergence $D_{\text{JS}} \ge 0.22\text{ nats}$ across $N \ge 30$ payload measurements. | $\le 1$ / day | $25$ / $24\text{h}$ |

---

## 4. Cross-Disciplinary Mathematical Foundations (`RBA-A05` .. `RBA-A09`)

### 4.1 First-Order Markov Chain State-Transition Surprisal (`RBA-A05`)
Adapted from payment-card sequence fraud and statistical language modeling, `RBA-A05` models endpoint process lineage ($s_{t-1} = \text{parent} \to s_t = \text{child}$) and sequential cloud API calls ($a_{t-1} \to a_t$ within $600\text{s}$) using Dirichlet smoothing ($\alpha = 0.5$) over active state vocabulary $V$:

$$
P(s_t \mid s_{t-1}) = \frac{c(s_{t-1}, s_t) + 0.5}{c(s_{t-1}) + 0.5 \cdot |V|}, \qquad S(s_{t-1} \to s_t) = \ln\left(\frac{1}{P(s_t \mid s_{t-1})}\right)
$$

### 4.2 Page's Tabular CUSUM Sequential Change-Point Detection (`RBA-A06`)
Adapted from industrial Statistical Process Control (SPC) and Anti-Money Laundering (AML) structuring ("smurfing") detection, `RBA-A06` tracks persistent sub-threshold drift across consecutive 15-minute intervals with slack $k = 0.50$ and per-interval cap $z_{\max} = 4.0$ (guaranteeing single isolated bursts cannot trigger):

$$
z_t = \min\left(4.0,\; \frac{0.6745 \cdot (x_t - m_{\text{peer}})}{\text{MAD}_{\text{eff}}}\right), \qquad C_t = \max\big(0,\; C_{t-1} + \max(0, z_t - 0.50)\big)
$$

### 4.3 Personalized PageRank (PPR) Multi-Hop Risk Diffusion (`RBA-A07`)
Adapted from payment mule-ring graph analytics (`execution/utils/graph_ppr.py`), `RBA-A07` diffuses normalized entity risk seed vector $r_0$ across bidirectional non-shared interaction edges $W$ with damping $\alpha = 0.75$ and dangling-mass conservation $d^{(k)}$:

$$
\pi^{(k+1)} = (1 - \alpha) r_0 + \alpha \big(W^{\top} \pi^{(k)} + d^{(k)} r_0\big)
$$

### 4.4 Point-Process Cadence & Hawkes Self-Exciting Branching (`RBA-A08`)
Adapted from radar periodograms and earthquake seismology (`ETAS` Hawkes processes), `RBA-A08` evaluates inter-arrival intervals $\Delta t_i = t_i - t_{i-1}$ for both machine callback regularity ($\text{CV} = \sigma_{\Delta t} / \mu_{\Delta t} \le 0.35$) and exponential self-excitation ($\beta = 0.25\text{ s}^{-1}$):

$$
\hat{\eta} = \frac{1}{N}\sum_{i=1}^{N} e^{-\beta \Delta t_i}
$$

### 4.5 Newcomb-Benford Law & Jensen-Shannon Divergence (`RBA-A09`)
Adapted from forensic accounting and information theory, `RBA-A09` compares empirical leading-digit frequencies $P = (p_1, \dots, p_9)$ of byte/payload magnitudes against the exact Newcomb-Benford law $B_d = \log_{10}(1 + 1/d)$ using both Nigrini's Mean Absolute Deviation and bounded symmetric Jensen-Shannon divergence ($M = \frac{1}{2}(P + B)$):

$$
\text{MAD}_{\text{Benford}} = \frac{1}{9}\sum_{d=1}^{9} |p_d - B_d|, \qquad D_{\text{JS}}(P \parallel B) = \frac{1}{2}\sum_{d=1}^{9} p_d \ln\left(\frac{p_d}{M_d}\right) + \frac{1}{2}\sum_{d=1}^{9} B_d \ln\left(\frac{B_d}{M_d}\right)
$$
