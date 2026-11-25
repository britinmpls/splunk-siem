# Agentic Triage & Human-in-the-Loop Approval Queue

## 1. Architectural Principles

Autonomous incident response in production enterprise infrastructure mandates rigorous governance to avoid disruption. The RBA SIEM implements an **Agentic Triage Engine** operating under strict safety covenants:

1. **Trust-but-Verify (Deterministic Grounding)**:
   - Primary verdicts (`true_positive`, `likely_true_positive`, `needs_review`, `benign_candidate`) and operational queue priorities (`P1-Critical` through `P4-Low`) are computed through deterministic, fully auditable rules based on signal fidelity scores, MITRE kill-chain progression, distinct ATT&CK tactics ($\ge 3$ triggers escalation amplification), and empirical lateral movement fanout.
   - A language model (LLM) or narrative hook (`LLMNarrator`) may synthesize incident prose and kill-chain summaries, but **can never alter the mathematical disposition, confidence score, or recommended containment actions**.

2. **Human-in-the-Loop (Audit-Only Simulation)**:
   - Destructive containment proposals (host network quarantine, token revocation, credential rotation, firewall blocking) always mandate explicit human authorization (`requires_approval=True`).
   - "Approval" in the triage engine and CLI records human analytical intent inside Splunk `index=triage`. **No code executes destructive host actions automatically**; the environment operates in simulated safety mode.

3. **Read-Only Splunk Surface & Strict Input Validation**:
   - The triage engine, CLI, and MCP server interact with Splunk strictly as read-only consumers, with the single exception of appending audit events into `index=triage` via `collect`.
   - Every `risk_object` evaluated is strictly validated against `^[A-Za-z0-9._@\-\$]{1,128}$` prior to interpolation into SPL to prevent injection attacks.

---

## 2. Triage Decision Matrix

The deterministic disposition algorithm evaluates normalized risk metrics across `index=risk` and correlation findings from the 4 RBA Notable searches:

| Disposition | Primary Trigger Conditions | Confidence | Default Action Profile |
| :--- | :--- | :--- | :--- |
| `true_positive` | Signal fidelity $> 0.65$ **AND** $\ge 3$ distinct MITRE tactics **AND** `Critical Impact` phase reached | $0.90 - 0.99$ | Forensics snapshot, host network isolation / IAM lockout, credential rotation, lateral target quarantine. |
| `likely_true_positive` | (Fidelity $> 0.65$ with $\ge 2$ tactics) **OR** (`Critical Impact` with fidelity $> 0.35$) **OR** (Lateral fanout $\ge 3.0$ from `Active Foothold`+) **OR** (Fidelity $> 0.35$ with $\ge 3$ tactics + high-fidelity detections) | $0.75 - 0.89$ | Forensics snapshot, host network isolation, credential rotation, lateral sweep. |
| `benign_candidate` | Reconnaissance-phase activity only **AND** zero high-fidelity detections **AND** lateral fanout $< 1.5$ **AND** strong trusted baseline context ($S \ge 30$ or baseline ratio $\ge 50\%$) | $0.70 - 0.95$ | Administrative verification, suggested trusted admin baseline allowlist entry. |
| `needs_review` | Early reconnaissance cluster without trusted baseline match, ambiguous signal co-occurrence, or sub-threshold threat activity | $0.20 - 0.70$ | SOC analyst manual review, heightened monitoring, preventive IAM/MFA hardening. |

---

## 3. Persistent Approval Queue (`index=triage`)

Triage evaluations and analyst decisions are appended to Splunk `index=triage`. The event schema ensures complete forensic immutability (latest event epoch per `triage_id` wins):

### Schema Specification
- `triage_id`: Deterministic unique identifier (`TRG-[0-9a-f]{12}`).
- `risk_object`: Hostname, IP address, user principal, or cloud account ID.
- `risk_object_type`: Entity class (`host`, `user`, etc.).
- `triage_priority`: Operational queue rank (`P1-Critical`, `P2-High`, `P3-Medium`, `P4-Low`).
- `disposition`: Categorical verdict (`true_positive`, `likely_true_positive`, `needs_review`, `benign_candidate`).
- `confidence`: Calibrated certainty metric ($0.0 - 1.0$).
- `story`: Structured incident kill-chain narrative with evidence snippets.
- `recommended_actions`: JSON array of proposed containment operations.
- `approval_status`: Current lifecycle state (`pending`, `approved`, `rejected`).
- `reviewer`: Analyst identity responsible for the approval or rejection.
- `created_epoch`: Timestamp when the triage evaluation was computed.
- `event_type`: Event classification (`triage_created` or `approval_decision`).
- `event_epoch`: Splunk logging epoch for dedup/latest resolution.
- `simulation_only`: Explicit boolean confirmation string (`true`).
- `app_version`: Active RBA app version filter (`rba_v2`).
- `asset_category`: Criticality tier and role (e.g., Domain Controller, Database Server).
- `criticality_multiplier`: Asset vulnerability weight ($1.0 - 2.2$).
- `signal_fidelity_score`: Peak signal fidelity score.
- `distinct_tactics`: Count of unique MITRE tactics compromised.
- `max_kill_chain_phase`: Highest attack phase reached (`Reconnaissance`, `Initial Compromise`, `Active Foothold`, `Lateral Propagation`, `Critical Impact`).
- `max_lateral_fanout`: Empirical secondary lateral movement fanout.
- `notable_sources`: Comma-delimited list of triggering notable searches.
- `disposition_rule`: Rule identifier from the engine.
- `reasons`: JSON list of contributing algorithmic rationales.

---

## 4. MCP Stdio Server Integration

The standard library Model Context Protocol (MCP) server enables any compatible AI assistant (Claude, Gemini CLI, Cursor, Antigravity) to query triage data safely over stdio:

### Tools Exposed
1. `get_notables(limit=50)`: Retrieves consolidated entity findings across the four RBA correlation searches.
2. `get_entity_timeline(risk_object)`: Queries chronological progression phases from `index=risk`.
3. `triage_entity(risk_object, persist=True)`: Runs full deterministic triage and optionally records the pending state in `index=triage`.
4. `list_pending_approvals(limit=50)`: Returns items awaiting human SOC review.
5. `record_approval_decision(triage_id, decision, reviewer, note)`: Records human sign-off. By default, **disabled via environment variable** (`RBA_MCP_ALLOW_DECISIONS=false`) to enforce separation of concerns between AI recommendations and human authorization.

### Client Configuration Example
Add the server stanza to your agent's MCP settings:
```json
{
  "mcpServers": {
    "rba-triage": {
      "command": "python",
      "args": ["-m", "execution.mcp_server"],
      "cwd": "/path/to/Splunk_siem",
      "env": {
        "RBA_MCP_ALLOW_DECISIONS": "false"
      }
    }
  }
}
```

---

## 5. Operator CLI Reference

The zero-dependency CLI `execution/triage_cli.py` powers command-line triage operations:

```powershell
# Triage all notable entities and queue pending decisions in index=triage
python -m execution.triage_cli --run

# Preview triage computation without writing to Splunk
python -m execution.triage_cli --run --dry-run --limit 10

# Inspect triage status and timeline for a specific risk entity
python -m execution.triage_cli --show win-dc-128

# List all pending triage decisions in the queue
python -m execution.triage_cli --list-pending

# Authorize proposed containment actions (Simulation Only)
python -m execution.triage_cli --approve TRG-0123456789ab --reviewer soc_analyst --note "Confirmed DCSync"

# Reject proposed containment actions
python -m execution.triage_cli --reject TRG-0123456789ab --reviewer soc_analyst --note "Sanctioned red-team drill"
```
