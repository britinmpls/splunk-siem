# Enterprise Onboarding & Detection Engineering Guide
## Comprehensive Administration, Data Onboarding, and Rule Authoring for `rba_siem`

---

## 1. Deploying to Any Enterprise Dataset

The `rba_siem` application is fully decoupled from specific lab or test indices. It executes across any enterprise log stream through centralized abstraction macros and CIM-aligned field normalization.

### 1.1 Configuring the Telemetry Source Macro

All raw log access is routed through the central macro `` `rba_telemetry_base` ``. By default, it targets `index=attack_data`. To point `rba_siem` to your enterprise production data, override the macro definition in `splunk_app/rba_siem/local/macros.conf`:

```ini
# splunk_app/rba_siem/local/macros.conf
[rba_telemetry_base]
definition = index=windows OR index=security OR index=cloud OR index=network
iseval = 0
```

Alternatively, supply the source index during deployment using the CLI tools:
```powershell
python -m execution.deploy_and_backfill --source-index "index=main OR index=security" --deploy --backfill
```

---

## 2. Onboarding New Log Sources

The normalization engine `` `normalize_telemetry` `` supports both Splunk Common Information Model (CIM) compliant fields and native raw log formats.

### 2.1 Standard Field Normalization Flow

When onboarding a new data source, map incoming fields to standard normalized aliases:

| Normalized Field | Description | CIM Field Equivalent | Example Raw Log Field |
| :--- | :--- | :--- | :--- |
| `norm_image` | Executable process path | `process_name`, `process_path` | `Image`, `NewProcessName` |
| `norm_cmd` | Command line arguments | `process_exec`, `process` | `CommandLine`, `ProcessCommandLine` |
| `norm_parent` | Parent process path | `parent_process_name` | `ParentImage`, `ParentProcessName` |
| `norm_dest` | Destination hostname or asset | `dest`, `dvc` | `Computer`, `DestinationHostname` |
| `norm_src` | Source IP or hostname | `src`, `src_ip` | `SourceIp`, `IpAddress`, `WorkstationName` |
| `norm_user` | User identity or account | `user`, `user_id` | `TargetUserName`, `Account_Name`, `userName` |
| `norm_event_id` | Event identifier code | `event_id`, `signature_id` | `EventCode`, `EventID` |
| `norm_target_obj`| Modified registry key or file | `object`, `file_name` | `TargetObject`, `TargetFilename` |

### 2.2 Updating Log Source Mappings

Register the new sourcetype in `splunk_app/rba_siem/lookups/log_source_mappings.csv` to configure field preferences:

```csv
sourcetype_pattern,vendor_product,entity_field_preference,event_category,enabled,notes
pan:traffic,Palo Alto Networks Firewall,host,Network,true,Perimeter network traffic logs
crowdstrike:process,CrowdStrike Falcon EDR,host,Endpoint,true,Endpoint process execution events
```

### 2.3 Configuring Asset Criticality and Control Suppressions

1. **Asset Criticality:** Update `asset_criticality.csv` to map naming patterns to criticality multipliers:
   ```csv
   *db-cluster*,host,Tier-1 (High),Database Server,1.8
   *jumpbox*,host,Tier-1 (High),Enterprise Server,1.5
   ```
2. **Control Suppressions:** If administrative maintenance tools generate expected indicators, add them to `control_suppressions.csv`:
   ```csv
   *\AnsibleService.exe,Enterprise Configuration Automation,35,0.30
   ```

---

## 3. Creating and Testing New Detections

### 3.1 Scaffolding a New Detection

Use the built-in detection CLI to generate a new rule specification:

```powershell
python -m execution.detections --scaffold RBA-013 --title "Suspicious PowerShell Download Cradle" --mitre T1059.001 --tactic "Execution"
```

This creates `detections/RBA-013.yml` with pre-populated schema attributes.

### 3.2 Defining the Predicate Macro

Add the detection condition in `splunk_app/rba_siem/default/macros.conf`:

```ini
[cond_rba_013]
definition = (in(norm_event_id, "1", "4688") AND match(_img, "/powershell\.exe$") AND match(_cmd, "(downloadstring|frombase64string|invoke-webrequest)"))
iseval = 0
description = RBA-013 T1059.001 PowerShell Web Download Cradle execution predicate.
```

### 3.3 Registering the Severity Profile

Add the rule row to `splunk_app/rba_siem/lookups/detection_severity.csv`:
```csv
RBA-013,T1059.001,PowerShell Web Download Cradle,Execution,Active Foothold,Indicator,24,0.30,12,PowerShell cradle downloading remote scripts
```

### 3.4 Validating Zero Configuration Drift

Execute the automated drift and validation check:
```powershell
python -m execution.detections --check
python -m execution.package_app --validate-only
```

---

## 4. Operating the Platform

### 4.1 Continuous Scheduling Architecture

In a production environment, `rba_siem` operates autonomously across three automated schedules:
1. **Incremental Scoring (`[RBA - Incremental Risk Scoring]`):** Runs every 10 minutes over the trailing 20 minutes (`_index_earliest=-20m@m`), deduplicating events and recording risk observations to `index=risk`.
2. **Notable Correlation Searches:** The four core notable incident rules run every 15 minutes, generating incidents when entities exceed risk thresholds.
3. **Daily Baseline Refresh (`[RBA - Baseline Model Build]`):** Runs nightly to update non-parametric entity, peer, and executable baselines.

### 4.2 Automated Triage and Incident Review

Security analysts can review and act on generated notable incidents using the triage CLI:

```powershell
# Run automated triage assessment across all current notables:
python -m execution.triage_cli --run

# Inspect a specific entity's risk timeline and evidence:
python -m execution.triage_cli --show win-srv-01

# Record an approval decision for recommended containment actions:
python -m execution.triage_cli --approve TRG-1a2b3c4d5e6f --reviewer analyst_jane
```
