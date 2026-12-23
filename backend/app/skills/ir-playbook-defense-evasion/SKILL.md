---
name: ir-playbook-defense-evasion
description: Response playbook for defense evasion: AMSI bypass, firewall disable, security service stop, log tampering, timestomping. Cross-references Wazuh rule IDs 200240-200244 and 200340-200341.
allowed-tools: get_wazuh_alerts search_security_events get_wazuh_agents check_agent_health get_case search_cases update_case add_entities link_mitre add_finding list_actions wazuh_check_agent_isolation wazuh_check_process search_splunk_events hunt_windows_events hunt_process_execution search_splunk_aggregated
metadata:
  category: response
  display_name: IR Playbook — Defense Evasion
  standards: [mitre-attack, nist-800-61r3, sans-picerl]
  version: "1.0"
---
# IR Playbook — Defense Evasion

Severity **high → critical**: defense evasion indicates an active adversary trying to avoid detection.
MITRE ATT&CK: T1562 (.001 Disable Security Tools, .004 Disable Firewall), T1070 (.001 Clear Logs),
T1027 (Obfuscated Files), T1140 (Deobfuscate), T1548.002 (UAC Bypass).

## Trigger conditions
- Wazuh rule IDs: 200240 (AMSI Bypass), 200242 (Encoded PowerShell), 200244 (LOLBin Download),
  200340 (Firewall Disabled), 200341 (Security Service Stopped/Modified)
- Splunk saved searches: AiSOC - AMSI Bypass Attempt, AiSOC - Firewall Rule Disabled,
  AiSOC - Encoded PowerShell Execution
- Security event log cleared (EventCode 1102)
- Windows Defender disabled or exclusion added

## Phase 1 — Triage (< 5 min)
1. Identify what was evaded and by whom
2. Check if the action was part of legitimate admin activity
3. `search_splunk_events(index="win_sysmon", query="EventCode=1 User=<suspect>", time_range="1h")` — what else did this user run?
4. Check for prior alerts on the same host — evasion is usually mid-attack

## Phase 2 — Scope Assessment
1. **What other evasion happened?** Check all evasion indicators on the host:
   - `search_splunk_events(index="win_sysmon", query="EventCode=1 (CommandLine=*Set-MpPreference* OR CommandLine=*netsh*advfirewall* OR CommandLine=*sc*stop*)", time_range="24h")`
2. **Log gaps?** Check for time gaps in event logs: `search_splunk_aggregated(index="win_security", query="| timechart span=5m count | where count<10")`
3. **What are they hiding?** Look at activity RIGHT BEFORE the evasion event — that's usually the payload

## Phase 3 — Containment
1. **Re-enable security controls** immediately
2. **Isolate host** if other malicious activity confirmed
3. **Restore log integrity** from backup/alternate sources

## Phase 4 — Investigation
1. Reconstruct full attack timeline using Splunk cross-source
2. Check all Sysmon data (file creates, registry, network) around the evasion time
3. Identify the payload that evasion was protecting

## Splunk Cross-Reference
- **AMSI bypass**: `search_splunk_events(index="win_powershell", query="EventCode=4104 (ScriptBlockText=*AmsiUtils* OR ScriptBlockText=*amsiInitFailed*)", time_range="7d")`
- **Firewall changes**: `search_splunk_events(index="win_sysmon", query="EventCode=1 CommandLine=*netsh*advfirewall*off*", time_range="7d")`
- **Log clearing**: `search_splunk_events(index="win_security", query="EventCode=1102", time_range="30d")`
- **Defender exclusions**: `search_splunk_events(index="win_sysmon", query="EventCode=13 TargetObject=*Exclusions*", time_range="7d")`

## Outcomes
| Outcome | Action |
|---|---|
| Active evasion with payload | Escalate to full IR, isolate immediately |
| Legitimate admin action | Document, consider alerting tuning |
| Log tampering detected | Restore from backup, investigate attacker objectives |