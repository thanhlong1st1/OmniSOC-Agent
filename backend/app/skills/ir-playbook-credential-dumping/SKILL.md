---
name: ir-playbook-credential-dumping
description: Response playbook for credential dumping: LSASS access, mimikatz, secretsdump, NTDS.dit extraction, SAM hive dump. Cross-references Wazuh rule IDs 200250-200256 and Splunk aisoc_detections.
allowed-tools: get_wazuh_alerts search_security_events get_wazuh_agents check_agent_health get_case search_cases update_case add_entities link_mitre add_finding list_actions wazuh_check_agent_isolation wazuh_check_process search_splunk_events hunt_windows_events hunt_process_execution search_splunk_aggregated
metadata:
  category: response
  display_name: IR Playbook — Credential Dumping
  standards: [mitre-attack, nist-800-61r3, sans-picerl]
  version: "1.0"
---
# IR Playbook — Credential Dumping

Severity **critical**: credential dumping = attacker has local admin and is harvesting credentials.
MITRE ATT&CK: T1003 (.001 LSASS, .002 SAM, .003 NTDS, .004 LSA Secrets, .006 DCSync).

## Trigger conditions
- Wazuh rule IDs: 200250 (LSASS Access via Sysmon Event 10), 200252 (Credential Dumping Tool Names),
  200254 (NTDS.dit Shadow Copy), 200256 (SAM Hive Access)
- Splunk saved searches: AiSOC - LSASS Memory Access, AiSOC - Credential Dumping Tool Detected,
  AiSOC - NTDS Shadow Copy
- Sysmon Event 10 with TargetImage=*lsass.exe and suspicious GrantedAccess (0x1010, 0x1FFFFF)
- Process names containing: mimikatz, secretsdump, lazagne, procdump targeting lsass

## Phase 1 — Triage (< 5 min)
1. Identify the dumping tool and method from alert data
2. Check process tree: `hunt_process_execution(query="mimikatz OR secretsdump OR procdump OR lazagne", time_range="1h")`
3. Check parent process — was it spawned from a C2 framework? (check for unusual parents like rundll32, regsvr32)
4. Identify the host and user context
5. Check if LSASS was accessed: `search_splunk_events(index="win_sysmon", query="EventCode=10 TargetImage=*lsass*", time_range="4h")`

## Phase 2 — Scope Assessment (< 10 min)
1. **Which credentials were exposed?** Check who was logged into the host at time of dump
   - `search_splunk_events(index="win_security", query="EventCode=4624 | where LogonType IN (2,3,10)", time_range="24h")` on the target host
2. **Was NTDS.dit accessed?** `search_splunk_events(index="win_security", query="EventCode=4688 CommandLine=*vssadmin*shadow*ntds*", time_range="7d")`
3. **Were credentials already used?** Check for Pass-the-Hash activity from the compromised host
4. **Lateral movement?** `hunt_lateral_movement(time_range="4h")` from compromised host

## Phase 3 — Containment (gate: human_approval)
1. **Isolate the host** via Wazuh active response
2. **Force password reset** for ALL accounts that had sessions on the compromised host
3. **Revoke Kerberos tickets** (reset KRBTGT if domain-wide exposure suspected)
4. **Block attacker infrastructure** at firewall

## Phase 4 — Investigation
1. Full memory dump of compromised host (if possible) for forensic analysis
2. Check for credential use: `search_splunk_aggregated(index="win_security", query="EventCode=4624 LogonType=3 | stats count by TargetUserName, IpAddress, LogonType | sort -count")`
3. Timeline: initial access → privilege escalation → credential dump → lateral movement

## Splunk Cross-Reference
- **LSASS access**: `search_splunk_events(index="win_sysmon", query="EventCode=10 TargetImage=*lsass.exe GrantedAccess=0x1FFFFF OR GrantedAccess=0x1010", time_range="7d")`
- **Mimikatz**: `search_splunk_events(index="win_sysmon", query="EventCode=1 (CommandLine=*sekurlsa* OR CommandLine=*kerberos::* OR OriginalFileName=mimikatz*)", time_range="7d")`
- **Shadow copy NTDS**: `search_splunk_events(index="win_security", query="EventCode=4688 (CommandLine=*vssadmin*create*shadow* OR CommandLine=*ntdsutil*)", time_range="7d")`

## Outcomes
| Outcome | Action |
|---|---|
| Credentials confirmed dumped | Reset all exposed passwords, check for use |
| NTDS.dit extracted | Treat as full domain compromise |
| Tool blocked before execution | Document, verify no credentials leaked |
| Legitimate admin tool | Document exception, monitor |