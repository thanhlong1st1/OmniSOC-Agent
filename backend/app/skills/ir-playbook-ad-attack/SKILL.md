---
name: ir-playbook-ad-attack
description: Response playbook for Active Directory attacks: DCSync, Golden/Silver Ticket, Kerberoasting, AS-REP Roasting, domain trust abuse, GPO tampering. Cross-references Wazuh rule IDs 200200-200220 and Splunk aisoc_detections AD searches.
allowed-tools: get_wazuh_alerts search_security_events get_wazuh_agents check_agent_health get_case search_cases update_case add_entities link_mitre add_finding list_actions wazuh_check_agent_isolation wazuh_check_user_status search_splunk_events hunt_windows_events hunt_authentication search_splunk_aggregated
metadata:
  category: response
  display_name: IR Playbook — Active Directory Attack
  standards: [mitre-attack, nist-800-61r3, sans-picerl, mitre-d3fend]
  version: "1.0"
---
# IR Playbook — Active Directory Attack

Severity **critical**: AD attacks (DCSync, Golden Ticket, Kerberoasting) indicate domain compromise.
MITRE ATT&CK: T1003.006, T1558.001/.003/.004, T1550.002, T1484.001, T1134, T1207.

## Trigger conditions
- Wazuh rule IDs: 200200 (DCSync), 200202 (Golden Ticket), 200204 (AS-REP Roasting),
  200206 (Kerberoasting), 200208 (Silver Ticket), 200210 (Pass-the-Hash), 200212 (Domain Admin Added),
  200214 (GPO Tampered), 200216 (Domain Trust Changed)
- Splunk saved searches: AiSOC - DCSync Attack Detected, AiSOC - Golden Ticket Attack,
  AiSOC - Kerberoasting TGS-REQ RC4, AiSOC - AS-REP Roasting Detected
- Any EventCode 4662 with DS-Replication-Get-Changes
- Any EventCode 4768 with anomalous ticketOptions or preAuthType=0

## Phase 1 — Triage (< 5 min)
1. Confirm the alert is real: check the source account, IP, and timestamp
2. Query Wazuh: `get_wazuh_alerts(rule_id=200200)` for DCSync, etc.
3. Query Splunk: `search_splunk_events(index="win_security", query="EventCode=4662 Properties=*Replicating*")`
4. Check if the account is a known service account or admin — `search_splunk_events(index="win_security", query="EventCode=4624 TargetUserName=<account>")`
5. If confirmed malicious → escalate to Phase 2 immediately

## Phase 2 — Scope Assessment (< 15 min)
1. **Identify compromised accounts**: Check all Kerberos activity from the suspect account
   - `hunt_authentication(auth_type="kerberos", time_range="24h")` with suspect account filter
   - `search_splunk_events(index="win_security", query="EventCode=4769 TargetUserName=<account>", time_range="24h")`
2. **Check for lateral movement**: `hunt_lateral_movement(time_range="24h")` from the source IP
3. **Domain controller access**: `search_splunk_events(index="win_security", query="EventCode=4624 TargetServerName=*DC*", time_range="24h")` from suspect IPs
4. **Golden Ticket detection**: Any TGT with abnormally long lifetime or issued for non-existent account
5. **GPO changes audit**: `search_splunk_events(index="win_security", query="EventCode=5136 OR EventCode=5137", time_range="7d")`

## Phase 3 — Containment
1. **Disable compromised accounts** immediately (gate: human_approval)
2. **Reset KRBTGT password** TWICE if Golden Ticket confirmed (gate: human_approval_if_production)
3. **Isolate source hosts** via Wazuh active response
4. **Block attacker IPs** at firewall level
5. **Force re-authentication** for all sessions from compromised accounts

## Phase 4 — Investigation
1. Full timeline from first compromise indicator
2. Check for persistence mechanisms: `search_splunk_events(index="win_sysmon", query="EventCode=1 (*schtasks* OR *reg* OR *at*)", time_range="7d")` from compromised hosts
3. Check NTDS.dit access: `search_splunk_events(index="win_security", query="EventCode=4661 ObjectName=*ntds*", time_range="7d")`
4. Check for Skeleton Key: unusual LSASS memory access patterns

## Phase 5 — Eradication & Recovery
1. Remove all persistence artifacts found in investigation
2. Reset ALL compromised account passwords
3. If domain trust abused: review and reset trust relationships
4. If KRBTGT compromised: second KRBTGT rotation after 10+ hours
5. Update detection rules if gaps found

## Splunk Cross-Reference
- **DCSync verification**: `search_splunk_aggregated(index="win_security", query="EventCode=4662 Properties=*1131f6ad* | stats count by SubjectUserName, SubjectDomainName | where count>1")`
- **Kerberoasting scope**: `search_splunk_aggregated(index="win_security", query="EventCode=4769 Ticket_Encryption_Type=0x17 | stats count by ServiceName, IpAddress")`
- **AS-REP roasting**: `search_splunk_events(index="win_security", query="EventCode=4768 PreAuthType=0", time_range="7d")`
- **AiSOC alerts**: Check aisoc_detections app for correlated alerts

## Outcomes
| Outcome | Action |
|---|---|
| Confirmed AD compromise | Escalate to full IR, consider domain rebuild assessment |
| Kerberoasting only | Reset service account passwords, enable AES-only |
| False positive (admin tool) | Document, tune rule threshold |
| Pass-the-Hash confirmed | Disable NTLM where possible, enforce credential guard |