---
name: splunk-threat-hunting
description: Run hypothesis-driven threat hunts over Splunk data (Zeek, Suricata, Windows Security/Sysmon, Linux audit, firewall logs) using the PEAK framework; complements the Wazuh-focused threat-hunting skill by adding network and endpoint telemetry hunting from Splunk indexes.
allowed-tools: search_splunk_events get_splunk_alerts get_splunk_alert_summary search_splunk_aggregated get_splunk_indexes get_splunk_sourcetypes get_splunk_data_summary hunt_network_connections hunt_windows_events hunt_dns_activity hunt_suricata_alerts hunt_authentication hunt_process_execution hunt_lateral_movement search_cases create_case add_finding link_mitre save_report handoff_to_agent
metadata:
  category: detection
  display_name: Splunk Threat Hunting
  standards: [mitre-attack, nist-csf-2, sigma]
  version: "1.0"
---
# Splunk Threat Hunting

Hunt through Splunk indexes for threats that bypass alert-based detections.
Uses the same PEAK framework as the Wazuh hunt skill, but targets Splunk's
richer data: Zeek network logs, Suricata IDS, Windows Security/Sysmon,
Linux audit, and firewall events.

## Available data sources

| Index | Source | Volume | Hunt value |
|---|---|---|---|
| nids_zeek | Zeek network logs | ~71M events | Lateral movement, C2, DNS tunneling, data exfil |
| linux_audit | Linux audit logs | ~68M events | Process exec, file access, privilege escalation |
| nids_suricata | Suricata IDS | ~9M events | Network-based attack signatures |
| win_security | Windows Security | ~8.8M events | Logon events, privilege use, process creation |
| linux_syslog | Linux syslog | ~4.9M events | Service events, SSH, cron, sudo |
| wazuh_alerts | Wazuh alerts in Splunk | ~4.4M events | Cross-reference with Wazuh MCP |
| firewall | Firewall logs | ~2.9M events | Blocked/allowed traffic, port scans |
| win_sysmon | Sysmon events | Variable | Process creation, network, file, registry |

## PEAK framework

Same as Wazuh hunt skill:
1. **Hypothesis-driven** — test a specific idea about attacker behaviour.
2. **Baseline** — characterize normal, then examine outliers.
3. **Model-assisted** — use aggregations to surface anomalies.

## Hypothesis template

```
Hypothesis: <actor behaviour> is occurring on <scope> and would appear as <observable> in <Splunk index/sourcetype>.
ATT&CK: <technique id>
Data: <index>, <sourcetype or key fields>
SPL: <initial search query>
Time range: <e.g. 7d>
Success criteria: <what confirms / refutes>
```

## Hunt catalog — Splunk-specific

### Network hunts (Zeek + Suricata + Firewall)

| Hunt | Technique | Tool / SPL pattern |
|---|---|---|
| DNS tunneling | T1071.004 | `hunt_dns_activity(query="long_domain OR high_entropy", time_range="7d")` — look for queries > 50 chars, high unique subdomain count per domain |
| Beaconing / C2 | T1071.001 | `hunt_network_connections(query="dest_port=443 OR dest_port=80", time_range="24h")` — aggregate by dest, look for regular interval patterns |
| Unusual outbound ports | T1571 | `search_splunk_events(index="firewall", query="action=allowed dest_port>1024", time_range="7d")` — rare high ports |
| Port scanning | T1046 | `hunt_network_connections(query="src_ip=<suspect>", time_range="1h")` — high distinct dest_port count from single src |
| Lateral movement (SMB/RDP) | T1021.001/.002 | `hunt_lateral_movement(time_range="24h")` — internal-to-internal SMB/RDP, focus on non-admin sources |
| Suricata signature hits | Multiple | `hunt_suricata_alerts(severity="high", time_range="7d")` — group by signature, review low-count alerts |
| Data exfiltration | T1048 | `hunt_network_connections(query="bytes_out>10000000", time_range="7d")` — large outbound transfers to rare destinations |

### Endpoint hunts (Windows Security + Sysmon + Linux audit)

| Hunt | Technique | Tool / SPL pattern |
|---|---|---|
| Suspicious process exec | T1059 | `hunt_process_execution(query="powershell OR cmd OR wscript OR cscript", time_range="24h")` — unusual parent-child chains |
| Encoded PowerShell | T1059.001 | `hunt_windows_events(event_codes="4688", query="-enc OR -encodedcommand", time_range="7d")` |
| Brute force / password spray | T1110 | `hunt_authentication(auth_type="failure", time_range="7d")` — group by src, look for distributed failures |
| New service creation | T1543.003 | `hunt_windows_events(event_codes="7045", time_range="14d")` — new services outside deployment windows |
| Privilege escalation | T1068, T1548 | `hunt_windows_events(event_codes="4672,4673", time_range="7d")` — unusual accounts with SeDebugPrivilege |
| Kerberoasting | T1558.003 | `hunt_windows_events(event_codes="4769", query="Ticket_Encryption_Type=0x17", time_range="7d")` |
| SSH anomalies | T1021.004 | `hunt_authentication(auth_type="ssh", time_range="7d")` — logins from new IPs, off-hours access |
| Linux priv esc | T1548.001 | `search_splunk_events(index="linux_audit", query="SYSCALL type=execve euid=0", time_range="7d")` — sudo/setuid to root |

### Cross-source correlation hunts

| Hunt | Technique | Method |
|---|---|---|
| Alert → network pivot | — | Take a Suricata/Wazuh alert IP → `hunt_network_connections` for all traffic from/to that IP |
| Auth failure → lateral | T1110→T1021 | `hunt_authentication` failures → check same src in `hunt_lateral_movement` |
| Process → network | T1071 | Suspicious process → check Zeek for outbound connections at same time from same host |

## Procedure

1. Write the hypothesis (template above).
2. Use the most specific hunt tool first (e.g. `hunt_dns_activity` for DNS hunts).
3. For broad searches, start with `search_splunk_aggregated` to understand distribution, then drill into outliers with `search_splunk_events`.
4. Cross-reference between Splunk and Wazuh when available. Use `get_splunk_data_summary` to check data freshness.
5. For each outlier: benign explanation? If not, escalate.
6. Record findings and decide outcome.

## SPL tips

- Always specify an `index=` to avoid scanning all data.
- Use `time_range` parameter (e.g. "24h", "7d", "14d") — keep broad hunts to 7d, targeted to 14d max.
- Aggregation queries: `| stats count by src_ip, dest_ip, dest_port | sort -count`
- Rare value detection: `| rare limit=20 field_name`
- Time-series for beaconing: `| timechart span=5m count by dest_ip`
- Result limit: tools default to 100 results max. Use aggregation first.

## Outcomes

| Outcome | Action |
|---|---|
| Confirmed malicious | `create_case` or attach to existing; hand off to investigation |
| Suspicious, unresolved | record as finding, schedule follow-up hunt |
| Refuted | record; valuable negative result |
| Detection gap found | hand off to detection-engineer with the SPL query and examples |

## Output

- `add_finding` (on a case) or `save_report(kind="hunt", ...)` titled `Hunt: <name>` with
  hypothesis, Splunk index/sourcetype, SPL used, time range, method, outliers reviewed,
  outcome, detection recommendations, and ATT&CK coverage. standard_refs: `NIST-CSF-2:DE.CM`.
- `link_mitre` on any case created.
- Always note which Splunk indexes were queried and their data freshness.

## AiSOC Deployed Detections (Splunk App: aisoc_detections)

52 saved searches deployed in the aisoc_detections Splunk app. These run on schedule
and generate alerts. Use them as reference for hunt queries and to cross-correlate
with hunt findings.

### AD / Identity Detections (30 searches)
- DCSync Attack (4662 + DS-Replication-Get-Changes)
- Golden Ticket Attack (4768 + ticketOptions 0x40810010)
- AS-REP Roasting (4768 + preAuthType=0)
- Kerberoasting TGS-REQ RC4 (4769 + 0x17)
- Silver Ticket (4769 + anomalous service account)
- Pass-the-Hash (4624 + LogonType=9 + NTLM)
- Domain Admin Group Modified (4728)
- GPO Tampered (5136-5139)
- Brute Force Burst (>20 failures in 5m from single source)
- Password Spray (>10 targets from single source)
- Encoded PowerShell (-encodedcommand)
- LSASS Memory Access (Sysmon Event 10)
- Credential Dumping Tools (mimikatz, secretsdump, etc.)
- Scheduled Task Created remotely (schtasks)
- Registry Run Key Persistence

### Network / AI Detections (22 searches)
- Suricata Critical/High Severity Alerts
- C2 Beaconing Pattern (regular intervals to same dest)
- DNS Mining Pool / .onion / High-Entropy (DGA/tunnel)
- Large Outbound Transfer (>100MB)
- Self-Signed TLS Certificate
- Deprecated TLS Version
- DNS-over-HTTPS Bypass
- AI Agent Action Beyond Scope
- Credential Detected in AI Prompt
- High Tool Failure Rate

### Sourcetype reference
Zeek sourcetypes use colon separator: , , , , 
(NOT underscore: zeek_conn is WRONG)

### Cross-reference workflow
1. Hunt finds suspicious activity → check if any aisoc_detections alert fired for same IOCs
2. aisoc_detections alert fires → use hunt tools to pivot and investigate scope
3. Detection gap → propose new saved search to detection-engineer agent