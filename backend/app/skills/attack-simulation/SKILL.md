---
name: attack-simulation
description: >-
  [PLACEHOLDER] Coordinate with ARTEX attack simulation platform for
  purple team exercises — launch attack scenarios, validate detection
  coverage, and measure response effectiveness.
  Not yet implemented — enable after configuring ARTEX.
allowed-tools: >-
  get_case add_finding link_mitre write_note search_similar_cases
metadata:
  category: testing
  display_name: "Attack Simulation (ARTEX)"
  standards: [mitre-attack, nist-csf-2]
  version: "0.1"
---

# Attack Simulation (ARTEX Integration)

> **Status: PLACEHOLDER** — This skill will be fully implemented when
> ARTEX integration is configured via Settings > ARTEX.

## Future Capabilities

When ARTEX is configured, this skill will enable:

1. **Launch attack scenarios** against the monitored environment
   - Select MITRE ATT&CK techniques to simulate
   - Execute atomic tests via ARTEX API
   - Target specific hosts or network segments

2. **Validate detection coverage**
   - For each simulated technique, check if Wazuh generated an alert
   - Measure Mean Time to Detect (MTTD) per technique
   - Identify detection gaps — techniques that produced no alert

3. **Measure response effectiveness**
   - Track how agents respond to simulated attacks
   - Measure Mean Time to Respond (MTTR) per technique
   - Evaluate containment action accuracy

4. **Generate purple team reports**
   - Detection coverage matrix (technique vs detection status)
   - Gap analysis with recommendations
   - Trend comparison across exercises

## Current Manual Workaround

Until ARTEX integration is complete:

1. Run attack simulations manually in ARTEX (10.0.80.130)
2. Use `search_security_events` to check if Wazuh detected the activity
3. Record detection gaps as findings:
   ```
   add_finding(title="Detection gap: T1110.001 — Password Spraying",
               body_md="Simulated attack not detected by current ruleset...",
               standard_refs=["MITRE-ATT&CK:T1110.001"])
   ```
4. Create detection proposals for gaps: hand off to detection-engineer

## ARTEX Connection

- **Platform**: ARTEX on Kali Linux (10.0.80.130)
- **API**: Configure URL and API key in Settings > ARTEX
- **Model**: GLM-5.3 via FPT AI Factory
