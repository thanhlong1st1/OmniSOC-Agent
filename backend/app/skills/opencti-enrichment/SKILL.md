---
name: opencti-enrichment
description: Cross-reference IOCs with the organization's OpenCTI threat intelligence platform (103K+ indicators, 106K+ observables from 13 feeds) to obtain scores, TLP markings, related threat actors, malware families, campaigns, and kill-chain phases; use when a case contains external indicators and query_opencti is available.
allowed-tools: get_case query_opencti add_entities add_finding update_case
metadata:
  category: intel
  display_name: OpenCTI Enrichment
  standards: [nist-csf-2, mitre-attack, nist-800-61r3]
  version: "1.0"
---
# OpenCTI Enrichment

Cross-reference case IOCs with the organization's OpenCTI threat intelligence platform.
OpenCTI aggregates 13 feeds: MITRE ATT&CK, CISA KEV, AlienVault OTX, VirusTotal,
ThreatFox (abuse.ch), MalwareBazaar, MISP Botvrij.eu, VXVault, and more. 103K+
indicators and 106K+ observables as of deployment.

NIST CSF 2.0 ID.RA (threat intelligence informs risk), DE.AE (context for adverse events).

## When to use

Use this skill after the ioc-enrichment skill (which queries reputation APIs and Wazuh
sightings). OpenCTI provides structured threat intelligence context that reputation
APIs may lack: threat actor attribution, campaign linkage, kill-chain phases, TLP
markings, and curated scores from multiple correlated sources.

## Procedure

1. get_case -- list indicators with role attacker or observed.
2. For each public indicator (IP, domain, URL, hash -- skip internal/RFC-1918):
   - query_opencti(value="<indicator>", observable_type="<type>") -- returns:
     - Observable: score (0-100), labels, TLP marking, source, description
     - Indicators: STIX patterns linked to this observable, scores, validity period
     - Relationships: threat actors, malware families, campaigns, attack patterns (with MITRE IDs)
   - If found is false -- no data in OpenCTI; note this, do not fabricate.
3. For each result, compare with ioc-enrichment findings:
   - Score comparison: OpenCTI score vs reputation API verdict. When they disagree,
     weight OpenCTI higher if the source is curated (VirusTotal enrichment, CISA KEV,
     AlienVault OTX pulse) vs generic blocklist.
   - New relationships: threat actors or campaigns not found by reputation APIs.
   - Kill-chain context: which phase this indicator belongs to -- reconnaissance,
     weaponization, delivery, exploitation, installation, C2, actions-on-objectives.
   - TLP handling: respect TLP markings from OpenCTI. TLP:RED indicators must not
     leave the platform. TLP:AMBER indicators share only within the organization.
4. Update the case.

## Score interpretation (OpenCTI x_opencti_score)

| Score | Meaning | Typical action |
|-------|---------|---------------|
| 80-100 | High confidence malicious | Block immediately, hunt for sightings |
| 60-79 | Likely malicious | Block with time-bound (7-30 days), investigate |
| 40-59 | Suspicious / mixed signals | Watch, correlate with behavioural evidence |
| 20-39 | Low confidence / old | Do not block, note for context |
| 0-19 | Benign or insufficient data | Ignore for blocking, may still be relevant context |
| null | Not scored | Rely on relationship context and other sources |

## Relationship priorities

| Relationship type | Value for investigation |
|-------------------|----------------------|
| indicates -> Malware | High -- confirms malware family |
| indicates -> ThreatActor / IntrusionSet | High -- attribution evidence |
| indicates -> Campaign | High -- links to known operation |
| related-to -> AttackPattern | Medium -- MITRE technique context |
| based-on -> Observable | Low -- just the STIX link |

## Egress rules

query_opencti queries the organization's internal OpenCTI instance (10.0.60.12).
No data leaves the environment. All indicators are already imported from external feeds
by OpenCTI connectors. No TLP restriction applies to querying -- only to sharing results
outside the organization.

## Output

- add_entities -- update each indicator's enrichment with:
  - opencti_score: the x_opencti_score value
  - opencti_labels: label list
  - opencti_tlp: TLP marking
  - opencti_source: creating organization
  - opencti_related: list of related threat actors, malware, campaigns
- add_finding titled "OpenCTI cross-reference" with:
  - Per-indicator table: value, OpenCTI score, reputation verdict, threat actors,
    malware, campaigns, kill-chain phase, TLP
  - Discrepancies between OpenCTI and reputation API (if any)
  - New intelligence not found by reputation APIs
  - standard_refs: NIST-CSF-2:ID.RA, NIST-CSF-2:DE.AE
- update_case confidence if OpenCTI intelligence materially changes assessment.
