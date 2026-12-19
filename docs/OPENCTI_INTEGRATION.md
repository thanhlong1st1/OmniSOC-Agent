# OpenCTI Integration

OmniSOC Agent queries an on-premises [OpenCTI](https://filigran.io/solutions/products/opencti/) instance to cross-reference case IOCs with curated threat intelligence. The integration adds a platform tool (`query_opencti`) and an agent skill (`opencti-enrichment`) used by the Oracle (threat-intel) agent.

## Why OpenCTI

Reputation APIs (`check_ioc_reputation`) return a binary verdict and a score but rarely link an indicator to a named threat actor, campaign, or kill-chain phase. OpenCTI aggregates structured STIX data from multiple connectors and correlates it, so a single query can return:

- An `x_opencti_score` fused from several feeds.
- TLP markings (CLEAR / GREEN / AMBER / RED).
- Relationships to threat actors, intrusion sets, malware families, campaigns and ATT&CK techniques.
- Kill-chain phase placement.
- STIX indicator patterns with validity periods.

This context lets Oracle produce richer findings and higher-confidence attribution.

## Architecture

```
  Oracle agent
      │  query_opencti(value, observable_type)
      ▼
  platform tool  (backend/app/swarm/tools.py)
      │  calls search_observable() + search_indicator()
      ▼
  opencti_client  (backend/app/opencti_client.py)
      │  GraphQL over httpx
      ▼
  OpenCTI instance  (/graphql)
      │  STIX data from 13 connectors
      ▼
  Response: observables, indicators, relationships
```

`opencti_client.py` is a lightweight wrapper — no OpenCTI SDK required. It issues two GraphQL queries per call (one for observables, one for indicators), flattens the nested STIX edges, and returns plain dicts. The settings (URL, token, timeout) are read from the `opencti` section of the settings store, so they can be changed in the UI without a restart.

## Configuration

### Settings store (UI or API)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `url` | string | `""` | Base URL of the OpenCTI instance (e.g. `http://opencti:8080`) |
| `token` | string | `""` | API token (admin or read-only user). Masked in the API response |
| `timeout_s` | number | `15` | HTTP timeout for GraphQL requests |
| `enabled` | bool | `true` | Master switch. When false the tool returns an error hint |

Set via the API:

```bash
curl -X PUT /api/v1/settings \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"opencti": {"url": "http://opencti:8080", "token": "<token>", "timeout_s": 15, "enabled": true}}'
```

### Environment variables (.env)

For initial deployment, seed the settings via `.env`:

```
OPENCTI_URL=http://opencti:8080
OPENCTI_TOKEN=<your-api-token>
```

The settings store picks these up on first boot and they can be changed in the UI afterwards.

## Usage

### Platform tool: `query_opencti`

Available to any agent that has it in its tool list (currently Oracle only).

```
query_opencti(value="185.220.101.47", observable_type="ip")
```

**Parameters:**

| Parameter | Required | Description |
|-----------|----------|-------------|
| `value` | yes | The observable value: IP, domain, URL, hash, email |
| `observable_type` | no | `auto` (default), `ip`, `ipv4`, `ipv6`, `domain`, `url`, `hash`, `file`, `email` |

**Response structure:**

```json
{
  "observable": {
    "query": "185.220.101.47",
    "total_matches": 1,
    "exact_match": {
      "value": "185.220.101.47",
      "type": "IPv4-Addr",
      "score": 75,
      "description": "Tor exit node, seen in brute-force campaigns",
      "labels": ["tor", "bruteforce"],
      "source": "AlienVault",
      "tlp": ["TLP:CLEAR"],
      "indicators": [ ... ],
      "relationships": [
        {"type": "indicates", "target_type": "Malware", "target_name": "Mirai", "mitre_id": null},
        {"type": "related-to", "target_type": "AttackPattern", "target_name": "Brute Force", "mitre_id": "T1110"}
      ]
    },
    "results": [ ... ]
  },
  "indicators": [ ... ]
}
```

### Agent skill: `opencti-enrichment`

Defined in `backend/app/skills/opencti-enrichment/SKILL.md`. Oracle activates it after the `ioc-enrichment` skill when a case contains external indicators.

**Procedure:**

1. `get_case` — list indicators with role `attacker` or `observed`.
2. For each public indicator, call `query_opencti`.
3. Compare OpenCTI data with reputation API results (score discrepancies, new relationships).
4. `add_entities` — enrich each indicator with OpenCTI metadata.
5. `add_finding` — write a cross-reference finding with per-indicator table.
6. `update_case` — adjust confidence if OpenCTI materially changes the assessment.

## Score interpretation

| Score | Meaning | Typical action |
|-------|---------|---------------|
| 80–100 | High confidence malicious | Block immediately, hunt for sightings |
| 60–79 | Likely malicious | Block with time-bound (7–30 days), investigate |
| 40–59 | Suspicious / mixed signals | Watch, correlate with behavioural evidence |
| 20–39 | Low confidence / stale | Do not block, note for context |
| 0–19 | Benign or insufficient data | Ignore for blocking, may still provide context |
| null | Not scored | Rely on relationship context and other sources |

## Relationship priorities

| Relationship | Value | Why |
|-------------|-------|-----|
| indicates → Malware | High | Confirms malware family |
| indicates → ThreatActor / IntrusionSet | High | Attribution evidence |
| indicates → Campaign | High | Links to a known operation |
| related-to → AttackPattern | Medium | MITRE technique context |
| based-on → Observable | Low | STIX internal link |

## TLP handling

OpenCTI tags observables and indicators with TLP markings. The skill respects them:

- **TLP:RED** — findings reference the indicator but do not reproduce it outside the platform.
- **TLP:AMBER** — shared within the organization only. External sharing requires explicit approval.
- **TLP:GREEN / TLP:CLEAR** — no restriction on internal use.

Querying the internal OpenCTI instance does not send data externally. All indicators were already imported by connectors.

## Python API

### `search_observable(value, observable_type="auto") -> dict`

Searches `stixCyberObservables` by value. Returns up to 5 matches with indicators and relationships flattened. An `exact_match` key is set when one result matches the query exactly.

### `search_indicator(value) -> dict`

Searches `indicators` by name/pattern. Returns up to 5 results with STIX patterns, kill-chain phases, validity periods and TLP markings.

### `_graphql(query, variables, settings=None) -> dict`

Low-level GraphQL call. Pass `settings` to override the settings store (useful in tests). Returns `{"error": "..."}` on failure instead of raising.

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `"error": "OpenCTI token not configured"` | Empty token in settings | Set the token in Settings → OpenCTI |
| `"error": "HTTP 401"` | Invalid or expired token | Regenerate token in OpenCTI admin panel |
| `"error": "HTTP 403"` | Token lacks read permissions | Use an admin or analyst token |
| `"found": false` for a known IOC | OpenCTI connectors haven't imported it yet | Check connector status in OpenCTI; trigger a manual enrichment |
| Timeout errors | Network or OpenCTI under load | Increase `timeout_s` in settings; check OpenCTI health |
| Empty relationships | Observable exists but has no linked entities | Normal for low-profile indicators; rely on other sources |

### Connectivity test

```bash
curl -s http://<opencti>:8080/graphql \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"query": "{ about { version } }"}' | python3 -m json.tool
```

Expected: `{"data": {"about": {"version": "6.x.x"}}}`.
