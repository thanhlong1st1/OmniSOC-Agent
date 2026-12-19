# SOAR Bridge

After the AI swarm completes triage on an alert, `soar_bridge.py` forwards the analysis to external SOAR platforms: [Shuffle](https://shuffler.io/) for workflow automation and [DFIR-IRIS](https://dfir-iris.org/) for case management. The bridge runs asynchronously in a background thread so the main request returns immediately.

## Architecture

```
  orchestrator.py
      │  on_run_finished(run_id)
      ▼
  soar_bridge.py  (daemon thread)
      │
      ├──► DFIR-IRIS  (REST API, HTTPS)
      │      • Find or create case by soc_id
      │      • Add AI analysis note
      │      • Sync IOCs from entities
      │      • Add timeline event
      │
      └──► Shuffle SOAR  (webhook, HTTP)
             • Forward Splunk raw + AI analysis
             • Shuffle sub-workflows continue enrichment
```

## Data flow

```
  Wazuh alert
      │
      ▼
  OmniSOC ingestion ──► case + alert (Postgres)
      │
      ▼
  Strands swarm (13 agents) ──► AI output (Markdown)
      │
      ▼
  orchestrator: run.status = "completed"
      │
      ▼
  soar_bridge.on_run_finished(run_id)
      │
      ├─── read: Run, Case, Alert from DB
      ├─── build: case_data, alert_data, splunk_raw
      │
      ├──► _push_to_iris()
      │      1. GET  /manage/cases/filter?case_soc_id=<id>
      │      2. POST /manage/cases/add  (if not found)
      │      3. POST /case/notes/directories/add
      │      4. POST /case/notes/add  (AI report)
      │      5. POST /case/ioc/add  (per entity)
      │      6. POST /case/timeline/events/add
      │
      └──► _forward_to_shuffle()
             POST <webhook_url>  (Splunk format + omnisoc_ai)
```

## Shuffle integration

The bridge forwards alerts to a Shuffle webhook in a Splunk-compatible format, enriched with the AI triage output. This lets Shuffle workflows process the alert with both raw telemetry and AI context.

### Webhook payload

```json
{
  "search_name": "Brute-force SSH - 10.0.50.20",
  "sid": "1734567890.12345",
  "app": "SA-OmniSOC",
  "owner": "nobody",
  "result": { "... original Splunk fields ..." },
  "omnisoc_ai": {
    "analysis": "## Triage Report\n\nThis alert indicates ...",
    "severity": "high",
    "entities": [
      {"type": "ip", "value": "185.220.101.47", "role": "attacker"},
      {"type": "host", "value": "WS-PC05", "role": "victim"}
    ],
    "mitre": [
      {"technique_id": "T1110.001", "technique_name": "Password Guessing"}
    ],
    "soc_id": "Brute-force SSH - 185.220.101.47"
  }
}
```

### Shuffle workflow design

A typical Shuffle workflow triggered by this webhook:

1. **Receive webhook** — parse `omnisoc_ai.severity` to decide priority.
2. **OpenCTI sub-workflow** — query observables from `omnisoc_ai.entities`.
3. **VirusTotal enrichment** — check hashes and IPs.
4. **Conditional branch** — if severity is critical, trigger containment.
5. **Notification** — send Slack/Teams alert with AI analysis summary.
6. **IRIS update** — add enrichment results to the case.

## DFIR-IRIS integration

The bridge creates or updates cases in DFIR-IRIS v2.4.19, syncing the AI triage report, IOCs and timeline events.

### Case matching

Cases are matched by `case_soc_id`, constructed as `"{search_name} - {src_ip}"`. If a case with that SOC ID exists, the bridge adds notes to it. Otherwise it creates a new one.

### What gets synced

| Item | IRIS endpoint | Details |
|------|--------------|---------|
| Case | `POST /manage/cases/add` | Title, description, severity, classification, tags |
| AI note | `POST /case/notes/add` | Full AI triage report as Markdown, in an "OmniSOC AI Analysis" directory |
| IOCs | `POST /case/ioc/add` | IPs (type 79), hosts (type 37), users (type 3) from case entities |
| Timeline | `POST /case/timeline/events/add` | Triage completion event with MITRE technique reference |

### Severity mapping

| OmniSOC | IRIS severity_id | Label |
|---------|------------------|-------|
| critical | 6 | Critical |
| high | 5 | High |
| medium | 1 | Medium |
| low | 4 | Low |
| informational | 3 | Informational |

### Classification mapping

The bridge maps alert rule groups to IRIS classification IDs:

| Rule group | Classification ID | Description |
|-----------|-------------------|-------------|
| `credential_attack`, `ad_attack` | 15 | Identity/credential |
| `lateral_movement`, `priv_esc` | 17 | Lateral movement |
| `persistence` | 6 | Persistence |
| `c2`, `malware_exploit` | 7 | C2/Malware |
| `data_exfil` | 26 | Data exfiltration |
| `web_attack` | 11 | Web application |
| Others | 20 | Unclassified |

## Configuration

All SOAR bridge settings live in the `ingestion` section of the settings store.

| Field | Type | Description |
|-------|------|-------------|
| `shuffle_webhook_url` | string | Shuffle workflow webhook URL. Empty = disabled |
| `iris_url` | string | DFIR-IRIS base URL (e.g. `https://iris:9001`). Empty = disabled |
| `iris_api_key` | string | DFIR-IRIS API key (admin or case-manager role) |

Set via the API:

```bash
curl -X PUT /api/v1/settings \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"ingestion": {
    "shuffle_webhook_url": "http://shuffle:9002/api/v1/hooks/webhook_<id>",
    "iris_url": "https://iris:9001",
    "iris_api_key": "<key>"
  }}'
```

Or seed via `.env`:

```
SHUFFLE_WEBHOOK_URL=http://shuffle:9002/api/v1/hooks/webhook_<id>
IRIS_URL=https://iris:9001
IRIS_API_KEY=<key>
```

## Security notes

- IRIS connections use HTTPS with TLS verification disabled (`verify_mode = CERT_NONE`) for self-signed certificates common in lab environments. For production, deploy proper certificates and re-enable verification.
- The bridge runs in a daemon thread. Errors are logged but never crash the main process.
- AI output is truncated to 8,000 characters before forwarding to Shuffle to stay within webhook size limits.
- IOC TLP is set to AMBER (level 2) by default for all synced entities.

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| No cases appearing in IRIS | `iris_url` or `iris_api_key` empty | Set both in Settings → Ingestion |
| IRIS 401 / 403 | Invalid or expired API key | Regenerate in IRIS admin panel |
| Shuffle webhook not firing | `shuffle_webhook_url` empty or wrong | Copy the URL from Shuffle workflow trigger node |
| Duplicate IRIS cases | SOC ID format changed | Cases match on `"{search_name} - {src_ip}"` — check alert fields |
| Notes missing from case | IRIS notes API error | Check container logs: `docker compose logs autopilot \| grep soar_bridge` |
| Bridge not running at all | Run status is not "completed" or no case/alert | The bridge only fires for completed runs triggered by an alert with a linked case |

### Verify IRIS connectivity

```bash
curl -sk https://<iris>:9001/manage/cases/list \
  -H "Authorization: Bearer <api_key>" \
  -H "Content-Type: application/json" | python3 -m json.tool | head -20
```

### Verify Shuffle connectivity

```bash
curl -s http://<shuffle>:9002/api/v1/hooks/webhook_<id> \
  -H "Content-Type: application/json" \
  -d '{"test": true}'
```
