"""Post-AI-triage bridge: push OmniSOC analysis to IRIS and Shuffle SOAR."""

import json
import logging
import ssl
import threading
import urllib.parse
import urllib.request

from .db import session_scope
from .models import Alert, Case, Run
from .settings_store import get_section

log = logging.getLogger(__name__)

_IRIS_SEVERITY = {"critical": 6, "high": 5, "medium": 1, "low": 4, "informational": 3}
_IRIS_CLASSIFICATION = {
    "credential_attack": 15, "ad_attack": 15, "lateral_movement": 17,
    "persistence": 6, "c2": 7, "data_exfil": 26, "recon": 20,
    "malware_exploit": 7, "web_attack": 11, "priv_esc": 17,
    "email_security": 20, "endpoint_anomaly": 20, "network_ids": 20,
    "compliance": 20, "threat_intel": 20,
}
_IOC_TYPE = {"ip": 79, "host": 37, "user": 3}
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def _iris(base: str, key: str, method: str, path: str, data: dict | None = None) -> dict:
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(f"{base}{path}", data=body, method=method)
    req.add_header("Authorization", f"Bearer {key}")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=_CTX, timeout=15) as resp:
        return json.loads(resp.read())


def on_run_finished(run_id: str) -> None:
    threading.Thread(target=_bridge, args=(run_id,), daemon=True, name=f"soar-bridge-{run_id[:8]}").start()


def _bridge(run_id: str) -> None:
    try:
        with session_scope() as db:
            run = db.get(Run, run_id)
            if not run or run.status != "completed" or not run.case_id or run.trigger != "alert":
                return
            case = db.get(Case, run.case_id)
            if not case:
                return
            alerts = db.query(Alert).filter_by(case_id=case.id).order_by(Alert.ts.desc()).limit(5).all()
            if not alerts:
                return
            alert = alerts[0]
            ai_output = run.output_md or ""
            if not ai_output.strip():
                return

            raw = alert.raw or {}
            search_name = raw.get("_search_name") or raw.get("search_name") or alert.rule_description
            src_ip = alert.src_ip or "unknown"
            soc_id = f"{search_name} - {src_ip}"

            category = ""
            for g in (alert.rule_groups or []):
                if g in _IRIS_CLASSIFICATION:
                    category = g
                    break

            cfg = get_section(db, "ingestion")
            iris_url = cfg.get("iris_url", "").rstrip("/")
            iris_key = cfg.get("iris_api_key", "")
            shuffle_url = cfg.get("shuffle_webhook_url", "")

            case_data = {
                "title": case.title,
                "severity": case.severity,
                "entities": case.entities or [],
                "mitre": case.mitre or [],
                "soc_id": soc_id,
                "classification_id": _IRIS_CLASSIFICATION.get(category, 20),
            }
            alert_data = {
                "rule_description": alert.rule_description,
                "src_ip": alert.src_ip,
                "dst_user": alert.dst_user,
                "agent_name": alert.agent_name,
                "severity": alert.severity,
                "ts": alert.ts.isoformat() if alert.ts else "",
            }
            splunk_raw = raw

        if iris_url and iris_key:
            _push_to_iris(iris_url, iris_key, case_data, alert_data, ai_output)

        if shuffle_url:
            _forward_to_shuffle(shuffle_url, splunk_raw, ai_output, case_data)

        log.info("SOAR bridge OK for run %s → IRIS=%s Shuffle=%s", run_id[:12],
                 bool(iris_url), bool(shuffle_url))

    except Exception:
        log.exception("SOAR bridge failed for run %s", run_id)


def _push_to_iris(base: str, key: str, case_data: dict, alert_data: dict, ai_output: str) -> None:
    soc_id = case_data["soc_id"]
    iris_cid = None

    # 1. Find existing case by soc_id (IRIS v2.4.19 filter is GET)
    try:
        encoded_soc = urllib.parse.quote(soc_id, safe="")
        resp = _iris(base, key, "GET", f"/manage/cases/filter?case_soc_id={encoded_soc}")
        for c in resp.get("data", {}).get("cases", []):
            cid = c.get("case_id")
            if cid:
                iris_cid = cid
                log.info("IRIS case found: cid=%s soc_id=%s", iris_cid, soc_id)
                break
    except Exception as e:
        log.warning("IRIS case search failed: %s", e)

    # 2. Create case if not found
    if not iris_cid:
        try:
            resp = _iris(base, key, "POST", "/manage/cases/add", {
                "case_name": case_data["title"][:200],
                "case_description": f"Auto-created by OmniSOC AI Agent.\nAlert: {alert_data['rule_description']}\nSource: {alert_data.get('src_ip', 'N/A')} → {alert_data.get('agent_name', 'N/A')}",
                "case_soc_id": soc_id,
                "case_severity_id": _IRIS_SEVERITY.get(case_data["severity"], 1),
                "case_classification_id": case_data.get("classification_id", 20),
                "case_customer": 1,
                "case_tags": "omnisoc,ai-triage",
            })
            iris_cid = resp.get("data", {}).get("case_id")
            log.info("IRIS case created: cid=%s", iris_cid)
        except Exception as e:
            log.error("IRIS case create failed: %s", e)
            return

    if not iris_cid:
        return

    # 3. Add AI analysis note
    try:
        dir_resp = _iris(base, key, "POST", f"/case/notes/directories/add?cid={iris_cid}", {
            "name": "OmniSOC AI Analysis"
        })
        dir_id = dir_resp.get("data", {}).get("id")
        note_md = f"# AI Triage Report\n\n**Alert:** {alert_data['rule_description']}\n"
        note_md += f"**Source IP:** {alert_data.get('src_ip', 'N/A')} | **User:** {alert_data.get('dst_user', 'N/A')} | **Host:** {alert_data.get('agent_name', 'N/A')}\n"
        note_md += f"**Severity:** {alert_data['severity']} | **Time:** {alert_data.get('ts', '')}\n\n---\n\n"
        note_md += ai_output
        _iris(base, key, "POST", f"/case/notes/add?cid={iris_cid}", {
            "note_title": f"OmniSOC AI Triage - {alert_data['rule_description'][:80]}",
            "note_content": note_md,
            "directory_id": dir_id,
        })
        log.info("IRIS AI note added to cid=%s", iris_cid)
    except Exception as e:
        log.warning("IRIS note failed: %s", e)

    # 4. Add IOCs from entities
    for entity in case_data.get("entities", []):
        etype = entity.get("type", "")
        value = entity.get("value", "")
        if not value or etype not in _IOC_TYPE:
            continue
        try:
            _iris(base, key, "POST", f"/case/ioc/add?cid={iris_cid}", {
                "ioc_value": value,
                "ioc_type_id": _IOC_TYPE[etype],
                "ioc_tlp_id": 2,
                "ioc_description": f"OmniSOC AI: {entity.get('role', 'unknown')} ({etype})",
                "ioc_tags": f"omnisoc,{etype},{entity.get('role', '')}",
            })
        except Exception:
            pass

    # 5. Add timeline event
    mitre = case_data.get("mitre", [])
    technique = mitre[0]["technique_id"] if mitre else ""
    try:
        _iris(base, key, "POST", f"/case/timeline/events/add?cid={iris_cid}", {
            "event_title": f"[AI Triage] {alert_data['rule_description'][:120]}",
            "event_content": f"OmniSOC AI swarm completed triage.\nVerdict in notes.\nTechnique: {technique}" if technique else "OmniSOC AI swarm completed triage. Verdict in notes.",
            "event_raw": "",
            "event_source": "OmniSOC AI Agent",
            "event_in_summary": True,
            "event_date": alert_data.get("ts") or "",
            "event_tz": "+00:00",
            "event_category_id": 5,
            "event_color": "#6861CE",
        })
    except Exception:
        pass


def _forward_to_shuffle(url: str, splunk_raw: dict, ai_output: str, case_data: dict) -> None:
    """Forward enriched payload to Shuffle: Splunk webhook format + AI analysis."""
    # Reconstruct Splunk webhook format from OmniSOC internal format
    data = splunk_raw.get("data", {}) if isinstance(splunk_raw, dict) else {}
    enriched = {
        "search_name": splunk_raw.get("_search_name", "") or splunk_raw.get("search_name", ""),
        "sid": splunk_raw.get("_sid", "") or splunk_raw.get("sid", ""),
        "app": splunk_raw.get("_app", "") or splunk_raw.get("app", ""),
        "owner": "nobody",
        "result": data.get("splunk", {}),
    }
    enriched["omnisoc_ai"] = {
        "analysis": ai_output[:8000],
        "severity": case_data.get("severity", "medium"),
        "entities": case_data.get("entities", []),
        "mitre": case_data.get("mitre", []),
        "soc_id": case_data.get("soc_id", ""),
    }
    try:
        data = json.dumps(enriched).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        resp = urllib.request.urlopen(req, context=_CTX, timeout=10)
        log.info("Shuffle forwarded: %s", resp.read().decode()[:100])
    except Exception as e:
        log.warning("Shuffle forward failed: %s", e)
