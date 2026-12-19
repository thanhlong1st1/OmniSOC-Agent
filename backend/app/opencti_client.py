"""Lightweight OpenCTI GraphQL client for agent IOC enrichment.

No external library required — uses httpx (already a dependency).
Reads connection settings from the settings store (section 'opencti').
"""

import logging
from typing import Any

import httpx

from .db import session_scope
from .settings_store import get_section

log = logging.getLogger(__name__)

_OBSERVABLE_QUERY = """
query SearchObservable($value: String!, $types: [String!]) {
  stixCyberObservables(search: $value, types: $types, first: 5) {
    edges {
      node {
        id
        observable_value
        entity_type
        x_opencti_score
        x_opencti_description
        objectLabel { value }
        createdBy { name }
        objectMarking { definition }
        indicators(first: 5) {
          edges {
            node {
              name
              pattern_type
              x_opencti_score
              valid_from
              createdBy { name }
              objectLabel { value }
            }
          }
        }
        stixCoreRelationships(first: 10) {
          edges {
            node {
              relationship_type
              to {
                ... on BasicObject { id entity_type }
                ... on StixObject { representative { main } }
                ... on ThreatActor { name }
                ... on IntrusionSet { name }
                ... on Malware { name is_family }
                ... on Campaign { name }
                ... on AttackPattern { name x_mitre_id }
              }
            }
          }
        }
      }
    }
  }
}
"""

_INDICATOR_SEARCH = """
query SearchIndicator($value: String!) {
  indicators(search: $value, first: 5) {
    edges {
      node {
        name
        description
        pattern
        pattern_type
        x_opencti_score
        valid_from
        valid_until
        createdBy { name }
        objectLabel { value }
        objectMarking { definition }
        killChainPhases { phase_name kill_chain_name }
      }
    }
  }
}
"""

_TYPE_MAP = {
    "ip": ["IPv4-Addr", "IPv6-Addr"],
    "ipv4": ["IPv4-Addr"],
    "ipv6": ["IPv6-Addr"],
    "domain": ["Domain-Name"],
    "url": ["Url"],
    "hash": ["StixFile"],
    "file": ["StixFile"],
    "email": ["Email-Addr"],
}


def _settings() -> dict:
    with session_scope() as db:
        return get_section(db, "opencti")


def _graphql(query: str, variables: dict, settings: dict | None = None) -> dict:
    cfg = settings or _settings()
    url = (cfg.get("url") or "http://10.0.60.12:8080").rstrip("/") + "/graphql"
    token = cfg.get("token") or ""
    if not token:
        return {"error": "OpenCTI token not configured"}
    timeout = float(cfg.get("timeout_s", 15))
    try:
        resp = httpx.post(
            url,
            json={"query": query, "variables": variables},
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPStatusError as e:
        log.warning("OpenCTI HTTP %s: %s", e.response.status_code, e.response.text[:200])
        return {"error": f"HTTP {e.response.status_code}"}
    except Exception as e:
        log.warning("OpenCTI query failed: %s", e)
        return {"error": str(e)}


def _flatten_observable(node: dict) -> dict:
    indicators = []
    for edge in (node.get("indicators") or {}).get("edges") or []:
        ind = edge["node"]
        indicators.append({
            "name": ind.get("name"),
            "pattern_type": ind.get("pattern_type"),
            "score": ind.get("x_opencti_score"),
            "valid_from": ind.get("valid_from"),
            "source": (ind.get("createdBy") or {}).get("name"),
            "labels": [l["value"] for l in ind.get("objectLabel") or []],
        })
    relationships = []
    for edge in (node.get("stixCoreRelationships") or {}).get("edges") or []:
        rel = edge["node"]
        to = rel.get("to") or {}
        relationships.append({
            "type": rel.get("relationship_type"),
            "target_type": to.get("entity_type"),
            "target_name": to.get("name") or (to.get("representative") or {}).get("main", "")[:80],
            "mitre_id": to.get("x_mitre_id"),
        })
    return {
        "value": node.get("observable_value"),
        "type": node.get("entity_type"),
        "score": node.get("x_opencti_score"),
        "description": (node.get("x_opencti_description") or "")[:500],
        "labels": [l["value"] for l in node.get("objectLabel") or []],
        "source": (node.get("createdBy") or {}).get("name"),
        "tlp": [m["definition"] for m in node.get("objectMarking") or []],
        "indicators": indicators,
        "relationships": relationships,
    }


def search_observable(value: str, observable_type: str = "auto") -> dict:
    types = _TYPE_MAP.get(observable_type.lower()) if observable_type != "auto" else None
    variables: dict[str, Any] = {"value": value}
    if types:
        variables["types"] = types
    data = _graphql(_OBSERVABLE_QUERY, variables)
    if "error" in data:
        return data
    edges = (data.get("data") or {}).get("stixCyberObservables", {}).get("edges") or []
    results = [_flatten_observable(e["node"]) for e in edges]
    exact = [r for r in results if r["value"] == value]
    return {
        "query": value,
        "total_matches": len(results),
        "exact_match": exact[0] if exact else None,
        "results": results[:5],
    }


def search_indicator(value: str) -> dict:
    data = _graphql(_INDICATOR_SEARCH, {"value": value})
    if "error" in data:
        return data
    edges = (data.get("data") or {}).get("indicators", {}).get("edges") or []
    indicators = []
    for e in edges:
        n = e["node"]
        indicators.append({
            "name": n.get("name"),
            "pattern": (n.get("pattern") or "")[:200],
            "pattern_type": n.get("pattern_type"),
            "score": n.get("x_opencti_score"),
            "valid_from": n.get("valid_from"),
            "valid_until": n.get("valid_until"),
            "source": (n.get("createdBy") or {}).get("name"),
            "labels": [l["value"] for l in n.get("objectLabel") or []],
            "tlp": [m["definition"] for m in n.get("objectMarking") or []],
            "kill_chain": [{"phase": k["phase_name"], "chain": k["kill_chain_name"]}
                           for k in n.get("killChainPhases") or []],
        })
    return {"query": value, "total": len(indicators), "indicators": indicators[:5]}
