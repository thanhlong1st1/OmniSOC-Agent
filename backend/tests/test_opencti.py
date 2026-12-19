"""Tests for the OpenCTI GraphQL client (opencti_client.py)."""

from unittest.mock import MagicMock, patch

import httpx

from app.opencti_client import (
    _TYPE_MAP,
    _flatten_observable,
    _graphql,
    search_indicator,
    search_observable,
)

_CFG = {"url": "http://opencti.test:8080", "token": "test-token-abc", "timeout_s": 5}


def _mock_response(json_data, status_code=200):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.raise_for_status.return_value = None
    return resp


def _mock_error_response(status_code, text="error"):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.text = text
    resp.raise_for_status.side_effect = httpx.HTTPStatusError(
        message=f"HTTP {status_code}", request=MagicMock(), response=resp
    )
    return resp


# -- _graphql ------------------------------------------------------------------


@patch("app.opencti_client.httpx.post")
def test_graphql_sends_bearer_token(mock_post):
    mock_post.return_value = _mock_response({"data": {"about": {"version": "6.4.11"}}})
    result = _graphql("{ about { version } }", {}, _CFG)
    mock_post.assert_called_once()
    headers = mock_post.call_args.kwargs.get("headers") or mock_post.call_args[1].get("headers", {})
    assert headers["Authorization"] == "Bearer test-token-abc"
    assert result["data"]["about"]["version"] == "6.4.11"


@patch("app.opencti_client.httpx.post")
def test_graphql_no_token_returns_error(mock_post):
    result = _graphql("{ about }", {}, {"url": "http://x", "token": ""})
    assert result == {"error": "OpenCTI token not configured"}
    mock_post.assert_not_called()


@patch("app.opencti_client.httpx.post")
def test_graphql_http_401(mock_post):
    mock_post.return_value = _mock_error_response(401, "Unauthorized")
    result = _graphql("{ about }", {}, _CFG)
    assert result == {"error": "HTTP 401"}


@patch("app.opencti_client.httpx.post")
def test_graphql_timeout(mock_post):
    mock_post.side_effect = httpx.ConnectTimeout("timed out")
    result = _graphql("{ about }", {}, _CFG)
    assert "error" in result
    assert "timed out" in result["error"]


# -- _flatten_observable -------------------------------------------------------


def test_flatten_observable_full():
    node = {
        "observable_value": "185.220.101.47",
        "entity_type": "IPv4-Addr",
        "x_opencti_score": 85,
        "x_opencti_description": "Known Tor exit node",
        "objectLabel": [{"value": "tor"}, {"value": "malicious"}],
        "createdBy": {"name": "AlienVault"},
        "objectMarking": [{"definition": "TLP:AMBER"}],
        "indicators": {
            "edges": [
                {
                    "node": {
                        "name": "185.220.101.47",
                        "pattern_type": "stix",
                        "x_opencti_score": 80,
                        "valid_from": "2026-01-01",
                        "createdBy": {"name": "CISA"},
                        "objectLabel": [{"value": "kev"}],
                    }
                }
            ]
        },
        "stixCoreRelationships": {
            "edges": [
                {
                    "node": {
                        "relationship_type": "indicates",
                        "to": {
                            "id": "ta-1",
                            "entity_type": "Threat-Actor-Group",
                            "name": "APT29",
                            "x_mitre_id": None,
                        },
                    }
                },
                {
                    "node": {
                        "relationship_type": "related-to",
                        "to": {
                            "id": "ap-1",
                            "entity_type": "Attack-Pattern",
                            "name": "Spearphishing Attachment",
                            "x_mitre_id": "T1566.001",
                        },
                    }
                },
            ]
        },
    }
    flat = _flatten_observable(node)
    assert flat["value"] == "185.220.101.47"
    assert flat["type"] == "IPv4-Addr"
    assert flat["score"] == 85
    assert flat["description"] == "Known Tor exit node"
    assert flat["labels"] == ["tor", "malicious"]
    assert flat["source"] == "AlienVault"
    assert flat["tlp"] == ["TLP:AMBER"]
    assert len(flat["indicators"]) == 1
    assert flat["indicators"][0]["source"] == "CISA"
    assert flat["indicators"][0]["labels"] == ["kev"]
    assert len(flat["relationships"]) == 2
    assert flat["relationships"][0]["target_name"] == "APT29"
    assert flat["relationships"][1]["mitre_id"] == "T1566.001"


def test_flatten_observable_empty():
    node = {"observable_value": "1.2.3.4", "entity_type": "IPv4-Addr", "x_opencti_score": None,
            "x_opencti_description": None, "objectLabel": None, "createdBy": None, "objectMarking": None,
            "indicators": None, "stixCoreRelationships": None}
    flat = _flatten_observable(node)
    assert flat["value"] == "1.2.3.4"
    assert flat["score"] is None
    assert flat["labels"] == []
    assert flat["indicators"] == []
    assert flat["relationships"] == []


def test_flatten_observable_representative_fallback():
    node = {"observable_value": "x", "entity_type": "Artifact", "x_opencti_score": None,
            "x_opencti_description": None, "objectLabel": [], "createdBy": None, "objectMarking": [],
            "indicators": {"edges": []},
            "stixCoreRelationships": {"edges": [{"node": {
                "relationship_type": "related-to",
                "to": {"id": "a1", "entity_type": "Artifact", "representative": {"main": "abc123hash"}}
            }}]}}
    flat = _flatten_observable(node)
    assert flat["relationships"][0]["target_name"] == "abc123hash"


# -- _TYPE_MAP -----------------------------------------------------------------


def test_type_map_resolves_common_types():
    assert _TYPE_MAP["ip"] == ["IPv4-Addr", "IPv6-Addr"]
    assert _TYPE_MAP["domain"] == ["Domain-Name"]
    assert _TYPE_MAP["hash"] == ["StixFile"]
    assert _TYPE_MAP["email"] == ["Email-Addr"]
    assert _TYPE_MAP["url"] == ["Url"]


# -- search_observable ---------------------------------------------------------


@patch("app.opencti_client._graphql")
def test_search_observable_exact_match(mock_gql):
    mock_gql.return_value = {"data": {"stixCyberObservables": {"edges": [
        {"node": {"observable_value": "1.2.3.4", "entity_type": "IPv4-Addr", "x_opencti_score": 70,
                  "x_opencti_description": "", "objectLabel": [], "createdBy": {"name": "OTX"},
                  "objectMarking": [], "indicators": {"edges": []}, "stixCoreRelationships": {"edges": []}}}
    ]}}}
    result = search_observable("1.2.3.4", "ip")
    assert result["total_matches"] == 1
    assert result["exact_match"]["value"] == "1.2.3.4"
    assert result["exact_match"]["score"] == 70
    # Verify types were passed to _graphql
    call_vars = mock_gql.call_args[0][1]
    assert call_vars["types"] == ["IPv4-Addr", "IPv6-Addr"]


@patch("app.opencti_client._graphql")
def test_search_observable_no_results(mock_gql):
    mock_gql.return_value = {"data": {"stixCyberObservables": {"edges": []}}}
    result = search_observable("nonexistent.example.com", "domain")
    assert result["total_matches"] == 0
    assert result["exact_match"] is None
    assert result["results"] == []


@patch("app.opencti_client._graphql")
def test_search_observable_auto_type(mock_gql):
    mock_gql.return_value = {"data": {"stixCyberObservables": {"edges": []}}}
    search_observable("1.2.3.4", "auto")
    call_vars = mock_gql.call_args[0][1]
    assert "types" not in call_vars


@patch("app.opencti_client._graphql")
def test_search_observable_graphql_error(mock_gql):
    mock_gql.return_value = {"error": "HTTP 500"}
    result = search_observable("1.2.3.4")
    assert result == {"error": "HTTP 500"}


# -- search_indicator ----------------------------------------------------------


@patch("app.opencti_client._graphql")
def test_search_indicator_with_kill_chain(mock_gql):
    mock_gql.return_value = {"data": {"indicators": {"edges": [
        {"node": {
            "name": "Gafgyt_hash", "description": "Gafgyt botnet indicator",
            "pattern": "[file:hashes.MD5 = 'abc123']", "pattern_type": "stix",
            "x_opencti_score": 50, "valid_from": "2026-01-01", "valid_until": "2027-01-01",
            "createdBy": {"name": "AlienVault"}, "objectLabel": [{"value": "botnet"}],
            "objectMarking": [{"definition": "TLP:CLEAR"}],
            "killChainPhases": [
                {"phase_name": "installation", "kill_chain_name": "lockheed-martin-cyber-kill-chain"},
                {"phase_name": "command-and-control", "kill_chain_name": "lockheed-martin-cyber-kill-chain"},
            ],
        }}
    ]}}}
    result = search_indicator("Gafgyt")
    assert result["total"] == 1
    ind = result["indicators"][0]
    assert ind["name"] == "Gafgyt_hash"
    assert ind["score"] == 50
    assert ind["source"] == "AlienVault"
    assert ind["labels"] == ["botnet"]
    assert ind["tlp"] == ["TLP:CLEAR"]
    assert len(ind["kill_chain"]) == 2
    assert ind["kill_chain"][0] == {"phase": "installation", "chain": "lockheed-martin-cyber-kill-chain"}


@patch("app.opencti_client._graphql")
def test_search_indicator_graphql_error(mock_gql):
    mock_gql.return_value = {"error": "HTTP 401"}
    result = search_indicator("test")
    assert result == {"error": "HTTP 401"}


@patch("app.opencti_client._graphql")
def test_search_indicator_empty(mock_gql):
    mock_gql.return_value = {"data": {"indicators": {"edges": []}}}
    result = search_indicator("nonexistent_malware")
    assert result["total"] == 0
    assert result["indicators"] == []
