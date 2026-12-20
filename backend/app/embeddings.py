"""Embedding service for RAG — vector embeddings of past cases via model API."""

import hashlib
import logging

import httpx
from sqlalchemy.orm import Session

from .db import session_scope, utcnow
from .models import Case, Finding
from .settings_store import get_section

log = logging.getLogger(__name__)

EMBED_DIM = 384


def _embed_via_api(texts: list[str], settings: dict) -> list[list[float]]:
    """Call OpenAI-compatible /v1/embeddings endpoint."""
    base_url = (settings.get("base_url") or "").rstrip("/")
    api_key = settings.get("api_key") or ""
    if not base_url:
        raise RuntimeError("No model base_url configured for embeddings")
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    resp = httpx.post(
        f"{base_url}/embeddings",
        json={"input": texts, "model": settings.get("embedding_model", "text-embedding-3-small")},
        headers=headers, timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    return [item["embedding"] for item in data["data"]]


def embed_text(text: str, db: Session = None) -> list[float]:
    """Generate embedding for text via configured model API."""
    if db is None:
        with session_scope() as _db:
            return embed_text(text, _db)
    settings = get_section(db, "model")
    vecs = _embed_via_api([text[:8000]], settings)
    return vecs[0]


def _text_for_case(case: Case) -> str:
    entities = ", ".join(e.get("value", "") for e in (case.entities or [])[:20])
    mitre = ", ".join(t.get("technique_id", "") for t in (case.mitre or [])[:10])
    return (f"Case: {case.title}\nSeverity: {case.severity}\nStatus: {case.status}\n"
            f"Summary: {(case.summary or '')[:1000]}\n"
            f"Entities: {entities}\nMITRE: {mitre}")


def _text_for_finding(finding: Finding) -> str:
    return f"Finding: {finding.title}\nAgent: {finding.agent}\n{(finding.body_md or '')[:2000]}"


def _text_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:32]


def embed_case(db: Session, case_id: str) -> int:
    """Generate/update embeddings for a case and its findings."""
    from .models import CaseEmbedding
    case = db.get(Case, case_id)
    if not case:
        return 0
    settings = get_section(db, "model")
    count = 0

    text = _text_for_case(case)
    h = _text_hash(text)
    existing = db.query(CaseEmbedding).filter_by(case_id=case_id, source_type="case", source_id=case_id).first()
    if not existing or existing.text_hash != h:
        vec = _embed_via_api([text[:8000]], settings)[0]
        if existing:
            existing.embedding = vec
            existing.text_hash = h
        else:
            db.add(CaseEmbedding(case_id=case_id, source_type="case", source_id=case_id,
                                  text_hash=h, embedding=vec))
        count += 1

    for f in db.query(Finding).filter_by(case_id=case_id).all():
        text = _text_for_finding(f)
        h = _text_hash(text)
        existing = db.query(CaseEmbedding).filter_by(source_type="finding", source_id=f.id).first()
        if not existing or existing.text_hash != h:
            vec = _embed_via_api([text[:8000]], settings)[0]
            if existing:
                existing.embedding = vec
                existing.text_hash = h
            else:
                db.add(CaseEmbedding(case_id=case_id, source_type="finding", source_id=f.id,
                                      text_hash=h, embedding=vec))
            count += 1

    db.flush()
    return count


def search_similar(db: Session, query_text: str, limit: int = 5, exclude_case_id: str = None) -> list[dict]:
    """Find cases most similar to the query text via cosine distance."""
    from .models import CaseEmbedding
    settings = get_section(db, "model")
    try:
        vec = _embed_via_api([query_text[:8000]], settings)[0]
    except Exception as e:
        log.warning("Embedding API call failed: %s", e)
        return []

    q = (db.query(CaseEmbedding, Case)
         .join(Case, Case.id == CaseEmbedding.case_id)
         .filter(CaseEmbedding.source_type == "case"))
    if exclude_case_id:
        q = q.filter(CaseEmbedding.case_id != exclude_case_id)
    q = q.order_by(CaseEmbedding.embedding.cosine_distance(vec)).limit(limit)

    results = []
    for emb, case in q.all():
        results.append({
            "case_id": f"INC-{case.number:04d}",
            "title": case.title,
            "severity": case.severity,
            "status": case.status,
            "summary": (case.summary or "")[:500],
            "entities_count": len(case.entities or []),
            "mitre": [t.get("technique_id") for t in (case.mitre or [])[:5]],
        })
    return results
