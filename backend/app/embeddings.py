"""Embedding service for RAG — vector embeddings of past cases via local fastembed."""

import hashlib
import logging
from typing import Optional

from sqlalchemy.orm import Session

from .db import session_scope, utcnow
from .models import Case, Finding
from .settings_store import get_section

log = logging.getLogger(__name__)

EMBED_DIM = 384
_model = None


def _get_model():
    global _model
    if _model is None:
        from fastembed import TextEmbedding
        _model = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
        log.info("Loaded embedding model BAAI/bge-small-en-v1.5 (384 dims)")
    return _model


def _embed_local(texts: list[str]) -> list[list[float]]:
    """Embed texts using local fastembed model."""
    model = _get_model()
    return [vec.tolist() for vec in model.embed(texts)]


def embed_text(text: str, db: Session = None) -> list[float]:
    """Generate embedding for text via local model."""
    vecs = _embed_local([text[:8000]])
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
    rag_cfg = get_section(db, "rag")
    if not rag_cfg.get("enabled", True):
        return 0
    case = db.get(Case, case_id)
    if not case:
        return 0
    count = 0

    text = _text_for_case(case)
    h = _text_hash(text)
    existing = db.query(CaseEmbedding).filter_by(case_id=case_id, source_type="case", source_id=case_id).first()
    if not existing or existing.text_hash != h:
        vec = _embed_local([text[:8000]])[0]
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
            vec = _embed_local([text[:8000]])[0]
            if existing:
                existing.embedding = vec
                existing.text_hash = h
            else:
                db.add(CaseEmbedding(case_id=case_id, source_type="finding", source_id=f.id,
                                      text_hash=h, embedding=vec))
            count += 1

    db.flush()
    log.info("Embedded case %s: %d vectors", case_id, count)
    return count


def search_similar(db: Session, query_text: str, limit: int = 5, exclude_case_id: str = None) -> list[dict]:
    """Find cases most similar to the query text via cosine distance."""
    from .models import CaseEmbedding
    rag_cfg = get_section(db, "rag")
    if not rag_cfg.get("enabled", True):
        return []
    try:
        vec = _embed_local([query_text[:8000]])[0]
    except Exception as e:
        log.warning("Embedding failed: %s", e)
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
