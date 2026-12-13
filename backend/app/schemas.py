"""Request and response models for the public API."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=100000, description="Untrusted text to inspect")
    source: Optional[str] = Field("api", description="Free-form label for where the text came from")


class AnalyzeResponse(BaseModel):
    request_id: str
    decision: str
    score: float
    thresholds: Dict[str, float]
    scoring: Dict[str, Any]
    matches: List[Dict[str, Any]]
    heuristics: List[Dict[str, Any]]
    classifier: Dict[str, Any]
    categories: List[str]
    explanation: str
    text_length: int
    analyzed_length: int
    truncated: bool
    latency_ms: float
    detector_version: str
    rules_version: str
    enforcement: Dict[str, Any] = Field(default_factory=dict)
    logged: bool
    created_at: str
    redactions: List[Dict[str, Any]] = Field(default_factory=list)


class Event(BaseModel):
    id: int
    request_id: str
    created_at: str
    decision: str
    score: float
    text: str
    text_sha256: str
    source: str
    categories: List[str]
    signals: Dict[str, Any]
    explanation: str
    latency_ms: float
