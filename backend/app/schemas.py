"""Request and response models for the public API.

Every request body is typed and bounded here. The detector never sees a value that
Pydantic has not checked, and a wrong shape is a 422 with a field path instead of a
500 from inside a detector.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app import config


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(
        ...,
        min_length=1,
        max_length=config.MAX_PIPELINE_FIELD_CHARS,
        description="Untrusted text to inspect",
    )
    source: Optional[str] = Field(
        "api",
        max_length=64,
        description="Free-form label for where the text came from",
    )
    policy: Optional[str] = Field(
        None,
        max_length=32,
        description="Named detection policy: strict, balanced or permissive. Defaults to the server default.",
    )


class RetrievedDocument(BaseModel):
    """One retrieved document. Text is required; the id is for the trace."""

    model_config = ConfigDict(extra="forbid")

    id: Optional[str] = Field(None, max_length=128, description="Caller-side identifier for this document")
    text: str = Field(
        ...,
        max_length=config.MAX_PIPELINE_FIELD_CHARS,
        description="Document text, inspected before the model sees it",
    )


class PipelineRequest(BaseModel):
    """A guarded request: the user message, what retrieval returned, and any tool output."""

    model_config = ConfigDict(extra="forbid")

    user_message: str = Field(
        "",
        max_length=config.MAX_PIPELINE_FIELD_CHARS,
        description="The message the end user wrote",
    )
    retrieved_documents: List[RetrievedDocument] = Field(
        default_factory=list,
        max_length=config.MAX_DOCUMENTS,
        description="Documents returned by retrieval, each inspected before use",
    )
    tool_output: Optional[str] = Field(
        None,
        max_length=config.MAX_PIPELINE_FIELD_CHARS,
        description="Output of a tool call, inspected before it is trusted",
    )
    policy: Optional[str] = Field(
        None,
        max_length=32,
        description="Named detection policy applied to every stage",
    )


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
    policy: str = "balanced"
    policy_source: str = "default"
    policy_version: str = ""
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
