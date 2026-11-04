"""Pydantic v2 data schemas enforcing temporal non-leakage and strictly typed abstractions."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Set
from pydantic import BaseModel, Field, model_validator


class TriggerMode(str, Enum):
    """Execution vector trigger taxonomy."""
    HOOK = "HOOK"
    IMPORT = "IMPORT"
    CALL = "CALL"


class ExposureState(str, Enum):
    """Mutually exclusive downstream exposure operational states."""
    CONFIRMED_LOCK = "CONFIRMED_LOCK"
    WINDOW_EXPOSED = "WINDOW_EXPOSED"
    LATENT_RANGE = "LATENT_RANGE"
    UNEXPOSED = "UNEXPOSED"


class TriagePriority(str, Enum):
    """Operational triage priority tier."""
    EMERGENCY = "EMERGENCY"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ReleaseArtifact(BaseModel):
    """Immutable release artifact representation in the package registry."""
    package_name: str
    version: str
    published_at: datetime
    takedown_at: Optional[datetime] = None
    observed_at: datetime
    scripts: Dict[str, str] = Field(default_factory=dict)
    dependencies: Dict[str, str] = Field(default_factory=dict)
    dev_dependencies: Dict[str, str] = Field(default_factory=dict)
    code_tokens: List[str] = Field(default_factory=list)
    byte_entropy: float = 0.0
    author_id: str = ""
    is_malicious: bool = False
    campaign_id: Optional[str] = None
    trigger_mode: Optional[TriggerMode] = None


class ConsumerSnapshot(BaseModel):
    """Downstream consumer repository build and dependency state snapshot."""
    repo_id: str
    manifest_dependencies: Dict[str, str] = Field(default_factory=dict)
    lockfile_dependencies: Dict[str, str] = Field(default_factory=dict)
    lockfile_timestamp: Optional[datetime] = None
    build_timestamps: List[datetime] = Field(default_factory=list)
    has_ignore_scripts: bool = False
    imported_modules: Set[str] = Field(default_factory=set)
    called_functions: Set[str] = Field(default_factory=set)
    observed_at: datetime


class AdvisoryRecord(BaseModel):
    """Public security advisory record (e.g. GHSA / OSV / CVE)."""
    advisory_id: str
    package_name: str
    affected_versions: List[str]
    published_at: datetime
    observed_at: datetime
    cvss_score: float = 0.0
    summary: str = ""


class CutoffEvaluationContext(BaseModel):
    """Strict cutoff-constrained evaluation context guaranteeing zero temporal lookahead leakage.
    
    Any artifact, consumer snapshot, or advisory with observed_at > t_cutoff will trigger
    an explicit Temporal Leakage ValueError.
    """
    t_cutoff: datetime
    artifacts: List[ReleaseArtifact] = Field(default_factory=list)
    consumers: List[ConsumerSnapshot] = Field(default_factory=list)
    advisories: List[AdvisoryRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def verify_temporal_non_leakage(self) -> CutoffEvaluationContext:
        """Enforces that all attached state records satisfy t_observed <= t_cutoff."""
        for art in self.artifacts:
            if art.observed_at > self.t_cutoff:
                raise ValueError(
                    f"Temporal Leakage Detected: Artifact timestamp ({art.observed_at.isoformat()}) "
                    f"exceeds t_cutoff ({self.t_cutoff.isoformat()}) for {art.package_name}@{art.version}"
                )
        for con in self.consumers:
            if con.observed_at > self.t_cutoff:
                raise ValueError(
                    f"Temporal Leakage Detected: Consumer timestamp ({con.observed_at.isoformat()}) "
                    f"exceeds t_cutoff ({self.t_cutoff.isoformat()}) for {con.repo_id}"
                )
        for adv in self.advisories:
            if adv.observed_at > self.t_cutoff:
                raise ValueError(
                    f"Temporal Leakage Detected: Advisory timestamp ({adv.observed_at.isoformat()}) "
                    f"exceeds t_cutoff ({self.t_cutoff.isoformat()}) for {adv.advisory_id}"
                )
        return self
