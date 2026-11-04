"""Temporal sliding-window campaign burst correlation using locality-sensitive MinHash."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import numpy as np
from datasketch import MinHash
from pydantic import BaseModel, Field

from brutechain.schemas import ReleaseArtifact
from brutechain.upstream.diff_extractor import TransitionVector


class BurstCluster(BaseModel):
    """Cluster of correlated releases identified within a sliding temporal window."""
    target_package: str
    target_version: str
    burst_size: int
    max_jaccard: float
    mean_jaccard: float
    correlated_packages: List[str] = Field(default_factory=list)
    p_mal: float


class CampaignBurstCorrelator:
    """Sliding-window MinHash burst correlator for cross-package campaign detection."""

    def __init__(
        self,
        delta_w_hours: float = 48.0,
        similarity_threshold: float = 0.80,
        num_perm: int = 64,
    ) -> None:
        self.delta_w = timedelta(hours=delta_w_hours)
        self.similarity_threshold = similarity_threshold
        self.num_perm = num_perm

    def _generate_minhash(self, artifact: ReleaseArtifact) -> MinHash:
        """Constructs a MinHash signature over script entries and AST code tokens."""
        m = MinHash(num_perm=self.num_perm)
        # Ingest manifest scripts
        for script_name, script_content in artifact.scripts.items():
            token = f"script:{script_name}:{script_content}"
            m.update(token.encode("utf-8"))
        # Ingest AST code tokens
        for token in artifact.code_tokens:
            m.update(f"ast:{token}".encode("utf-8"))
        # Ingest author/campaign tokens if present
        if artifact.author_id:
            m.update(f"author:{artifact.author_id}".encode("utf-8"))
        return m

    def correlate(
        self,
        target_artifact: ReleaseArtifact,
        candidate_pool: List[ReleaseArtifact],
        t_cutoff: datetime,
        diff_vector: Optional[TransitionVector] = None,
    ) -> BurstCluster:
        """Correlates a target release against temporal window candidates under t_cutoff.
        
        Enforces that candidate releases satisfy:
        (t_cutoff - delta_w) <= published_at <= t_cutoff.
        """
        # Strict temporal window filtering
        window_start = t_cutoff - self.delta_w
        window_candidates = [
            art
            for art in candidate_pool
            if (art.published_at <= t_cutoff)
            and (art.published_at >= window_start)
            and (art.package_name != target_artifact.package_name)
        ]

        target_mh = self._generate_minhash(target_artifact)
        similarities: List[Tuple[str, float]] = []

        for candidate in window_candidates:
            cand_mh = self._generate_minhash(candidate)
            jaccard = float(target_mh.jaccard(cand_mh))
            if jaccard >= self.similarity_threshold:
                similarities.append((f"{candidate.package_name}@{candidate.version}", jaccard))

        burst_size = len(similarities)
        if burst_size > 0:
            jaccard_scores = [sim for _, sim in similarities]
            max_jaccard = float(max(jaccard_scores))
            mean_jaccard = float(np.mean(jaccard_scores))
            correlated_packages = [pkg for pkg, _ in similarities]
        else:
            max_jaccard = 0.0
            mean_jaccard = 0.0
            correlated_packages = []

        # Compute composite anomaly score P_mal
        p_mal = self._compute_composite_score(
            target_artifact=target_artifact,
            diff_vector=diff_vector,
            burst_size=burst_size,
            max_jaccard=max_jaccard,
        )

        return BurstCluster(
            target_package=target_artifact.package_name,
            target_version=target_artifact.version,
            burst_size=burst_size,
            max_jaccard=max_jaccard,
            mean_jaccard=mean_jaccard,
            correlated_packages=correlated_packages,
            p_mal=p_mal,
        )

    def _compute_composite_score(
        self,
        target_artifact: ReleaseArtifact,
        diff_vector: Optional[TransitionVector],
        burst_size: int,
        max_jaccard: float,
    ) -> float:
        """Blends within-package transition signals with cross-package burst anomalies."""
        # Differential component
        diff_score = 0.10
        if diff_vector:
            if diff_vector.has_install_hook:
                diff_score += 0.40
            if diff_vector.sensitive_api_intro:
                diff_score += 0.35
            if diff_vector.author_change:
                diff_score += 0.20
            if diff_vector.entropy_shift > 1.5:
                diff_score += 0.25
            if diff_vector.has_new_transitive_dep:
                diff_score += 0.15

        # Burst correlation component
        burst_score = 0.0
        if burst_size >= 3:
            burst_score += 0.50
        elif burst_size >= 1:
            burst_score += 0.30

        burst_score += 0.40 * max_jaccard

        # Combined logistic weighting
        linear_comb = 0.55 * diff_score + 0.45 * burst_score
        # Baseline logistic sigmoid
        p_mal = 1.0 / (1.0 + np.exp(-4.0 * (linear_comb - 0.45)))
        return float(np.clip(p_mal, 0.01, 0.99))
