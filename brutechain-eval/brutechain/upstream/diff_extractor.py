"""Extraction of within-package consecutive version transition vectors."""

from __future__ import annotations

from typing import List, Optional
import numpy as np
from pydantic import BaseModel

from brutechain.schemas import ReleaseArtifact


class TransitionVector(BaseModel):
    """Extracted differential feature vector between consecutive versions."""
    package_name: str
    from_version: Optional[str]
    to_version: str
    has_install_hook: bool
    has_new_transitive_dep: bool
    entropy_shift: float
    dormancy_delta_seconds: float
    author_change: bool
    ast_token_delta: float
    sensitive_api_intro: bool

    def to_numpy(self) -> np.ndarray:
        """Converts the differential vector into a normalized numerical array."""
        return np.array([
            1.0 if self.has_install_hook else 0.0,
            1.0 if self.has_new_transitive_dep else 0.0,
            float(self.entropy_shift),
            min(float(self.dormancy_delta_seconds) / 86400.0, 365.0) / 365.0,  # normalized by year
            1.0 if self.author_change else 0.0,
            float(np.clip(self.ast_token_delta, 0.0, 5.0)),
            1.0 if self.sensitive_api_intro else 0.0,
        ], dtype=np.float64)


class TransitionVectorExtractor:
    """Computes the transition differential phi_diff between v_{k-1} and v_k."""

    LIFECYCLE_HOOKS = {
        "preinstall",
        "install",
        "postinstall",
        "prepublish",
        "prepublishOnly",
        "prepack",
        "postpack",
    }

    SENSITIVE_API_KEYWORDS = {
        "child_process",
        "exec",
        "spawn",
        "execSync",
        "eval",
        "Function",
        "fs.writeFile",
        "net.connect",
        "http.request",
        "dns.resolve",
        "process.env",
    }

    @classmethod
    def compute_diff(
        cls,
        curr_release: ReleaseArtifact,
        prev_release: Optional[ReleaseArtifact] = None,
    ) -> TransitionVector:
        """Extracts the transition differential vector phi_diff(v_{k-1}, v_k)."""
        curr_scripts = set(curr_release.scripts.keys())
        prev_scripts = set(prev_release.scripts.keys()) if prev_release else set()
        new_scripts = curr_scripts - prev_scripts
        has_install_hook = bool(new_scripts & cls.LIFECYCLE_HOOKS)

        # Check dependencies addition
        curr_deps = set(curr_release.dependencies.keys())
        prev_deps = set(prev_release.dependencies.keys()) if prev_release else set()
        new_deps = curr_deps - prev_deps
        has_new_transitive_dep = len(new_deps) > 0

        # Byte entropy shift
        prev_entropy = prev_release.byte_entropy if prev_release else 0.0
        entropy_shift = curr_release.byte_entropy - prev_entropy

        # Dormancy delta (seconds between previous and current release)
        if prev_release:
            dormancy_delta = max(
                0.0,
                (curr_release.published_at - prev_release.published_at).total_seconds(),
            )
            author_change = (
                bool(curr_release.author_id)
                and bool(prev_release.author_id)
                and (curr_release.author_id != prev_release.author_id)
            )
        else:
            dormancy_delta = 0.0
            author_change = False

        # AST token delta ratio
        curr_tokens = set(curr_release.code_tokens)
        prev_tokens = set(prev_release.code_tokens) if prev_release else set()
        if len(prev_tokens) > 0:
            token_diff_count = len(curr_tokens - prev_tokens)
            ast_token_delta = token_diff_count / float(len(prev_tokens))
        else:
            ast_token_delta = 1.0 if len(curr_tokens) > 0 else 0.0

        # Sensitive API introduction
        curr_sensitive = any(
            any(k in token for k in cls.SENSITIVE_API_KEYWORDS)
            for token in curr_release.code_tokens
        )
        prev_sensitive = (
            any(
                any(k in token for k in cls.SENSITIVE_API_KEYWORDS)
                for token in prev_release.code_tokens
            )
            if prev_release
            else False
        )
        sensitive_api_intro = curr_sensitive and not prev_sensitive

        return TransitionVector(
            package_name=curr_release.package_name,
            from_version=prev_release.version if prev_release else None,
            to_version=curr_release.version,
            has_install_hook=has_install_hook,
            has_new_transitive_dep=has_new_transitive_dep,
            entropy_shift=float(entropy_shift),
            dormancy_delta_seconds=float(dormancy_delta),
            author_change=author_change,
            ast_token_delta=float(ast_token_delta),
            sensitive_api_intro=sensitive_api_intro,
        )
