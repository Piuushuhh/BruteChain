"""Trigger-conditioned downstream reachability and triage prioritization."""

from __future__ import annotations

from typing import Dict, Optional
from pydantic import BaseModel

from brutechain.schemas import (
    ConsumerSnapshot,
    ExposureState,
    ReleaseArtifact,
    TriagePriority,
    TriggerMode,
)
from brutechain.downstream.window_resolver import EphemeralWindowResolver


class TriageEvaluation(BaseModel):
    """Result of trigger-conditioned downstream triage evaluation."""
    repo_id: str
    package_name: str
    target_version: str
    exposure_state: ExposureState
    trigger_mode: TriggerMode
    p_anomaly: float
    state_weight: float
    reachability_weight: float
    s_triage: float
    priority: TriagePriority


class TriggerConditionedTriage:
    """Computes trigger-conditioned reachability and unified triage priority score."""

    STATE_WEIGHTS: Dict[ExposureState, float] = {
        ExposureState.CONFIRMED_LOCK: 1.00,
        ExposureState.WINDOW_EXPOSED: 0.85,
        ExposureState.LATENT_RANGE: 0.35,
        ExposureState.UNEXPOSED: 0.00,
    }

    TRIGGER_MULTIPLIERS: Dict[TriggerMode, float] = {
        TriggerMode.HOOK: 1.00,
        TriggerMode.IMPORT: 0.90,
        TriggerMode.CALL: 0.70,
    }

    @classmethod
    def infer_trigger_mode(cls, artifact: ReleaseArtifact) -> TriggerMode:
        """Determines the primary execution vector of the release artifact."""
        if artifact.trigger_mode is not None:
            return artifact.trigger_mode

        # Check for installation lifecycle scripts
        hook_names = {"preinstall", "install", "postinstall", "prepublish", "prepack"}
        if any(h in artifact.scripts for h in hook_names):
            return TriggerMode.HOOK

        # Check for top-level code execution tokens or self-executing IIFE
        top_level_indicators = {"IIFE", "globalThis", "process.env", "eval", "execSync"}
        if any(tok in top_level_indicators for tok in artifact.code_tokens):
            return TriggerMode.IMPORT

        return TriggerMode.CALL

    @classmethod
    def evaluate_reachability(
        cls,
        consumer: ConsumerSnapshot,
        package_name: str,
        trigger_mode: TriggerMode,
    ) -> float:
        """Computes trigger-conditioned reachability weight W_tau."""
        if trigger_mode == TriggerMode.HOOK:
            # Lifecycle hook: executes during npm install unless explicitly ignored
            if consumer.has_ignore_scripts:
                return 0.05
            return 1.00

        elif trigger_mode == TriggerMode.IMPORT:
            # Top-level import: reached if imported anywhere in application
            if package_name in consumer.imported_modules:
                return 1.00
            # Check wildcard / namespace imports
            if any(mod.startswith(f"{package_name}/") for mod in consumer.imported_modules):
                return 1.00
            return 0.05

        elif trigger_mode == TriggerMode.CALL:
            # Functional call: requires function-level reachability
            if any(fn.startswith(f"{package_name}.") for fn in consumer.called_functions):
                return 1.00
            return 0.02

        return 0.05

    @classmethod
    def compute_triage_score(
        cls,
        consumer: ConsumerSnapshot,
        target_artifact: ReleaseArtifact,
        exposure_state: ExposureState,
        p_anomaly: float,
    ) -> TriageEvaluation:
        """Computes the unified triage score S_triage = P_anomaly * Omega(State) * W_tau."""
        pkg_name = target_artifact.package_name
        trigger_mode = cls.infer_trigger_mode(target_artifact)

        state_weight = cls.STATE_WEIGHTS.get(exposure_state, 0.00)
        reachability_weight = cls.evaluate_reachability(
            consumer=consumer,
            package_name=pkg_name,
            trigger_mode=trigger_mode,
        )

        trigger_multiplier = cls.TRIGGER_MULTIPLIERS.get(trigger_mode, 0.70)
        effective_reachability = reachability_weight * trigger_multiplier

        s_triage = float(p_anomaly * state_weight * effective_reachability)

        # Classify triage priority tier
        if s_triage >= 0.70:
            priority = TriagePriority.EMERGENCY
        elif s_triage >= 0.40:
            priority = TriagePriority.HIGH
        elif s_triage >= 0.15:
            priority = TriagePriority.MEDIUM
        else:
            priority = TriagePriority.LOW

        return TriageEvaluation(
            repo_id=consumer.repo_id,
            package_name=pkg_name,
            target_version=target_artifact.version,
            exposure_state=exposure_state,
            trigger_mode=trigger_mode,
            p_anomaly=float(p_anomaly),
            state_weight=float(state_weight),
            reachability_weight=float(reachability_weight),
            s_triage=float(s_triage),
            priority=priority,
        )
