"""Deterministic resolution replay across ephemeral registry exposure windows."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional, Tuple
from brutechain.schemas import ConsumerSnapshot, ExposureState, ReleaseArtifact


def parse_semver(v_str: str) -> Tuple[int, int, int]:
    """Extracts major, minor, patch integers from standard semver string."""
    cleaned = re.sub(r"^[^\d]*", "", v_str).split("-")[0]
    parts = cleaned.split(".")
    try:
        major = int(parts[0]) if len(parts) > 0 else 0
        minor = int(parts[1]) if len(parts) > 1 else 0
        patch = int(parts[2]) if len(parts) > 2 else 0
        return major, minor, patch
    except (ValueError, IndexError):
        return 0, 0, 0


def semver_satisfies(version_str: str, constraint_str: str) -> bool:
    """Evaluates whether version_str satisfies a basic npm-style semantic version constraint."""
    constraint_str = constraint_str.strip()
    if constraint_str in ("*", "latest", "x"):
        return True

    v_maj, v_min, v_pat = parse_semver(version_str)

    if constraint_str.startswith("^"):
        # Caret range: allows changes that do not modify the left-most non-zero digit
        c_maj, c_min, c_pat = parse_semver(constraint_str[1:])
        if c_maj > 0:
            return (v_maj == c_maj) and ((v_min > c_min) or (v_min == c_min and v_pat >= c_pat))
        elif c_min > 0:
            return (v_maj == 0) and (v_min == c_min) and (v_pat >= c_pat)
        else:
            return (v_maj == 0) and (v_min == 0) and (v_pat == c_pat)

    elif constraint_str.startswith("~"):
        # Tilde range: allows patch-level changes if minor is specified
        c_maj, c_min, c_pat = parse_semver(constraint_str[1:])
        return (v_maj == c_maj) and (v_min == c_min) and (v_pat >= c_pat)

    elif constraint_str.startswith(">="):
        c_maj, c_min, c_pat = parse_semver(constraint_str[2:])
        return (v_maj, v_min, v_pat) >= (c_maj, c_min, c_pat)

    else:
        # Exact match or bare version
        c_maj, c_min, c_pat = parse_semver(constraint_str)
        return (v_maj, v_min, v_pat) == (c_maj, c_min, c_pat)


class EphemeralWindowResolver:
    """Deterministic replay engine reconstructing consumer exposure states."""

    @classmethod
    def resolve_exposure(
        cls,
        consumer: ConsumerSnapshot,
        target_artifact: ReleaseArtifact,
        t_cutoff: datetime,
    ) -> ExposureState:
        """Determines the exact operational exposure state of a consumer repository.
        
        Evaluates the ephemeral interval:
        I_ephemeral = [t_pub, min(t_takedown, t_cutoff)]
        """
        pkg_name = target_artifact.package_name
        target_ver = target_artifact.version

        if target_artifact.observed_at > t_cutoff or target_artifact.published_at > t_cutoff:
            raise ValueError("Target release was not available at the evaluation cutoff")
        if consumer.observed_at > t_cutoff:
            raise ValueError("Consumer snapshot was not available at the evaluation cutoff")

        # 1. Check Confirmed-Lock: lockfile explicitly pins the compromised version
        pinned_ver = consumer.lockfile_dependencies.get(pkg_name)
        if pinned_ver == target_ver:
            lock_time = consumer.lockfile_timestamp
            if lock_time is not None and target_artifact.published_at <= lock_time <= t_cutoff:
                return ExposureState.CONFIRMED_LOCK

        # Check if manifest declares the dependency at all
        manifest_constraint = consumer.manifest_dependencies.get(pkg_name)
        if not manifest_constraint:
            return ExposureState.UNEXPOSED

        # Evaluate if the constraint admits target_ver
        if not semver_satisfies(target_ver, manifest_constraint):
            return ExposureState.UNEXPOSED

        # 2. Check Window-Exposed: CI build occurred during ephemeral window
        t_pub = target_artifact.published_at
        if target_artifact.takedown_at:
            t_takedown_effective = min(target_artifact.takedown_at, t_cutoff)
        else:
            t_takedown_effective = t_cutoff

        # Any build that executed while the package was active on the registry
        for t_build in consumer.build_timestamps:
            if (t_pub <= t_build <= t_takedown_effective) and (t_build <= t_cutoff):
                return ExposureState.WINDOW_EXPOSED

        # 3. Check Latent-Range: constraint permits target_ver, but no build during window
        return ExposureState.LATENT_RANGE
