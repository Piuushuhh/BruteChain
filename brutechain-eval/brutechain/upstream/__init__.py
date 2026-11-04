"""Upstream package release and campaign feature extractors."""

from .diff_extractor import TransitionVectorExtractor, TransitionVector
from .burst_correlator import CampaignBurstCorrelator

__all__ = ["TransitionVectorExtractor", "TransitionVector", "CampaignBurstCorrelator"]
