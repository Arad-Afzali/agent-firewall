"""Optional prompt-injection scoring sidecar for afw (ARCHITECTURE section 12)."""

from afw_sidecar.model import DEFAULT_MODEL_ID, Scorer, TransformersScorer
from afw_sidecar.server import create_app

__all__ = [
    "DEFAULT_MODEL_ID",
    "Scorer",
    "TransformersScorer",
    "create_app",
]
