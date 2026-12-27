"""IncidentLens, an evidence-first incident response agent."""

from .agent import IncidentAgent
from .loader import load_bundle

__all__ = ["IncidentAgent", "load_bundle"]
__version__ = "0.1.0"
