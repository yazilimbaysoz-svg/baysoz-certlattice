"""Baysöz Labs <baysozlabs@proton.me> — offline cert-manager conformance oracle."""

from .analyze import AnalysisOptions, Finding, analyze, analyze_text
from .catalog import RULES
from .version import PROJECT, REPOSITORY, VENDOR, __version__

__all__ = [
    "AnalysisOptions",
    "Finding",
    "PROJECT",
    "REPOSITORY",
    "RULES",
    "VENDOR",
    "__version__",
    "analyze",
    "analyze_text",
]
