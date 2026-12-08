"""SENTINEL v1: scope-safe Web3 bug bounty analysis foundation."""

__version__ = "1.0.0"

from .models import Finding, Hypothesis
from .scope import Scope, ScopeViolation, parse_scope_file, parse_scope_text
from .tig import TIG

__all__ = [
    "Finding", "Hypothesis", "Scope", "ScopeViolation", "TIG",
    "parse_scope_file", "parse_scope_text", "__version__",
]
