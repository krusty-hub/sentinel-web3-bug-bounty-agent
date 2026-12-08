"""SENTINEL: multi-agent Web3 bug bounty researcher.

Eight agents (Orchestrator, RECON, MAPPER, WEB2 Hunter, WEB3 Hunter,
VALIDATOR, REPORTER, MEMORY) communicating only through the Target
Intelligence Graph. Stdlib-only core.
"""

__version__ = "2.0.0"

from .models import Finding, Hypothesis
from .scope import Scope, ScopeViolation, parse_scope_file, parse_scope_text
from .tig import TIG

__all__ = [
    "Finding", "Hypothesis", "Scope", "ScopeViolation", "TIG",
    "parse_scope_file", "parse_scope_text", "__version__",
]
