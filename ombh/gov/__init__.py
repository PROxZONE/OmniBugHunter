"""Government and public-sector mode: permission gate, gentle limits, program catalog and compliance mapping."""

from .policy import Limits, effective_limits, is_government_host

__all__ = ["Limits", "effective_limits", "is_government_host"]
