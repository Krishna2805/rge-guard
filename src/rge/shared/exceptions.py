"""Custom exception hierarchy for RGE."""


class GovernanceError(Exception):
    """Base exception for all RGE errors."""
    pass


class ValidationError(GovernanceError):
    """Raised when input validation fails on a shared data structure."""
    pass


class PolicyLoadError(GovernanceError):
    """Raised when a policy file cannot be loaded or parsed."""
    pass


class ContextBuildError(GovernanceError):
    """Raised when a governance context cannot be constructed (kept for API compatibility)."""
    pass


class EnforcementError(GovernanceError):
    """Raised when a policy decision cannot be enforced (kept for API compatibility)."""
    pass
