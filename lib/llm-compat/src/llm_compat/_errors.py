class CompatConfigError(Exception):
    """Raised when the compatibility layer is misconfigured."""


class ReplayExhaustedError(Exception):
    """Raised when the replay queue runs out of entries before the code finishes."""


class ReplayMismatchError(Exception):
    """Raised when the replayed request does not match the recorded request."""
