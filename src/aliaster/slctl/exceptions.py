"""Errors raised by slctl. Messages must never include the API key."""


class SlctlError(Exception):
    """Base error for slctl."""


class ConfigError(SlctlError):
    """Missing or invalid configuration."""


class PolicyError(SlctlError):
    """Domain allowlist or readonly policy violation."""


class NotFoundError(SlctlError):
    """Requested alias was not found."""


class APIError(SlctlError):
    """SimpleLogin API returned an error response."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(f"SimpleLogin API {status_code}: {message}")


class NetworkError(SlctlError):
    """Transport-level failure talking to SimpleLogin (no headers or key)."""

    def __init__(self, message: str = "network error talking to SimpleLogin") -> None:
        super().__init__(message)
