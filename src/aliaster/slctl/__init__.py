"""SimpleLogin adapter for the Mail Identity Layer.

The public, policy-enforcing entry point is ``SlctlSession``. It wraps the
HTTP client with the domain allowlist, readonly mode, and audit log.

``SimpleLoginClient`` is a low-level HTTP wrapper **without** those checks.
It lives in the private module ``slctl._client`` and is **not** re-exported
here. Tests and ``SlctlSession`` internals may import it from
``slctl._client``. Do not use it for application writes (CLI, MCP,
scripts).
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

from aliaster.slctl._client import paginate
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import (
    APIError,
    ConfigError,
    NetworkError,
    NotFoundError,
    PolicyError,
    SlctlError,
)
from aliaster.slctl.session import SlctlSession

try:
    # Single source of truth: the installed distribution version (pyproject).
    __version__ = _package_version("aliaster")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    # pyproject.toml is the only release version. This fallback is not one.
    __version__ = "0+unknown"

__all__ = [
    "APIError",
    "Config",
    "ConfigError",
    "NetworkError",
    "NotFoundError",
    "PolicyError",
    "SlctlError",
    "SlctlSession",
    "__version__",
    "paginate",
]
