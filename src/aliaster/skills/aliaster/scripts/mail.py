"""Invoke only the mail ingress using the installer's pinned Python runtime."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

_BINDING_NAMES = frozenset({"ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"})
_MAX_DOCUMENT_BYTES = 32_768


def _read_document(path: Path) -> object:
    # Validate the opened descriptor, so replacing a path after inspection
    # cannot turn this into a blocking FIFO read or a symlink traversal.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_DOCUMENT_BYTES or info.st_mode & 0o022:
            raise ValueError("invalid configuration file")
        data = stream.read(_MAX_DOCUMENT_BYTES + 1)
        if len(data) > _MAX_DOCUMENT_BYTES:
            raise ValueError("configuration file too large")
    return json.loads(data.decode("utf-8"))


def _load_binding() -> None:
    """Load only operator-owned paths/principal; explicit environment wins."""
    path = Path(__file__).with_name("config.json")
    if not path.exists() and not path.is_symlink():
        return
    document = _read_document(path)
    if not isinstance(document, dict) or set(document) != {"version", "env"} or type(document["version"]) is not int or document["version"] != 1:
        raise ValueError("invalid binding document")
    environment = document["env"]
    if not isinstance(environment, dict) or set(environment) != _BINDING_NAMES:
        raise ValueError("invalid binding fields")
    for name, value in environment.items():
        if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("invalid binding value")
        if name != "ALIASTER_AGENT" and not Path(value).is_absolute():
            raise ValueError("binding paths must be absolute")
        if name in os.environ and not os.environ[name].strip():
            raise ValueError("explicit empty environment value")
    for name, value in environment.items():
        os.environ.setdefault(name, value)


def main() -> None:
    try:
        _load_binding()
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
        print(json.dumps({"error": "skill_configuration_invalid", "message": "The skill's local configuration is invalid. Run aliaster skill configure to bind it again."}, ensure_ascii=False))
        raise SystemExit(2) from None
    try:
        config = _read_document(Path(__file__).with_name("runtime.json"))
        if not isinstance(config, dict) or set(config) != {"python"}:
            raise ValueError("invalid runtime")
        python = config["python"]
        if not isinstance(python, str) or not Path(python).is_absolute():
            raise ValueError("invalid runtime")
        # Ignore cwd and PYTHONPATH so a mail invocation cannot import a
        # lookalike package from an unrelated checkout or downloaded folder.
        os.execv(python, [python, "-I", "-m", "aliaster.slctl", "mail", *sys.argv[1:]])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print(json.dumps({"error": "runtime_unavailable", "message": "The runtime bound to the skill is unavailable. Install the skill again."}, ensure_ascii=False))
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
