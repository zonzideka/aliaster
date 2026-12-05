"""Local configuration boundaries without a host dependency."""

from __future__ import annotations

import json
import os
from pathlib import Path

from aliaster.exceptions import IdentityConfigError
from aliaster.gmail_oauth import read_credential_file

TEMPLATE_WORKSPACE_ENV = "ALIASTER_TEMPLATE_WORKSPACE"


def _json_object(path: Path) -> dict:
    payload = json.loads(read_credential_file(path))
    if not isinstance(payload, dict):
        raise ValueError("expected object")
    return payload


def template_workspace(config_path: Path) -> Path | None:
    """Detect a template without letting missing state bypass an explicit marker."""
    try:
        explicit = os.environ.get(TEMPLATE_WORKSPACE_ENV)
        if explicit is not None:
            if not explicit.strip():
                raise ValueError("empty template workspace")
            return Path(explicit).expanduser().resolve(strict=True)
        parent = config_path.expanduser().resolve(strict=True).parent
        # The state directory also marks an incomplete/corrupt template.
        marker = parent / ".aliaster"
        try:
            marker.lstat()
        except FileNotFoundError:
            answers = parent / "answers.json"
            if answers.is_file() and _json_object(answers).get("template_id") == "aliaster-bot":
                return parent
            return None
        return parent
    except Exception as exc:
        raise IdentityConfigError("template workspace cannot be verified") from exc
