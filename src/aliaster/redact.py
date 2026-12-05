"""Redact secrets from argv, streams, errors, JSON, and host logs.

Slice 2 contract: the host vault injects credentials into child-process
environments only. Command arguments, persisted files, and operator logs
must never contain those values. Helpers here fail closed when a canary
would leak into argv, and otherwise replace known secrets with ``***``.

:mod:`aliaster.template.redact` re-exports this module.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from aliaster.errors import TemplateError, TemplateSecretError
from aliaster.slctl.audit import redact as audit_redact

REDACTED = "***"


def _secret_list(secrets: Iterable[str] | None) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for item in secrets or ():
        text = str(item)
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    # Longer needles first so a prefix of another secret is not left behind.
    out.sort(key=len, reverse=True)
    return tuple(out)


def redact_text(text: str | None, secrets: Iterable[str] | None = None) -> str:
    """Replace known secret values and Authorization header patterns."""
    return audit_redact(text, _secret_list(secrets))


def argv_contains_secret(argv: Sequence[Any], secrets: Iterable[str] | None) -> bool:
    needles = _secret_list(secrets)
    if not needles:
        return False
    for arg in argv:
        blob = str(arg)
        for secret in needles:
            if secret in blob:
                return True
    return False


def assert_argv_secret_free(
    argv: Sequence[Any], secrets: Iterable[str] | None
) -> None:
    """Refuse to exec when a secret is already present in argv (ps leak)."""
    if argv_contains_secret(argv, secrets):
        raise TemplateSecretError("refusing to exec: secret present in argv")


def redact_argv(argv: Sequence[Any], secrets: Iterable[str] | None) -> list[str]:
    """Return argv with secret values replaced. Does not authorize leaking argv."""
    needles = _secret_list(secrets)
    return [redact_text(str(arg), needles) for arg in argv]


def _redact_json_value(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _redact_json_value(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_json_value(item, secrets) for item in value]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value


def redact_mapping(
    data: Mapping[str, Any] | None, secrets: Iterable[str] | None = None
) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        return {}
    return _redact_json_value(dict(data), _secret_list(secrets))


def dumps_redacted(data: Any, secrets: Iterable[str] | None = None) -> str:
    """JSON-serialize ``data`` then redact secret substrings in the text."""
    raw = json.dumps(data, ensure_ascii=False, default=str)
    return redact_text(raw, secrets)


def payload_contains_secret(data: Any, secrets: Iterable[str] | None) -> bool:
    needles = _secret_list(secrets)
    if not needles:
        return False
    blob = json.dumps(data, ensure_ascii=False, default=str)
    return any(secret in blob for secret in needles)


def assert_payload_secret_free(
    data: Any, secrets: Iterable[str] | None, *, what: str = "payload"
) -> None:
    if payload_contains_secret(data, secrets):
        raise TemplateError(f"refusing to emit secret value in {what}")


class HostLog:
    """In-memory host log. Every line is redacted before it is stored."""

    def __init__(
        self,
        *,
        secrets: Iterable[str] | None = None,
        sink: Callable[[str], None] | None = None,
    ) -> None:
        self._secrets = _secret_list(secrets)
        self._sink = sink
        self.lines: list[str] = []

    def set_secrets(self, secrets: Iterable[str] | None) -> None:
        self._secrets = _secret_list(secrets)

    def emit(self, message: str) -> None:
        cleaned = redact_text(message, self._secrets)
        self.lines.append(cleaned)
        if self._sink is not None:
            self._sink(cleaned)


def exception_message(exc: BaseException, secrets: Iterable[str] | None) -> str:
    return redact_text(str(exc), secrets)


def raise_secret_free(
    exc: BaseException,
    secrets: Iterable[str] | None,
    *,
    factory: type[TemplateError] = TemplateError,
) -> None:
    """Re-raise ``exc`` without secret values in the message or ``__cause__``."""
    needles = _secret_list(secrets)
    leaked = any(secret in str(exc) for secret in needles)
    err = factory(exception_message(exc, needles))
    if leaked:
        raise err from None
    raise err from exc


@dataclass(frozen=True)
class RedactedProcessResult:
    """stdout/stderr already redacted. argv is the original secret-free argv."""

    returncode: int
    stdout: str
    stderr: str
    argv: tuple[str, ...]


def run_redacted(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    secrets: Iterable[str] | None = None,
    cwd: str | None = None,
    timeout: float | None = 15.0,
    log: HostLog | None = None,
) -> RedactedProcessResult:
    """Run a subprocess whose argv must not contain secrets.

    Env may include vault values for the child. Captured stdout/stderr and
    host-log lines are redacted before they are returned or recorded.
    """
    argv_list = [str(item) for item in argv]
    needles = _secret_list(secrets)
    assert_argv_secret_free(argv_list, needles)
    if log is not None:
        log.emit("exec " + " ".join(argv_list))
    try:
        completed = subprocess.run(
            argv_list,
            env=dict(env) if env is not None else None,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        if log is not None:
            log.emit(f"exec-error {exception_message(exc, needles)}")
        raise_secret_free(exc, needles)
    stdout = redact_text(completed.stdout, needles)
    stderr = redact_text(completed.stderr, needles)
    if log is not None:
        if stdout:
            log.emit("stdout " + stdout)
        if stderr:
            log.emit("stderr " + stderr)
    return RedactedProcessResult(
        returncode=int(completed.returncode),
        stdout=stdout,
        stderr=stderr,
        argv=tuple(argv_list),
    )
