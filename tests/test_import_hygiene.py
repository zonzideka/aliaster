"""Guard: product / MCP / CLI paths must not import bare alias-provider HTTP clients."""

from __future__ import annotations

import ast
import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

# Only each driver's session internals may import its bare HTTP client.
ALLOWED_SIMPLELOGIN_CLIENT_IMPORTS = frozenset(
    {
        "aliaster/slctl/_client.py",
        "aliaster/slctl/session.py",
    }
)
ALLOWED_ADDY_CLIENT_IMPORTS = frozenset(
    {
        "aliaster/_addy_client.py",
        "aliaster/addy_session.py",
    }
)
ALLOWED_CLOUDFLARE_CLIENT_IMPORTS = frozenset(
    {
        "aliaster/_cloudflare_email_client.py",
        "aliaster/cloudflare_email_session.py",
    }
)

PRODUCT_MODULES = (
    "aliaster/agent.py",
    "aliaster/transaction.py",
    "aliaster/gateway.py",
    "aliaster/mcp.py",
    "aliaster/mail_cli.py",
    "aliaster/mail_service.py",
    "aliaster/mail_contract.py",
    "aliaster/outbound.py",
    "aliaster/read.py",
    "aliaster/gmail.py",
    "aliaster/gmail_live.py",
    "aliaster/himalaya.py",
    "aliaster/alias_provider.py",
    "aliaster/transport.py",
    "aliaster/provision.py",
    "aliaster/__init__.py",
    "aliaster/slctl/cli.py",
    "aliaster/slctl/__main__.py",
    "aliaster/doctor.py",
)

_BARE_CLIENT_ATTRS = frozenset(
    {"SimpleLoginClient", "AddyClient", "CloudflareEmailClient"}
)
_PRIVATE_CLIENT_MODULES = (
    ("aliaster.slctl.client", "aliaster.slctl._client"),
    ("aliaster._addy_client",),
    ("aliaster._cloudflare_email_client",),
)


def _iter_src_py() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.py") if p.is_file())


def _import_hits(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[str] = []
    private_modules = {name for group in _PRIVATE_CLIENT_MODULES for name in group}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name in private_modules or any(
                    name.startswith(mod + ".") for mod in private_modules
                ):
                    hits.append(f"import {name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name in _BARE_CLIENT_ATTRS:
                    hits.append(f"from {mod} import {alias.name}")
                if mod in private_modules or any(
                    mod.startswith(item + ".") for item in private_modules
                ):
                    hits.append(f"from {mod} import {alias.name}")
                if mod == "aliaster.slctl" and alias.name == "_client":
                    hits.append(f"from {mod} import {alias.name}")
                if mod == "aliaster" and alias.name in {
                    "_addy_client",
                    "_cloudflare_email_client",
                }:
                    hits.append(f"from {mod} import {alias.name}")
        elif isinstance(node, ast.Attribute):
            if node.attr in _BARE_CLIENT_ATTRS:
                hits.append(f"attribute access .{node.attr}")
    return hits


@pytest.mark.parametrize("rel", PRODUCT_MODULES)
def test_product_modules_do_not_import_bare_alias_clients(rel: str) -> None:
    path = SRC / rel
    assert path.is_file(), rel
    hits = _import_hits(path)
    assert hits == [], f"{rel} must not import a bare alias HTTP client: {hits}"


def _is_bare_paginate_import(hit: str) -> bool:
    """True only for ``from aliaster.slctl._client import paginate`` (and PAGE_SIZE).

    That is the one thing ``slctl/__init__.py`` is allowed to pull from the
    private module; everything else touching ``slctl._client`` (including a
    bare ``import aliaster.slctl._client`` with no names, or importing ``_client``
    itself under any name) is a hit.
    """
    if not hit.startswith("from aliaster.slctl._client import "):
        return False
    named = hit.removeprefix("from aliaster.slctl._client import ")
    return named in {"paginate", "PAGE_SIZE"}


def test_only_session_internals_import_bare_clients() -> None:
    offenders: list[str] = []
    allowed = (
        ALLOWED_SIMPLELOGIN_CLIENT_IMPORTS
        | ALLOWED_ADDY_CLIENT_IMPORTS
        | ALLOWED_CLOUDFLARE_CLIENT_IMPORTS
    )
    for path in _iter_src_py():
        rel = path.relative_to(SRC).as_posix()
        hits = _import_hits(path)
        if rel in allowed:
            continue
        # slctl/__init__.py may import paginate/PAGE_SIZE from aliaster.slctl._client,
        # but never SimpleLoginClient or the ``_client`` module object itself.
        if rel == "aliaster/slctl/__init__.py":
            remaining = [h for h in hits if not _is_bare_paginate_import(h)]
            assert remaining == [], f"{rel}: {remaining}"
            continue
        if hits:
            offenders.append(f"{rel}: {hits}")
    assert offenders == []


def test_import_hits_catches_attribute_chain_bypass(tmp_path: Path) -> None:
    """Regression: a bare ``import slctl`` plus attribute access reaches the
    private client without ever writing an import statement that names
    ``SimpleLoginClient`` or ``slctl._client``. Importing anything from the
    ``slctl`` package already binds ``slctl._client`` as a package attribute
    (a side effect of Python's import machinery), so
    ``slctl._client.SimpleLoginClient`` is reachable from plain ``import
    slctl``. Only an attribute-chain check (not import-statement matching)
    catches this.
    """
    module = tmp_path / "bypass.py"
    module.write_text(
        "import slctl\n\n"
        "bare_client_cls = slctl._client.SimpleLoginClient\n"
    )
    hits = _import_hits(module)
    assert "attribute access .SimpleLoginClient" in hits


def test_import_hits_catches_aliased_private_submodule_import(tmp_path: Path) -> None:
    """Regression: ``from aliaster.slctl import _client as x`` never spells out the
    module path ``slctl._client`` as a single dotted name, so the plain
    ``ImportFrom.module`` check for ``"aliaster.slctl._client"`` misses it too.
    """
    module = tmp_path / "bypass_alias.py"
    module.write_text("from aliaster.slctl import _client as x\n")
    hits = _import_hits(module)
    assert hits == ["from aliaster.slctl import _client"]


def test_slctl_package_root_does_not_export_simplelogin_client() -> None:
    import aliaster.slctl as slctl
    import aliaster.slctl._client as private_client

    assert "SimpleLoginClient" not in slctl.__all__
    assert not hasattr(slctl, "SimpleLoginClient")
    assert "SimpleLoginClient" not in private_client.__all__
    with pytest.raises((ImportError, ModuleNotFoundError)):
        importlib.import_module("aliaster.slctl.client")


def test_core_import_does_not_load_template_orchestrator(tmp_path: Path) -> None:
    """After a subprocess imports discovery, doctor, and mail_service,
    'aliaster.template.orchestrator' is not in sys.modules."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "TMPDIR": str(tmp_path),
        "ALIASTER_AUDIT_LOG": str(tmp_path / "audit.log"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
    }
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys\n"
            "import aliaster.discovery\n"
            "import aliaster.doctor\n"
            "import aliaster.mail_service\n"
            "assert 'aliaster.template.orchestrator' not in sys.modules\n",
        ],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_version_comes_only_from_pyproject() -> None:
    """Installed __version__ matches pyproject. Source fallback is not a release."""
    import tomllib

    import aliaster
    from aliaster.slctl import __version__ as slctl_version

    project = tomllib.loads(
        (SRC.parents[0] / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]
    assert project["version"] == "0.20.0"
    assert aliaster.__version__ == project["version"]
    assert slctl_version == project["version"]
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "0.20.0" not in text, path
        if path.name == "__init__.py" and path.parent.name in {"aliaster", "slctl"}:
            assert '__version__ = "0+unknown"' in text


def test_version_fallback_when_distribution_is_missing(tmp_path: Path) -> None:
    script = (
        "import importlib.metadata as metadata\n"
        "def _missing(name):\n"
        "    raise metadata.PackageNotFoundError(name)\n"
        "metadata.version = _missing\n"
        "import aliaster\n"
        "from aliaster import slctl\n"
        "assert aliaster.__version__ == '0+unknown', aliaster.__version__\n"
        "assert slctl.__version__ == '0+unknown', slctl.__version__\n"
    )
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_package_root_exports_version_exceptions_and_tool_catalog() -> None:
    """import aliaster exposes version, exception types, and list_mail_tools."""
    import aliaster
    from aliaster.exceptions import IdentityError
    from aliaster.mail_contract import list_mail_tools

    assert isinstance(aliaster.__version__, str) and aliaster.__version__
    assert aliaster.list_mail_tools is list_mail_tools
    assert aliaster.IdentityError is IdentityError
    for name in ("prepare_send", "prepare_send_transport", "AllowAllPolicy", "FakeGmailClient"):
        assert name not in aliaster.__all__
        assert not hasattr(aliaster, name)
    allowed = {"__version__", "list_mail_tools"}
    for name in aliaster.__all__:
        if name in allowed:
            continue
        obj = getattr(aliaster, name)
        assert isinstance(obj, type) and issubclass(obj, BaseException), name


def test_mcp_and_agent_do_not_reexport_moved_names() -> None:
    import aliaster.agent as agent
    import aliaster.mcp as mcp

    assert not hasattr(agent, "MailTransport")
    assert not hasattr(agent, "ProviderReceipt")
    for name in (
        "AGENT_ENV",
        "FORBIDDEN_AGENT_ARGS",
        "TOOL_SCHEMAS",
        "ToolCallResult",
        "list_mail_tools",
        "validate_tool_arguments",
    ):
        assert not hasattr(mcp, name)


def test_template_test_doubles_are_not_package_api() -> None:
    import aliaster.errors as errors
    import aliaster.template as template
    import aliaster.template.deploy as deploy

    assert "RecordingInstaller" not in template.__all__
    assert not hasattr(template, "RecordingInstaller")
    assert not hasattr(deploy, "RecordingInstaller")
    assert "TemplateSliceNotImplementedError" not in template.__all__
    assert not hasattr(template, "TemplateSliceNotImplementedError")
    assert not hasattr(errors, "TemplateSliceNotImplementedError")
    from aliaster.template.orchestrator import TemplateOrchestrator

    assert not hasattr(TemplateOrchestrator, "advance_for_tests")


def test_aliaster_does_not_export_bare_alias_clients() -> None:
    import aliaster
    import aliaster._addy_client as addy_private
    import aliaster._cloudflare_email_client as cf_private

    for name in ("AddyClient", "CloudflareEmailClient", "SimpleLoginClient"):
        assert name not in aliaster.__all__
        assert not hasattr(aliaster, name)
    assert "AddyClient" not in addy_private.__all__
    assert "CloudflareEmailClient" not in cf_private.__all__
