"""Typer CLI for the SimpleLogin adapter."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import typer

from aliaster.alias_provider import open_alias_session
from aliaster.cases import Case, CaseStore, redact_reverse_alias
from aliaster.exceptions import IdentityConfigError, InvalidLifecycleTransitionError
from aliaster.identities import Identity, load_identities, resolve_identity
from aliaster.provision import provision_identity
from aliaster.lifecycle import normalize_lifecycle_state
from aliaster.outbound import PrepareSendResult, prepare_send_transport
from aliaster.slctl import __version__
from aliaster.slctl.exceptions import (
    APIError,
    ConfigError,
    NetworkError,
    NotFoundError,
    PolicyError,
    SlctlError,
)
from aliaster.slctl.session import SlctlSession
from aliaster.mail_cli import app as mail_app
from aliaster.skill_install import app as skill_app

app = typer.Typer(
    name="aliaster",
    help=(
        "Aliaster: identity-aware mail agent infrastructure. Identity resolver "
        "+ AliasProvider/MailTransport drivers + policy gateway + onboarding "
        "(init/doctor). prepare-send / contact create / contact list are "
        "INTERNAL (operators on trusted machines; not Agent tools)."
    ),
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
alias_app = typer.Typer(help="Inspect and toggle aliases on the allowlisted domain(s).", no_args_is_help=True)
contact_app = typer.Typer(
    help=(
        "INTERNAL: list and create reverse-alias contacts "
        "(operators on trusted machines; not an Agent tool)."
    ),
    no_args_is_help=True,
)
identity_app = typer.Typer(
    help=(
        "List and resolve logical identities from identities.yaml. "
        "``identity transition`` and ``identity provision`` are INTERNAL "
        "(operators; not Agent tools). COMPROMISED / DISABLED disable the "
        "bound alias (fail-closed). Auto-provision is policy-gated."
    ),
    no_args_is_help=True,
)
case_app = typer.Typer(help="Minimal local case store (SQLite).", no_args_is_help=True)
template_app = typer.Typer(
    help=(
        "Grok Bot template orchestrator: versioned definition, resumable "
        "onboarding, provider-first encrypted secret handoff, and provider "
        "discovery. MCP stays disabled until ACTIVE."
    ),
    no_args_is_help=True,
)
discover_app = typer.Typer(
    help=(
        "Trusted onboarding discovery. Operator/host only — not an Agent or "
        "MCP tool. Output is public addresses/domains only."
    ),
    no_args_is_help=True,
)
app.add_typer(alias_app, name="alias")
app.add_typer(contact_app, name="contact")
app.add_typer(identity_app, name="identity")
app.add_typer(case_app, name="case")
app.add_typer(template_app, name="template")
app.add_typer(discover_app, name="discover")
app.add_typer(mail_app, name="mail")
app.add_typer(skill_app, name="skill")
from aliaster.slctl.gmail_cli import app as gmail_app
from aliaster.slctl.lifecycle_cli import register_template_lifecycle_commands
from aliaster.slctl.outbox_cli import app as outbox_app
from aliaster.slctl.secrets_cli import app as secrets_app

app.add_typer(gmail_app, name="gmail")
app.add_typer(secrets_app, name="secrets")
register_template_lifecycle_commands(template_app)
app.add_typer(outbox_app, name="outbox")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"aliaster {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        help="Show version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """Identity resolver and SimpleLogin control plane.

    Agent-facing mail operations use ``mail call`` and the MCP policy boundary.
    ``prepare-send``, ``contact create``, and ``contact list`` are internal
    operator primitives.
    """


def _fail(exc: SlctlError) -> None:
    typer.secho(str(exc), err=True, fg=typer.colors.RED)
    raise typer.Exit(code=1) from exc


def _fail_network() -> None:
    typer.secho("network error talking to alias provider", err=True, fg=typer.colors.RED)
    raise typer.Exit(code=1)


def _fail_message(message: str) -> None:
    typer.secho(message, err=True, fg=typer.colors.RED)
    raise typer.Exit(code=1)


def _emit_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def _yesno(value: object) -> str:
    return "yes" if value else "no"


def _kv(label: str, value: object) -> None:
    typer.echo(f"{label:<24} {value}")


def _warn(message: str) -> None:
    typer.secho(message, err=True, fg=typer.colors.YELLOW)


_CONTACT_TRANSPORT_KEYS = (
    "reverse_alias_address",
    "reverse_alias",
    "alias_id",
)

_INCLUDE_TRANSPORT_HELP = (
    "DANGEROUS: include reverse_alias_address / raw SL transport fields. "
    "Operators / trusted scripts only. Never wire as an LLM tool."
)

_INTERNAL_TRANSPORT_WARNING = (
    "*** WARNING: slctl prepare-send, contact create, and contact list are INTERNAL\n"
    "*** (operators / scripts on trusted machines).\n"
    "*** Do NOT wire these commands or their JSON as an LLM / Agent tool.\n"
    "*** Reverse aliases must not enter model context.\n"
    "*** Agent-facing API is send_mail / reply_thread (next milestone). The\n"
    "*** Agent → prepare-send → Gmail path is a deprecated transitional hook,\n"
    "*** not the product contract."
)


def _warn_internal_transport() -> None:
    typer.secho(_INTERNAL_TRANSPORT_WARNING, err=True, fg=typer.colors.YELLOW)


def _contact_public(item: dict[str, Any], *, include_transport: bool) -> dict[str, Any]:
    """Agent-facing dump: omit reverse alias / alias_id unless explicitly requested."""
    data = dict(item)
    if include_transport:
        data["reverse_alias_internal"] = True
        return data
    for key in _CONTACT_TRANSPORT_KEYS:
        data.pop(key, None)
    data["reverse_alias_internal"] = True
    return data


@contextmanager
def session() -> Iterator[SlctlSession]:
    """Open a policy-enforcing SimpleLogin session.

    Audit after a successful mutation never fails the command. AliasProvider
    identity transition / provision use :func:`alias_runtime` so addy.io and
    Cloudflare never inherit this SimpleLogin session.
    """
    try:
        runtime = SlctlSession.from_env(warn=_warn)
    except ConfigError as exc:
        _fail(exc)

    try:
        with runtime:
            yield runtime
    except PolicyError as exc:
        _fail(exc)
    except NotFoundError as exc:
        _fail(exc)
    except APIError as exc:
        _fail(exc)
    except (NetworkError, httpx.HTTPError):
        _fail_network()
    except typer.Exit:
        raise
    except SlctlError as exc:
        _fail(exc)


@contextmanager
def alias_runtime(driver: str) -> Iterator[Any]:
    """Open the AliasProvider session for ``driver`` (SL / addy / Cloudflare)."""
    try:
        runtime = open_alias_session(driver, warn=_warn)
    except ConfigError as exc:
        _fail(exc)

    try:
        with runtime:
            yield runtime
    except PolicyError as exc:
        _fail(exc)
    except NotFoundError as exc:
        _fail(exc)
    except APIError as exc:
        _fail(exc)
    except (NetworkError, httpx.HTTPError):
        _fail_network()
    except typer.Exit:
        raise
    except SlctlError as exc:
        _fail(exc)


def _filter_aliases(
    aliases: list[dict[str, Any]],
    *,
    domain: str | None,
    enabled_only: bool,
    disabled_only: bool,
    query: str | None,
) -> list[dict[str, Any]]:
    result = aliases
    if domain:
        want = domain.strip().lower().lstrip("@")
        result = [
            item
            for item in result
            if str(item.get("email") or "").rsplit("@", 1)[-1].lower() == want
        ]
    if enabled_only:
        result = [item for item in result if item.get("enabled")]
    if disabled_only:
        result = [item for item in result if not item.get("enabled")]
    if query:
        needle = query.lower()
        filtered: list[dict[str, Any]] = []
        for item in result:
            haystacks = [
                str(item.get("email") or ""),
                str(item.get("name") or ""),
                str(item.get("note") or ""),
            ]
            if any(needle in text.lower() for text in haystacks):
                filtered.append(item)
        result = filtered
    return result


def _print_alias_table(aliases: list[dict[str, Any]]) -> None:
    if not aliases:
        typer.echo("No aliases.")
        return
    rows = [["ID", "EMAIL", "ENABLED", "FWD", "BLK", "RPL", "NAME"]]
    for item in aliases:
        rows.append(
            [
                str(item.get("id", "")),
                str(item.get("email", "")),
                _yesno(item.get("enabled")),
                str(item.get("nb_forward", "")),
                str(item.get("nb_block", "")),
                str(item.get("nb_reply", "")),
                str(item.get("name") or ""),
            ]
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        typer.echo("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))


def _print_alias(alias: dict[str, Any]) -> None:
    mailboxes = alias.get("mailboxes") or []
    mailbox_emails = ", ".join(
        str(box.get("email") or "") for box in mailboxes if isinstance(box, dict)
    ) or (alias.get("mailbox") or {}).get("email", "")
    _kv("id", alias.get("id", ""))
    _kv("email", alias.get("email", ""))
    _kv("enabled", _yesno(alias.get("enabled")))
    _kv("name", alias.get("name") or "")
    _kv("note", alias.get("note") or "")
    _kv("pinned", _yesno(alias.get("pinned")))
    _kv("forwards", alias.get("nb_forward", ""))
    _kv("blocks", alias.get("nb_block", ""))
    _kv("replies", alias.get("nb_reply", ""))
    _kv("mailboxes", mailbox_emails)


def _print_contact_table(
    contacts: list[dict[str, Any]], *, include_transport: bool = False
) -> None:
    if not contacts:
        typer.echo("No contacts.")
        return
    headers = ["ID", "CONTACT", "BLOCKED"]
    if include_transport:
        headers.append("REVERSE_ALIAS_ADDRESS")
    rows = [headers]
    for item in contacts:
        row = [
            str(item.get("id", "")),
            str(item.get("contact", "")),
            _yesno(item.get("block_forward")),
        ]
        if include_transport:
            row.append(str(item.get("reverse_alias_address") or ""))
        rows.append(row)
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        typer.echo("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))
    if not include_transport:
        typer.echo("transport omitted (pass --include-transport on a trusted machine)")


def _print_manifest_human() -> None:
    from aliaster.onboarding import build_manifest

    manifest = build_manifest()
    typer.echo(f"Onboarding manifest v{manifest.version} — components:")
    for component in manifest.components:
        flags = []
        if component.required:
            flags.append("required")
        if component.group:
            flags.append(component.group)
        suffix = f" [{', '.join(flags)}]" if flags else ""
        typer.echo(f"\n• {component.id}: {component.label}{suffix}")
        if component.description:
            typer.echo(f"  {component.description}")
        for fld in component.fields:
            marks = []
            if fld.required:
                marks.append("required")
            if fld.secret:
                marks.append("secret/encrypted")
            marks.append(fld.target)
            typer.echo(f"    - {fld.key} ({', '.join(marks)}): {fld.label}")
    typer.echo("\nOrdered phases:")
    for phase in manifest.phases:
        secret = " secret/encrypted" if phase.collects_secret else ""
        typer.echo(
            f"  {phase.order}. {phase.id} -> {phase.target_state}{secret}: {phase.label}"
        )
    typer.echo("\nRules:")
    for rule in manifest.rules:
        typer.echo(f"  - {rule.id}: {rule.reason}")


def _env_line_value(env_text: str, name: str) -> str:
    prefix = name + "="
    for line in (env_text or "").splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    return ""


def _env_text_for_secret_backend(env_text: str, backend: str | None) -> str:
    if backend != "keychain" or not env_text:
        return env_text
    from aliaster.secret_store import PR64_KEYCHAIN_POINTER_ENV

    drop = {
        "SIMPLELOGIN_API_KEY",
        "SIMPLELOGIN_API_KEY_FILE",
        "GMAIL_OAUTH_TOKEN_PATH",
        "GMAIL_OAUTH_REFRESH_CACHE_PATH",
        *PR64_KEYCHAIN_POINTER_ENV,
    }
    kept = []
    for line in env_text.splitlines():
        key = line.split("=", 1)[0].strip()
        if key in drop:
            continue
        kept.append(line)
    return ("\n".join(kept) + "\n") if kept else ""


def _write_generated(
    gen: Any,
    out_dir: str,
    force: bool,
    *,
    secret_backend: str | None = None,
) -> None:
    from aliaster.secret_store import (
        ALREADY_DECLARED,
        DECLARATION_FILENAME,
        KEYCHAIN_UNAVAILABLE,
        LOCK_FILENAME,
        SECRET_GMAIL_OAUTH_TOKEN,
        SECRET_GMAIL_REFRESH_CACHE,
        SECRET_SIMPLELOGIN_API_KEY,
        UNDECLARED_WRITE,
        KeychainAdapter,
        keychain_self_test,
        load_declaration,
        maybe_git_declaration_hint,
        open_keychain,
        probe_keychain,
        secrets_init,
        secrets_set,
        write_private_file,
    )

    base = Path(out_dir).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    env_path = base / ".env"
    ids_path = base / "identities.yaml"
    example_ids = base / "identities.example.yaml"
    declaration = base / ".aliaster-secrets.json"
    if example_ids.exists() and not ids_path.exists():
        _fail_message(
            "SECRET_BACKEND_EXAMPLE_IDENTITIES: identities.example.yaml is never a runtime fallback"
        )
    existing_any = (
        env_path.exists()
        or ids_path.exists()
        or (base / ".aliaster").exists()
        or declaration.exists()
    )
    if secret_backend is None and not existing_any:
        if probe_keychain().available:
            secret_backend = "keychain"
        else:
            _fail_message(f"{KEYCHAIN_UNAVAILABLE}; pass --secret-backend file")
    if declaration.exists() and (force or secret_backend):
        _fail_message(ALREADY_DECLARED)
    existing_workspace = ids_path.exists() or (base / ".aliaster").exists()
    if existing_workspace and force:
        _fail_message(UNDECLARED_WRITE)
    if secret_backend and existing_any:
        _fail_message(UNDECLARED_WRITE)
    for path in (env_path, ids_path):
        if path.exists() and not force:
            _fail_message(f"{path} already exists; pass --force to overwrite")
    env_text = _env_text_for_secret_backend(gen.env_text or "", secret_backend)
    sl_raw = _env_line_value(gen.env_text or "", "SIMPLELOGIN_API_KEY")
    written: list[Path] = []

    def _rollback() -> None:
        store_id = None
        try:
            store_id = load_declaration(base).store_id
        except Exception:
            store_id = None
        for path in (
            *written,
            base / DECLARATION_FILENAME,
            base / LOCK_FILENAME,
        ):
            try:
                path.unlink()
            except OSError:
                pass
        if store_id:
            try:
                adapter = KeychainAdapter(open_keychain(), store_id=store_id)
                for name in (
                    SECRET_SIMPLELOGIN_API_KEY,
                    SECRET_GMAIL_OAUTH_TOKEN,
                    SECRET_GMAIL_REFRESH_CACHE,
                ):
                    adapter.delete(name)
            except Exception:
                pass

    try:
        if secret_backend == "keychain":
            keychain_self_test()
        ids_path.write_text(gen.identities_yaml(), encoding="utf-8")
        written.append(ids_path)
        if secret_backend in {"file", "keychain"}:
            if env_text:
                write_private_file(
                    env_path, env_text.encode("utf-8"), overwrite=True, require_closed_dir=False
                )
                written.append(env_path)
            secrets_init(base, backend=secret_backend)
            written.append(declaration)
            if secret_backend == "keychain" and sl_raw.strip():
                secrets_set(
                    base,
                    SECRET_SIMPLELOGIN_API_KEY,
                    sl_raw.strip().encode("utf-8"),
                    overwrite=True,
                )
            hint = maybe_git_declaration_hint(base)
            if hint:
                _warn(hint)
        elif gen.env_text:
            env_path.write_text(gen.env_text, encoding="utf-8")
            written.append(env_path)
            try:
                os.chmod(env_path, 0o600)
            except OSError:
                pass
    except (IdentityConfigError, OSError) as exc:
        _rollback()
        _fail_message(str(exc))
    typer.echo(f"wrote {ids_path}")
    if env_text or (secret_backend is None and gen.env_text):
        typer.echo(f"wrote {env_path} (chmod 600)")
    for warning in gen.warnings:
        _warn(warning)


def _collect_answers_interactive() -> dict[str, Any]:
    """Minimal interactive picker. Scripts may use --from-answers."""
    from aliaster.onboarding import (
        ALIAS_DRIVER,
        TRANSPORT_PROVIDER,
        build_manifest,
    )

    by_id = {c.id: c for c in build_manifest().components}
    selected = ["core"]
    env: dict[str, Any] = {}

    alias = typer.prompt(
        "AliasProvider (simplelogin/addy/cloudflare/none)", default="none"
    ).strip().lower()
    if alias != "none":
        cid = f"alias.{alias}"
        if cid not in ALIAS_DRIVER:
            _fail_message(f"unknown AliasProvider {alias!r}")
        selected.append(cid)

    transport = typer.prompt(
        "MailTransport (gmail/graph/imap_smtp/himalaya)", default="gmail"
    ).strip().lower()
    tcid = f"transport.{transport}"
    if tcid not in TRANSPORT_PROVIDER:
        _fail_message(f"unknown MailTransport {transport!r}")
    selected.append(tcid)

    use_fake = False
    if transport == "gmail":
        use_fake = typer.confirm(
            "Use in-memory fake Gmail (tests/local only)?", default=False
        )
        if use_fake:
            env["ALIASTER_GMAIL_FAKE"] = "1"

    include_policy = typer.confirm("Configure policy?", default=True)
    if include_policy:
        selected.append("policy")
    include_mcp = typer.confirm("Enable MCP server?", default=False)
    if include_mcp:
        selected.append("mcp")

    for cid in selected:
        for fld in by_id[cid].fields:
            if fld.target != "env" or fld.key in env or not fld.required:
                continue
            if cid == "transport.gmail" and fld.key == "GMAIL_OAUTH_TOKEN_PATH" and use_fake:
                continue
            value = typer.prompt(fld.label, hide_input=fld.secret, default="").strip()
            if value:
                env[fld.key] = value

    policy: dict[str, Any] = {}
    if include_policy:
        policy = {
            "agent": typer.prompt("Policy: trusted principal", default="aliaster-user").strip(),
            "allow_domains": typer.prompt(
                "Policy: allowed recipient domains (comma-separated)", default=""
            ).strip(),
            "daily_quota": int(typer.prompt("Policy: daily quota", default="20").strip() or "20"),
        }

    name = typer.prompt("Identity name", default="personal").strip()
    alias_email = typer.prompt("Identity alias (email)", default="personal@example.com").strip()
    mailbox = typer.prompt("Mailbox name", default="personal").strip()
    account = typer.prompt("Mailbox account selector", default="primary").strip()
    send_mode = typer.prompt(
        "send_mode (read-only/reply-only/new-thread/allow)", default="read-only"
    ).strip().lower()

    answers: dict[str, Any] = {
        "components": selected,
        "env": env,
        "identities": [
            {"name": name, "alias": alias_email, "mailbox": mailbox, "send_mode": send_mode}
        ],
        "mailboxes": {mailbox: {"account": account}},
    }
    if include_policy:
        answers["policy"] = policy
    return answers


@app.command("init")
def init(
    print_manifest: bool = typer.Option(
        False,
        "--print-manifest",
        help="Print the onboarding component/secret manifest (single source of truth).",
    ),
    from_answers: str | None = typer.Option(
        None,
        "--from-answers",
        help="Path to an answers JSON file; generate .env + identities.yaml from it.",
    ),
    out_dir: str = typer.Option(
        ".", "--out-dir", help="Directory to write .env / identities.yaml into."
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite existing files."),
    as_json: bool = typer.Option(False, "--json", help="Emit the manifest as JSON."),
    secret_backend: str | None = typer.Option(
        None,
        "--secret-backend",
        help=(
            "Declare file or keychain for a brand-new directory. "
            "Omitted uses keychain when available; otherwise pass --secret-backend file."
        ),
    ),
) -> None:
    """Onboarding: print the manifest, or generate .env + identities.yaml.

    ``--print-manifest [--json]`` emits the declarative manifest of selectable
    components and their fields (``secret`` flags mark encrypted inputs); a
    compatible UI may render it. ``--from-answers <file>`` generates config
    from a collected-answers JSON (secrets kept out of YAML). With no flags,
    runs a minimal interactive picker. Never writes secrets into
    identities.yaml. A brand-new ``--out-dir`` defaults to keychain when
    the system keychain is available; if it is not, pass
    ``--secret-backend file`` or the command stops without writing files.
    Existing undeclared deployments keep the previous file runtime.
    """
    from aliaster.onboarding import generate_config, manifest_json

    if print_manifest:
        if as_json:
            typer.echo(manifest_json())
        else:
            _print_manifest_human()
        return

    if secret_backend is not None and secret_backend not in {"file", "keychain"}:
        _fail_message("SECRET_BACKEND_UNSUPPORTED: --secret-backend must be file or keychain")

    if from_answers:
        try:
            answers = json.loads(Path(from_answers).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            _fail_message(f"cannot read answers JSON: {exc}")
        gen = _run_local(lambda: generate_config(answers))
        _write_generated(gen, out_dir, force, secret_backend=secret_backend)
        return

    answers = _collect_answers_interactive()
    gen = _run_local(lambda: generate_config(answers))
    _write_generated(gen, out_dir, force, secret_backend=secret_backend)


def _template_pin(
    pin_kind: str | None,
    pin_ref: str | None,
    pin_source: str | None,
    *,
    required: bool,
) -> Any:
    from aliaster.template.definition import SOURCE_REPOSITORY, PinSpec, validate_pin
    from aliaster.template.errors import TemplatePinError

    if not pin_kind and not pin_ref:
        if required:
            _fail_message("deploy requires --pin-kind and --pin-ref (never main)")
        return None
    if not pin_kind or not pin_ref:
        _fail_message("--pin-kind and --pin-ref are required together")
    try:
        return validate_pin(
            PinSpec(
                kind=pin_kind,  # type: ignore[arg-type]
                ref=pin_ref,
                source=pin_source or SOURCE_REPOSITORY,
            )
        )
    except TemplatePinError as exc:
        _fail_message(str(exc))
    return None


def _template_orchestrator(workspace: str, pin: Any = None) -> Any:
    from aliaster.template import TemplateOrchestrator

    return TemplateOrchestrator(Path(workspace).expanduser(), pin=pin)


@template_app.command("confirm")
def template_confirm_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Record the first confirmed host action. Does not checkout or deploy."""
    from aliaster.template import TemplateError

    orch = _template_orchestrator(workspace)
    try:
        snap = orch.confirm()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    prompt = snap.next_prompt or {}
    if prompt:
        typer.echo(f"next: {prompt.get('id')} ({prompt.get('kind')})")


@template_app.command("deploy")
def template_deploy_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    pin_kind: str | None = typer.Option(
        None, "--pin-kind", help="commit or tag. Moving branches such as main are rejected."
    ),
    pin_ref: str | None = typer.Option(
        None, "--pin-ref", help="Full commit SHA (40/64 hex) or release tag. Never main."
    ),
    pin_source: str | None = typer.Option(
        None, "--pin-source", help="Git source URL for the pin."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Pinned checkout + venv. Requires a reviewed commit or tag, never main."""
    from aliaster.template import TemplateError

    pin = _template_pin(pin_kind, pin_ref, pin_source, required=True)
    orch = _template_orchestrator(workspace, pin=pin)
    try:
        snap = orch.deploy()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"connector enabled: {snap.connector.enabled}")


@template_app.command("confirm-and-deploy")
def template_confirm_and_deploy_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    pin_kind: str | None = typer.Option(
        None, "--pin-kind", help="commit or tag. Moving branches such as main are rejected."
    ),
    pin_ref: str | None = typer.Option(
        None, "--pin-ref", help="Full commit SHA (40/64 hex) or release tag. Never main."
    ),
    pin_source: str | None = typer.Option(
        None, "--pin-source", help="Git source URL for the pin."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """One confirmed host action: confirm, then pinned deploy. Never pins main."""
    from aliaster.template import TemplateError

    pin = _template_pin(pin_kind, pin_ref, pin_source, required=True)
    orch = _template_orchestrator(workspace, pin=pin)
    try:
        snap = orch.confirm_and_deploy()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"connector enabled: {snap.connector.enabled}")


@template_app.command("definition")
def template_definition_cmd(
    as_json: bool = typer.Option(True, "--json/--human", help="Emit JSON (default)."),
) -> None:
    """Print the versioned Aliaster Bot template definition and ordered phases."""
    from aliaster.template import template_definition

    payload = template_definition()
    if as_json:
        _emit_json(payload)
        return
    typer.echo(f"{payload['name']} v{payload['version']}")
    typer.echo("states: " + " -> ".join(payload["states"]))
    typer.echo("mcp tools: " + ", ".join(payload["mcp_tools"]))
    typer.echo("phases:")
    for phase in payload["phases"]:
        typer.echo(f"  {phase['order']}. {phase['id']} -> {phase['target_state']}")


@template_app.command("host-schema")
def template_host_schema_cmd(
    as_json: bool = typer.Option(True, "--json/--human", help="Emit JSON (default)."),
) -> None:
    """Print the deployable Aliaster-side Grok Bot host schema (no secrets)."""
    from aliaster.template.errors import TemplateError
    from aliaster.template.host_schema import (
        connector_path,
        host_connector_document,
        load_json,
        packaged_grokbot_dir,
        validate_connector,
    )

    try:
        packaged_grokbot_dir()
        payload = host_connector_document()
        packaged = load_json(connector_path())
        if packaged != payload:
            raise TemplateError(
                "packaged connector.json drifted from host_connector_document()"
            )
        validate_connector(payload)
    except TemplateError as exc:
        _fail_message(str(exc))
        return
    if as_json:
        _emit_json(payload)
        return
    typer.echo(f"{payload['name']} host schema {payload['schema']}")
    typer.echo(f"command: {payload['command']}")
    typer.echo("tools: " + ", ".join(payload["tools"]))


@template_app.command("status")
def template_status_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Show resumable template state. Does not confirm, deploy, or request secrets."""
    from aliaster.template import TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    snap = orch.snapshot()
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    if snap.history:
        typer.echo("history: " + " -> ".join(snap.history))
    typer.echo(f"connector enabled: {snap.connector.enabled}")
    if snap.connector.command:
        typer.echo(f"mcp command: {snap.connector.command}")
    if snap.provider:
        typer.echo(f"provider: {snap.provider}")
    prompt = snap.next_prompt
    if prompt:
        typer.echo(f"next: {prompt.get('id')} ({prompt.get('kind')})")


@template_app.command("next-prompt")
def template_next_prompt_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(True, "--json/--human", help="Emit JSON (default)."),
) -> None:
    """Show the next onboarding prompt. After deploy this is AliasProvider."""
    from aliaster.template import TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    prompt = orch.next_prompt()
    if prompt is None:
        if as_json:
            _emit_json({"next_prompt": None})
            return
        typer.echo("next: none")
        return
    if as_json:
        _emit_json(prompt)
        return
    typer.echo(f"{prompt.get('id')} -> {prompt.get('target_state')}")


@template_app.command("select-provider")
def template_select_provider_cmd(
    provider: str = typer.Argument(..., help="simplelogin | addy | cloudflare"),
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Select AliasProvider. Does not accept or print credentials."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.select_provider(provider)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    prompt = snap.next_prompt or {}
    typer.echo(f"next: {prompt.get('id')} env={prompt.get('env_name', '')}")


@template_app.command("bind-provider-secret")
def template_bind_provider_secret_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    vault_revision: str = typer.Option(
        ...,
        "--vault-revision",
        help="Host vault revision id (not the secret value).",
    ),
    vault_binding: str | None = typer.Option(
        None,
        "--vault-binding",
        help="Env name to bind; defaults to the selected provider's credential.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Record a vault binding after the host injected the secret into the env.

    Reads the selected provider's credential from the process environment.
    The secret is never a CLI argument and must never appear in argv.
    """
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.bind_provider_secret(
            vault_revision=vault_revision,
            vault_binding=vault_binding,
        )
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo("secrets_in_vault: true")


@template_app.command("select-binding")
def template_select_binding_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    domain: str = typer.Option(..., "--domain", help="Discovered domain (not an index)."),
    alias: str = typer.Option(..., "--alias", help="Discovered public alias address."),
    destination: str = typer.Option(
        ...,
        "--destination",
        help="Discovered forwarding destination address (not an index).",
    ),
    identity_name: str = typer.Option(
        ...,
        "--identity-name",
        help="Explicit logical Identity name for the chosen public alias.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Select domain, alias, and destination from complete discovery."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.select_provider_binding(
            domain=domain,
            alias=alias,
            forwarding_destination=destination,
            identity_name=identity_name,
        )
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"identity: {identity_name}")


@template_app.command("select-principal")
def template_select_principal_cmd(
    principal: str = typer.Argument(..., help="Trusted principal (ALIASTER_AGENT)."),
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Record the trusted principal. Must match policy.grants and ALIASTER_AGENT."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.select_principal(principal)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"principal: {principal}")


@template_app.command("select-recipient-policy")
def template_select_recipient_policy_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    mode: str = typer.Option(
        "deny-new-send",
        "--mode",
        help="deny-new-send | allow-all | allowlist | denylist",
    ),
    allow_all_confirmed: bool = typer.Option(
        False,
        "--allow-all-confirmed/--no-allow-all-confirmed",
        help="Separate high-risk confirmation for allow-all (not implied by --mode).",
    ),
    recipients: str = typer.Option(
        "",
        "--recipients",
        help="Comma-separated user-entered emails for allowlist/denylist. No preset.",
    ),
    domains: str = typer.Option(
        "",
        "--domains",
        help="Comma-separated user-entered domains for allowlist/denylist. No *.",
    ),
    daily_quota: int = typer.Option(20, "--daily-quota", help="Per-principal UTC daily quota."),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Set the new-send recipient policy. Default is deny-new-send."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    rec_list = [item.strip() for item in recipients.split(",") if item.strip()]
    dom_list = [item.strip() for item in domains.split(",") if item.strip()]
    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.select_recipient_policy(
            mode,
            allow_all_confirmed=allow_all_confirmed,
            recipients=rec_list or None,
            domains=dom_list or None,
            daily_quota=daily_quota,
        )
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"recipient_policy: {mode}")


@template_app.command("edit-policy")
def template_edit_policy_cmd(
    workspace: str = typer.Option(".", "--workspace"),
    mode: str = typer.Option(..., "--mode", help="deny-new-send | allow-all | allowlist | denylist"),
    allow_all_confirmed: bool = typer.Option(False, "--allow-all-confirmed"),
    recipients: str = typer.Option("", "--recipients"),
    domains: str = typer.Option("", "--domains"),
    daily_quota: int | None = typer.Option(None, "--daily-quota"),
    principal: str | None = typer.Option(None, "--principal"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Revalidate a policy edit locally and restore the prior policy on failure."""
    from aliaster.template import TemplateError, TemplateOrchestrator
    from aliaster.exceptions import IdentityConfigError

    try:
        snap = TemplateOrchestrator(Path(workspace)).edit_policy(
            mode=mode, allow_all_confirmed=allow_all_confirmed,
            recipients=[x.strip() for x in recipients.split(",") if x.strip()] or None,
            domains=[x.strip() for x in domains.split(",") if x.strip()] or None,
            daily_quota=daily_quota, principal=principal,
        )
    except (TemplateError, IdentityConfigError) as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
    else:
        typer.echo(f"state: {snap.state.value}")
        typer.echo("policy revalidation completed")


@template_app.command("select-mail-binding")
def template_select_mail_binding_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    mode: str = typer.Option(
        ...,
        "--mode",
        help="match-forwarding | dedicated-outbound | skipped",
    ),
    transport: str | None = typer.Option(
        None, "--transport", help="Single non-secret Transport selector (for example gmail-a)."
    ),
    driver: str | None = typer.Option(
        None,
        "--driver",
        help="Explicit MailTransport driver. Never inferred from an email domain.",
    ),
    account_address: str | None = typer.Option(
        None,
        "--account-address",
        help="Verified Transport account address (required for dedicated-outbound).",
    ),
    acknowledge_fallback: bool = typer.Option(
        False,
        "--acknowledge-fallback/--no-acknowledge-fallback",
        help="Required to persist dedicated replacement of match-forwarding.",
    ),
    acknowledge_capability_loss: bool = typer.Option(
        False,
        "--acknowledge-capability-loss/--no-acknowledge-capability-loss",
        help="Required when the single Transport cannot prove READ/REPLY.",
    ),
    confirm_skip_downgrade: bool = typer.Option(
        False,
        "--confirm-skip-downgrade/--no-confirm-skip-downgrade",
        help="Required when Skip would rewrite a send-capable recipient mode.",
    ),
    repair_declined: bool = typer.Option(
        False,
        "--repair-declined/--no-repair-declined",
        help="Caller declined preferred-path credential repair before fallback.",
    ),
    retain_existing: bool = typer.Option(
        False,
        "--retain-existing/--no-retain-existing",
        help="Reconfiguration Skip: keep one existing freshly verified Transport.",
    ),
    fallback_from: str | None = typer.Option(
        None, "--fallback-from", help="Set to match-forwarding when recording replacement."
    ),
    vault_revision: str | None = typer.Option(
        None,
        "--vault-revision",
        help="Host vault revision for GMAIL_OAUTH_TOKEN_PATH (not the token).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Choose the one Identity Transport: match, dedicated replacement, or Skip."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.select_mail_binding(
            mode,
            transport=transport,
            driver=driver,
            account_address=account_address,
            acknowledge_fallback=acknowledge_fallback,
            acknowledge_capability_loss=acknowledge_capability_loss,
            confirm_skip_downgrade=confirm_skip_downgrade,
            repair_declined=repair_declined,
            retain_existing=retain_existing,
            fallback_from=fallback_from,
            vault_revision=vault_revision,
        )
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"mail_binding: {mode}")


@template_app.command("generate-config")
def template_generate_config_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Write identities.yaml (state CREATED) and secret-free runtime config."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.generate_config()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo("config: identities.yaml")


@template_app.command("reprove-binding")
def template_reprove_binding_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Re-run discovery and the live Transport probe after a pin/version change.

    Allowed from CONFIGURED, PREFLIGHT_PASSED, IDENTITY_ACTIVATED, and
    ACTIVE. Intermediate gate states reset to CONFIGURED so a stale health
    record cannot linger as a passed preflight. User choices are not
    re-asked. If the alias, forwarding destination, Transport account, or
    recipient policy no longer match, fails closed; use the full
    reconfigure flow. Production never honors ALIASTER_GMAIL_FAKE. MCP
    stays disabled until preflight → activate-identity → finalize.
    """
    from aliaster.template import TemplateError

    orch = _template_orchestrator(workspace)
    try:
        snap = orch.reprove_binding()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo("binding: re-proved")
    typer.echo("mcp_enabled: false")


@template_app.command("preflight")
def template_preflight_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Run the strict Grok Bot doctor gate (prospective ACTIVE). Does not activate."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.run_preflight()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    health = snap.health
    if health is not None:
        typer.echo(f"preflight_ok: {health.ok}")
        if health.reported_capabilities:
            typer.echo("effective_capabilities: " + ",".join(health.reported_capabilities))


@template_app.command("activate-identity")
def template_activate_identity_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    actor: str | None = typer.Option(
        None,
        "--actor",
        help="Trusted principal / template host actor. Defaults to selected principal.",
    ),
    reason: str = typer.Option(
        "template-onboarding CREATED→ACTIVE",
        "--reason",
        help="Why this CREATED→ACTIVE transition is happening.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Audited Registry CREATED→ACTIVE. Does not enable MCP tools."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.activate_identity(actor=actor or "", reason=reason)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo("activation: CREATED→ACTIVE")
    typer.echo("mcp_enabled: false")


@template_app.command("finalize")
def template_finalize_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Verify persisted ACTIVE + fingerprints, then enable the proved MCP subset."""
    from aliaster.template import TemplateError, TemplateOrchestrator

    orch = TemplateOrchestrator(Path(workspace))
    try:
        snap = orch.finalize_activation()
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"mcp_enabled: {snap.connector.enabled}")
    if snap.connector.effective_capabilities:
        typer.echo(
            "effective_capabilities: " + ",".join(snap.connector.effective_capabilities)
        )


@template_app.command("apply-policy")
def template_apply_policy_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    mode: str = typer.Option(
        "deny-new-send",
        "--mode",
        help="deny-new-send | allow-all | allowlist | denylist",
    ),
    allow_all_confirmed: bool = typer.Option(
        False,
        "--allow-all-confirmed/--no-allow-all-confirmed",
        help="Separate high-risk confirmation for allow-all (not implied by --mode).",
    ),
    recipients: str = typer.Option(
        "",
        "--recipients",
        help="Comma-separated user-entered emails for allowlist/denylist. No preset.",
    ),
    domains: str = typer.Option(
        "",
        "--domains",
        help="Comma-separated user-entered domains for allowlist/denylist. No *.",
    ),
    daily_quota: int = typer.Option(20, "--daily-quota", help="Per-principal UTC daily quota."),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Rewrite recipient policy into identities.yaml. Empty lists stay invalid."""
    from aliaster.template import TemplateError

    rec_list = [item.strip() for item in recipients.split(",") if item.strip()]
    dom_list = [item.strip() for item in domains.split(",") if item.strip()]
    orch = _template_orchestrator(workspace)
    try:
        snap = orch.apply_policy_edit(
            mode=mode,
            allow_all_confirmed=allow_all_confirmed,
            recipients=rec_list or None,
            domains=dom_list or None,
            daily_quota=daily_quota,
        )
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"recipient_policy: {mode}")


@template_app.command("add-identity")
def template_add_identity_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    name: str = typer.Option(
        ...,
        "--name",
        help="Explicit logical Identity name (not a list position).",
    ),
    alias: str = typer.Option(
        ...,
        "--alias",
        help="Public alias on a discovered domain. Same mailbox/transport as the first Identity.",
    ),
    send_mode: str | None = typer.Option(
        None,
        "--send-mode",
        help="Optional per-identity send_mode: read-only | reply-only | new-thread | allow.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Add another Identity and rewrite identities.yaml (CREATED). No YAML hand-edit."""
    from aliaster.template import TemplateError

    orch = _template_orchestrator(workspace)
    try:
        snap = orch.add_identity(name=name, public_alias=alias, send_mode=send_mode)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"identity: {name}")
    if send_mode:
        typer.echo(f"send_mode: {send_mode}")


@template_app.command("set-identity-send-mode")
def template_set_identity_send_mode_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    name: str = typer.Option(
        ...,
        "--name",
        help="Explicit logical Identity name (not a list position).",
    ),
    send_mode: str = typer.Option(
        ...,
        "--send-mode",
        help="Per-identity send_mode: read-only | reply-only | new-thread | allow.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
) -> None:
    """Set one Identity send_mode in selections and rewrite identities.yaml."""
    from aliaster.template import TemplateError

    orch = _template_orchestrator(workspace)
    try:
        snap = orch.set_identity_send_mode(name=name, send_mode=send_mode)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        _emit_json(snap.to_dict())
        return
    typer.echo(f"state: {snap.state.value}")
    typer.echo(f"identity: {name}")
    typer.echo(f"send_mode: {send_mode}")


@template_app.command("install-mcp")
def template_install_mcp_cmd(
    workspace: str = typer.Option(
        ".", "--workspace", help="Template work directory (isolated bot checkout)."
    ),
    target: str = typer.Option(
        ...,
        "--target",
        help="Cursor mcp.json to merge. Never writes secrets. Does not default to ~/.cursor/mcp.json.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the merged document as JSON."),
) -> None:
    """Install the workspace Cursor MCP registration into a target file."""
    from aliaster.template import TemplateError

    orch = _template_orchestrator(workspace)
    try:
        merged = orch.install_mcp(target)
    except TemplateError as exc:
        _fail_message(str(exc))
    if as_json:
        from aliaster.template.connector import public_cursor_mcp_install_document

        _emit_json(public_cursor_mcp_install_document(merged))
        return
    typer.echo(f"installed: {target}")


@discover_app.command("alias-provider")
def discover_alias_provider_cmd(
    provider: str = typer.Option(
        ...,
        "--provider",
        help="simplelogin | addy | cloudflare",
    ),
    as_json: bool = typer.Option(
        True,
        "--json/--human",
        help="Emit the versioned discovery document (default JSON).",
    ),
    workspace: str | None = typer.Option(
        None,
        "--workspace",
        help="Optional template work directory. When set, advances DISCOVERED.",
    ),
) -> None:
    """Enumerate domains, public aliases, and forwarding destinations.

    Trusted onboarding/operator command. Not an MCP tool. Secrets are read
    from the process environment only (no credential flags).
    """
    from aliaster.discovery import (
        WARNING_RATE_LIMITED,
        WARNING_UNAUTHORIZED,
        discover_alias_provider,
        forbidden_fields_at,
    )
    from aliaster.template import TemplateError, TemplateOrchestrator
    from aliaster.template.errors import TemplateSecretError
    from aliaster.template.states import normalize_provider

    try:
        normalized = normalize_provider(provider)
    except TemplateError as exc:
        _fail_message(str(exc))

    if workspace:
        orch = TemplateOrchestrator(Path(workspace))
        try:
            snap = orch.discover_provider(provider=normalized)
        except TemplateError as exc:
            _fail_message(str(exc))
        payload = snap.discovery or {}
        leaked = forbidden_fields_at(payload)
        if leaked:
            _fail_message("discovery output failed redaction")
        if as_json:
            _emit_json(payload)
        else:
            _print_discovery_human(payload)
        warnings = payload.get("warnings") or []
        if WARNING_UNAUTHORIZED in warnings or WARNING_RATE_LIMITED in warnings:
            raise typer.Exit(code=1)
        return

    try:
        payload = discover_alias_provider(normalized)
    except TemplateSecretError as exc:
        _fail_message(str(exc))
    except TemplateError as exc:
        _fail_message(str(exc))
    leaked = forbidden_fields_at(payload)
    if leaked:
        _fail_message("discovery output failed redaction")
    if as_json:
        _emit_json(payload)
    else:
        _print_discovery_human(payload)
    warnings = payload.get("warnings") or []
    if WARNING_UNAUTHORIZED in warnings or WARNING_RATE_LIMITED in warnings:
        raise typer.Exit(code=1)


def _print_discovery_human(payload: dict[str, Any]) -> None:
    typer.echo(f"provider: {payload.get('provider')}")
    typer.echo(f"complete: {payload.get('complete')}")
    typer.echo(f"setup_blocked: {payload.get('setup_blocked')}")
    if payload.get("message"):
        typer.echo(str(payload["message"]))
    typer.echo("domains:")
    for item in payload.get("domains") or []:
        flag = "usable" if item.get("usable") else item.get("unavailable_reason") or "unusable"
        typer.echo(f"  {item.get('domain')} ({flag})")
    typer.echo("aliases:")
    for item in payload.get("aliases") or []:
        flag = "enabled" if item.get("enabled") else "disabled"
        dests = ", ".join(item.get("destination_addresses") or []) or "(none)"
        typer.echo(f"  {item.get('address')} {flag} -> {dests}")
    typer.echo("destinations:")
    for item in payload.get("destinations") or []:
        flag = "usable" if item.get("usable") else item.get("unavailable_reason") or "unusable"
        typer.echo(f"  {item.get('address')} ({flag})")
    if payload.get("next_action"):
        typer.echo(f"next_action: {payload.get('next_action')}")
    typer.echo("free_text_destination: no")


@app.command("doctor")
def doctor(
    as_json: bool = typer.Option(False, "--json", help="Emit the report as JSON."),
    profile: str = typer.Option(
        "offline",
        "--profile",
        help="offline (local diagnostic), grokbot (strict Grok Bot gate), or local (strict + Fake).",
    ),
    target_state: str | None = typer.Option(
        None,
        "--target-state",
        help="Prospective lifecycle state to preflight (Grok Bot: ACTIVE).",
    ),
    workspace: str | None = typer.Option(
        None,
        "--workspace",
        help="Optional template work directory for binding proof / fingerprint.",
    ),
) -> None:
    """Fail-closed configuration self-check.

    Default offline profile warns about missing credentials. ``--profile grokbot``
    is the strict Grok Bot activation gate (AliasProvider + Transport creds,
    destination binding, account probe). Exit code is non-zero if any required
    check is not green.
    """
    from aliaster.doctor import STATUS_ERROR, STATUS_OK, run_doctor

    ws = Path(workspace) if workspace else Path.cwd()
    report = run_doctor(
        profile=profile,
        target_state=target_state,
        workspace=ws if (ws / ".aliaster").is_dir() else (Path(workspace) if workspace else None),
    )
    if as_json:
        _emit_json(report.to_dict())
    else:
        for check in report.checks:
            symbol = {STATUS_OK: "ok  ", "warn": "warn", STATUS_ERROR: "FAIL"}.get(
                check.status, check.status
            )
            typer.echo(f"[{symbol}] {check.name}: {check.detail}")
        if report.effective_capabilities:
            typer.echo(
                "effective_capabilities: " + ",".join(report.effective_capabilities)
            )
        typer.echo(f"\n{'OK' if report.ok else 'PROBLEMS FOUND'}")
    if not report.ok:
        raise typer.Exit(code=1)


@app.command("whoami")
def whoami(
    as_json: bool = typer.Option(False, "--json", help="Print raw JSON."),
) -> None:
    """Show SimpleLogin account info (validates the API key)."""
    with session() as s:
        info = s.user_info()
    if as_json:
        _emit_json(info)
        return
    _kv("name", info.get("name") or "")
    _kv("email", info.get("email") or "")
    _kv("premium", _yesno(info.get("is_premium")))
    _kv("in_trial", _yesno(info.get("in_trial")))
    if info.get("trial_end_timestamp") is not None:
        _kv("trial_end", info.get("trial_end_timestamp"))
    if info.get("max_alias_free_plan") is not None:
        _kv("max_alias_free_plan", info.get("max_alias_free_plan"))


@app.command("stats")
def stats(
    as_json: bool = typer.Option(False, "--json", help="Print raw JSON."),
) -> None:
    """Show alias / forward / reply / block counts."""
    with session() as s:
        data = s.stats()
    if as_json:
        _emit_json(data)
        return
    _kv("aliases", data.get("nb_alias", ""))
    _kv("forwarded", data.get("nb_forward", ""))
    _kv("replied", data.get("nb_reply", ""))
    _kv("blocked", data.get("nb_block", ""))


@alias_app.command("list")
def alias_list(
    domain: str | None = typer.Option(None, "--domain", help="Filter by domain (must be allowlisted)."),
    enabled: bool = typer.Option(False, "--enabled", help="Only enabled aliases."),
    disabled: bool = typer.Option(False, "--disabled", help="Only disabled aliases."),
    query: str | None = typer.Option(None, "--query", help="Case-insensitive match on email, name, or note."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON array."),
) -> None:
    """List aliases (paginated), filtered to the domain allowlist."""
    if enabled and disabled:
        typer.secho("use only one of --enabled or --disabled", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=1)
    with session() as s:
        aliases = s.list_aliases(domain=domain)
        aliases = _filter_aliases(
            aliases,
            domain=domain,
            enabled_only=enabled,
            disabled_only=disabled,
            query=query,
        )
    if as_json:
        _emit_json(aliases)
        return
    _print_alias_table(aliases)


@alias_app.command("get")
def alias_get(
    identifier: str = typer.Argument(..., help="Alias email or numeric id."),
    as_json: bool = typer.Option(False, "--json", help="Print raw JSON."),
) -> None:
    """Show one alias (resolved by email or id)."""
    with session() as s:
        alias = s.get_alias(identifier)
    if as_json:
        _emit_json(alias)
        return
    _print_alias(alias)


@alias_app.command("toggle")
def alias_toggle(
    identifier: str = typer.Argument(..., help="Alias email or numeric id."),
    enable: bool = typer.Option(
        False,
        "--enable",
        help="Set forwarding on (idempotent; no-op if already enabled). Prefer this over a bare flip.",
    ),
    disable: bool = typer.Option(
        False,
        "--disable",
        help="Set forwarding off (idempotent; no-op if already disabled). Prefer this over a bare flip.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print raw JSON."),
) -> None:
    """Enable, disable, or flip forwarding for an alias.

    Bare ``toggle`` flips state. Retrying after a partial failure (for example
    an audit-log write error on an older build) can flip it back. Prefer
    ``--enable`` / ``--disable``, which are idempotent.
    """
    if enable and disable:
        typer.secho("use only one of --enable or --disable", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=1)
    desired: bool | None = True if enable else False if disable else None
    with session() as s:
        result = s.toggle_alias(identifier, enabled=desired)
    email = result.get("email") or identifier
    before = bool(result.get("from"))
    after = bool(result.get("to") if "to" in result else result.get("enabled"))
    changed = bool(result.get("changed"))
    if as_json:
        _emit_json(
            {
                "id": result.get("id"),
                "email": result.get("email"),
                "enabled": {"from": before, "to": after},
                "changed": changed,
            }
        )
        return
    if not changed:
        state = "enabled" if after else "disabled"
        typer.echo(f"{email} already {state}")
        return
    typer.echo(f"toggled {email}")
    typer.echo(f"enabled: {before} → {after}")


@contact_app.command("list")
def contact_list(
    alias_identifier: str = typer.Argument(..., metavar="ALIAS", help="Alias email or numeric id."),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Print JSON array. Default omits reverse_alias_address and alias_id.",
    ),
    include_transport: bool = typer.Option(
        False,
        "--include-transport",
        help=_INCLUDE_TRANSPORT_HELP,
    ),
) -> None:
    """INTERNAL: list reverse-alias contacts for an alias.

    Operators on trusted machines only. Default human and ``--json`` omit
    reverse aliases and ``alias_id``. Pass ``--include-transport`` to dump
    raw SimpleLogin transport fields. Readonly mode does not lift this gate.
    """
    with session() as s:
        contacts = s.list_contacts(alias_identifier)
    _warn_internal_transport()
    if as_json:
        _emit_json([_contact_public(item, include_transport=include_transport) for item in contacts])
        return
    _print_contact_table(contacts, include_transport=include_transport)


@contact_app.command("create")
def contact_create(
    alias_identifier: str = typer.Argument(..., metavar="ALIAS", help="Alias email or numeric id."),
    contact_email: str = typer.Argument(..., metavar="CONTACT-EMAIL", help="External recipient email."),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Print JSON. Default omits reverse_alias_address and alias_id.",
    ),
    include_transport: bool = typer.Option(
        False,
        "--include-transport",
        help=_INCLUDE_TRANSPORT_HELP,
    ),
) -> None:
    """INTERNAL: create a contact. Reverse alias is omitted unless ``--include-transport``.

    Operators on trusted machines only. Same write as ``prepare-send``. Do
    **not** register this as an LLM tool.
    """
    with session() as s:
        created = s.create_contact(alias_identifier, contact_email)
    _warn_internal_transport()
    if as_json:
        _emit_json(_contact_public(created, include_transport=include_transport))
        return
    _print_contact_create(
        created,
        alias_identifier=alias_identifier,
        contact_email=contact_email,
        include_transport=include_transport,
    )


def _run_local(fn):  # noqa: ANN001
    """Run a local (no SimpleLogin) action, mapping identity/config errors."""
    try:
        return fn()
    except ValueError as exc:
        typer.secho(str(exc), err=True, fg=typer.colors.RED)
        raise typer.Exit(code=1) from exc
    except SlctlError as exc:
        _fail(exc)


def _print_identity(item: Identity) -> None:
    _kv("name", item.name)
    _kv("alias", item.alias)
    _kv("mailbox", item.mailbox)
    _kv("state", item.state)


def _print_identity_table(items: list[Identity]) -> None:
    if not items:
        typer.echo("No identities.")
        return
    rows = [["NAME", "ALIAS", "MAILBOX", "STATE"]]
    for item in items:
        rows.append([item.name, item.alias, item.mailbox, item.state])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        typer.echo("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))


def _print_prepare(result: PrepareSendResult, *, include_transport: bool = False) -> None:
    verb = "reused existing contact" if result.existed else "created contact"
    typer.echo(f"{verb} for identity {result.identity}")
    _kv("identity", result.identity)
    _kv("alias", result.alias)
    _kv("mailbox", result.mailbox)
    _kv("recipient", result.recipient)
    _kv("existed", _yesno(result.existed))
    if result.contact_id is not None:
        _kv("contact_id", result.contact_id)
    if result.case_id:
        _kv("case_id", result.case_id)
    reverse = result.reverse_alias_address
    if include_transport:
        typer.echo("")
        typer.secho("reverse_alias_address  (internal transport — Gmail To:)", bold=True)
        typer.secho(str(reverse) if reverse else "(missing from API response)", bold=True)
        if reverse:
            typer.echo("")
            typer.echo(f"Gmail To: {reverse}")
            typer.echo(f"Recipient sees From as {result.alias}, not your mailbox.")
            typer.echo("Do not paste this address into an Agent / LLM tool result.")
        return
    if reverse:
        _kv("reverse_alias", redact_reverse_alias(reverse))
    typer.echo("transport omitted (pass --include-transport on a trusted machine)")


def _print_contact_create(
    created: dict[str, Any],
    *,
    alias_identifier: str,
    contact_email: str,
    include_transport: bool,
) -> None:
    existed = bool(created.get("existed"))
    verb = "already existed" if existed else "created"
    alias_email = created.get("alias_email") or alias_identifier
    typer.echo(f"{verb} contact on {alias_email}")
    _kv("contact", created.get("contact") or contact_email)
    _kv("existed", _yesno(existed))
    reverse = created.get("reverse_alias_address") or ""
    if include_transport:
        typer.echo("")
        typer.secho("reverse_alias_address", bold=True)
        typer.secho(str(reverse) if reverse else "(missing from API response)", bold=True)
        if reverse:
            typer.echo("")
            typer.echo(f"Send from Gmail To: {reverse}")
            typer.echo("The recipient sees From as the alias, not your mailbox.")
        return
    if reverse:
        _kv("reverse_alias", redact_reverse_alias(reverse))
    typer.echo("transport omitted (pass --include-transport on a trusted machine)")


def _print_case(case: Case, *, include_reverse: bool = False) -> None:
    data = case.to_dict(include_reverse=include_reverse)
    _kv("case_id", data.get("case_id") or "")
    _kv("provider", data.get("provider") or "")
    _kv("identity", data.get("identity") or "")
    _kv("recipient", data.get("recipient") or "")
    _kv("gmail_thread_id", data.get("gmail_thread_id") or "")
    _kv("reverse_alias", data.get("reverse_alias") or "")
    _kv("simplelogin_contact_id", data.get("simplelogin_contact_id") or "")
    _kv("status", data.get("status") or "")
    _kv("agent", data.get("agent") or "")
    _kv("external_ticket", data.get("external_ticket") or "")
    _kv("last_message_at", data.get("last_message_at") or "")
    _kv("next_action", data.get("next_action") or "")
    _kv("updated_at", data.get("updated_at") or "")


def _print_case_table(cases: list[Case]) -> None:
    if not cases:
        typer.echo("No cases.")
        return
    rows = [["CASE_ID", "IDENTITY", "RECIPIENT", "STATUS", "AGENT", "UPDATED"]]
    for item in cases:
        rows.append(
            [
                item.case_id,
                item.identity or "",
                item.recipient or "",
                item.status or "",
                item.agent or "",
                item.updated_at or "",
            ]
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        typer.echo("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))


@identity_app.command("list")
def identity_list(
    as_json: bool = typer.Option(False, "--json", help="Print JSON array."),
) -> None:
    """List logical identities from identities.yaml (local; no API key)."""

    def _do():  # noqa: ANN202
        mapping = load_identities()
        mapping.ensure_overlay()
        return mapping

    mapping = _run_local(_do)
    items = list(mapping.identities)
    if as_json:
        _emit_json(
            {
                "path": str(mapping.path),
                "identities": [
                    {
                        "name": item.name,
                        "alias": item.alias,
                        "mailbox": item.mailbox,
                        "state": item.state,
                    }
                    for item in items
                ],
            }
        )
        return
    _print_identity_table(items)


@identity_app.command("resolve")
def identity_resolve(
    name: str = typer.Argument(..., help="Logical name (cursor) or alias email."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Resolve a logical name or alias email to alias + mailbox id."""
    item = _run_local(lambda: resolve_identity(name))
    if as_json:
        _emit_json(
            {
                "name": item.name,
                "alias": item.alias,
                "mailbox": item.mailbox,
                "state": item.state,
            }
        )
        return
    _print_identity(item)


@identity_app.command("transition")
def identity_transition(
    name: str = typer.Argument(..., help="Logical identity name or alias."),
    target: str = typer.Argument(
        ...,
        help="Target lifecycle state (CREATED/ACTIVE/COMPROMISED/DISABLED/ROTATED/RETIRED).",
    ),
    agent: str = typer.Option(
        ...,
        "--agent",
        help="Attributable principal. Required; empty values fail closed.",
    ),
    reason: str = typer.Option(
        ...,
        "--reason",
        help="Why this transition is happening. Required.",
    ),
    new_identity: bool = typer.Option(
        False,
        "--new-identity",
        help=(
            "On ROTATED, mint a brand-new linked Identity instead of keeping "
            "the name stable. Requires policy.lifecycle.rotation."
            "new_identity_on_rotate and --new-name / --new-alias."
        ),
    ),
    new_name: str | None = typer.Option(
        None, "--new-name", help="Logical name for the rotated-to Identity."
    ),
    new_alias: str | None = typer.Option(
        None, "--new-alias", help="Fresh alias email for the rotated-to Identity."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """INTERNAL: attributed Identity lifecycle transition. Not an Agent tool.

    COMPROMISED / DISABLED resolve the AliasProvider from the identity
    catalog and call ``disable_alias`` before persist when the driver
    advertises DISABLE_ALIAS. A failed disable fails closed: Registry
    state is not updated. ``--new-identity`` (ROTATED only) mints a fresh
    linked Identity (see policy.lifecycle.rotation). Output is name,
    from/to state, version, agent, and reason only — never reverse aliases,
    vendor ids, alias_id, mailbox selectors, or bindings.
    """
    mapping = _run_local(load_identities)
    from aliaster.slctl.lifecycle_cli import (
        open_identity_case_store,
        template_identity_block_reason,
    )

    blocked = template_identity_block_reason(
        mapping.path,
        target=target,
        new_identity=new_identity,
    )
    if blocked:
        _fail_message(blocked)
    store = open_identity_case_store(mapping.path)
    try:
        mapping.ensure_overlay(store)
        current = _run_local(
            lambda: mapping.registry.resolve(name, require_usable=False)
        )

        if new_identity:
            if normalize_lifecycle_state(target) != "ROTATED":
                _fail_message("--new-identity is only valid when transitioning to ROTATED")
            if not (new_name or "").strip() or not (new_alias or "").strip():
                _fail_message("--new-identity requires --new-name and --new-alias")

            def _rotate() -> dict[str, Any]:
                old, new = mapping.registry.rotate_to_new_identity(
                    current.identity_id,
                    new_name=new_name or "",
                    new_alias=new_alias or "",
                    agent=agent,
                    reason=reason,
                    store=store,
                )
                return {
                    "identity": old.name,
                    "from_state": current.state,
                    "to_state": old.state,
                    "version": old.version,
                    "agent": (agent or "").strip(),
                    "reason": (reason or "").strip(),
                    "new_identity": new.name,
                    "new_identity_state": new.state,
                }

            payload = _run_local(_rotate)
            if as_json:
                _emit_json(payload)
                return
            _kv("identity", payload["identity"])
            _kv("from_state", payload["from_state"])
            _kv("to_state", payload["to_state"])
            _kv("version", payload["version"])
            _kv("new_identity", payload["new_identity"])
            _kv("new_identity_state", payload["new_identity_state"])
            _kv("agent", payload["agent"])
            _kv("reason", payload["reason"])
            return

        def _require_attribution() -> None:
            if not (agent or "").strip():
                raise InvalidLifecycleTransitionError(
                    current.state,
                    target,
                    detail="agent is required for a lifecycle transition",
                )
            if not (reason or "").strip():
                raise InvalidLifecycleTransitionError(
                    current.state,
                    target,
                    detail="reason is required for a lifecycle transition",
                )

        _run_local(_require_attribution)
        probe = mapping.alias_provider_for(current)
        needs_disable = mapping.registry.alias_disable_required(
            current, normalize_lifecycle_state(target), alias_provider=probe
        )

        def _commit(provider: Any) -> dict[str, Any]:
            updated = mapping.registry.transition(
                current.identity_id,
                target,
                agent=agent,
                reason=reason,
                store=store,
                alias_provider=provider,
            )
            return {
                "identity": updated.name,
                "from_state": current.state,
                "to_state": updated.state,
                "version": updated.version,
                "agent": (agent or "").strip(),
                "reason": (reason or "").strip(),
            }

        if needs_disable:
            with alias_runtime(getattr(probe, "driver", None) or "simplelogin") as runtime:
                provider = mapping.alias_provider_for(current, session=runtime)
                payload = _run_local(lambda: _commit(provider))
        else:
            payload = _run_local(lambda: _commit(probe))
    finally:
        store.close()
    if as_json:
        _emit_json(payload)
        return
    _kv("identity", payload["identity"])
    _kv("from_state", payload["from_state"])
    _kv("to_state", payload["to_state"])
    _kv("version", payload["version"])
    _kv("agent", payload["agent"])
    _kv("reason", payload["reason"])


@identity_app.command("provision")
def identity_provision(
    site: str = typer.Argument(
        ...,
        help="Site or registrable domain (e.g. amazon.com or https://www.amazon.com/foo).",
    ),
    agent: str = typer.Option(
        ...,
        "--agent",
        help="Attributable principal. Required; empty values fail closed.",
    ),
    reason: str = typer.Option(
        ...,
        "--reason",
        help="Why this Identity is being provisioned. Required.",
    ),
    correspondent: str | None = typer.Option(
        None,
        "--correspondent",
        help="Optional correspondent email on the same registrable domain.",
    ),
    as_identity: str | None = typer.Option(
        None,
        "--as",
        help=(
            "Explicit logical name for same-domain separation (for example "
            "shopping.amazon.work). Only allowed for sites listed under "
            "policy.provisioning.overrides; otherwise fails closed."
        ),
    ),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """INTERNAL: policy-gated Identity auto-provision. Not an Agent tool.

    Flow: policy check → AliasProvider.create_alias (session facade for the
    configured driver) → Registry CREATED→ACTIVE → Agent-safe
    {identity, state, reused}.
    Default granularity is one Identity per registrable domain. ``--as`` opts
    into explicit same-domain separation (only for sites under
    policy.provisioning.overrides). Idempotent per (explicit or domain) key.
    Fail-closed on deny, ambiguity, or missing capability. Never writes
    identities.yaml; never loads identities.example.yaml.
    """
    from aliaster.slctl.lifecycle_cli import template_provision_block_message

    blocked = template_provision_block_message()
    if blocked:
        _fail_message(blocked)
    mapping = _run_local(load_identities)
    store = CaseStore.open_default()
    try:
        mapping.ensure_overlay(store)

        def _commit(runtime: Any) -> dict[str, Any]:
            result = provision_identity(
                site,
                agent=agent,
                reason=reason,
                mapping=mapping,
                store=store,
                session=runtime,
                correspondent=correspondent,
                as_identity=as_identity,
            )
            return result.to_agent_dict()

        selector = mapping.policy.provisioning.alias_provider
        driver = mapping.alias_providers.driver_for(selector)
        with alias_runtime(driver) as runtime:
            payload = _run_local(lambda: _commit(runtime))
    finally:
        store.close()
    if as_json:
        _emit_json(payload)
        return
    _kv("identity", payload["identity"])
    _kv("state", payload["state"])
    _kv("reused", payload["reused"])


@identity_app.command("delete-alias")
def identity_delete_alias(
    name: str = typer.Argument(..., help="Logical identity name or alias."),
    agent: str = typer.Option(
        ...,
        "--agent",
        help="Attributable principal. Required; empty values fail closed.",
    ),
    reason: str = typer.Option(
        ...,
        "--reason",
        help="Why the provider alias is being deleted. Required.",
    ),
    admin: bool = typer.Option(
        False,
        "--admin",
        help="Administrative grant for the irreversible provider-side delete.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """INTERNAL: irreversibly delete a RETIRED Identity's provider alias.

    Fail-closed and administrative. Requires
    ``policy.lifecycle.provider_delete.enabled``, ``--admin`` (unless the
    grant is disabled), a RETIRED Identity whose driver advertises
    DELETE_ALIAS, the retention window elapsed, and no unreconciled outbox
    operations. Lifecycle state stays RETIRED; the audit trail remains.
    Output is name / state / agent / reason only — never reverse aliases,
    vendor ids, alias_id, mailbox selectors, or bindings.
    """
    mapping = _run_local(load_identities)
    store = CaseStore.open_default()
    try:
        mapping.ensure_overlay(store)
        current = _run_local(
            lambda: mapping.registry.resolve(name, require_usable=False)
        )
        # Cheap, session-free denials first (enabled / admin / RETIRED /
        # DELETE_ALIAS capability) so a denied request never needs creds.
        _run_local(
            lambda: mapping.registry.ensure_provider_delete_allowed(
                current, admin=admin
            )
        )
        probe = mapping.alias_provider_for(current)
        driver = getattr(probe, "driver", None) or "simplelogin"

        def _commit(provider: Any) -> dict[str, Any]:
            updated = mapping.registry.delete_provider_alias(
                current.identity_id,
                agent=agent,
                reason=reason,
                store=store,
                alias_provider=provider,
                admin=admin,
            )
            return {
                "identity": updated.name,
                "state": updated.state,
                "agent": (agent or "").strip(),
                "reason": (reason or "").strip(),
                "deleted": True,
            }

        with alias_runtime(driver) as runtime:
            provider = mapping.alias_provider_for(current, session=runtime)
            payload = _run_local(lambda: _commit(provider))
    finally:
        store.close()
    if as_json:
        _emit_json(payload)
        return
    _kv("identity", payload["identity"])
    _kv("state", payload["state"])
    _kv("deleted", _yesno(payload["deleted"]))
    _kv("agent", payload["agent"])
    _kv("reason", payload["reason"])


@app.command(
    "prepare-send",
    rich_help_panel="Internal (operators / trusted machines)",
)
def prepare_send_cmd(
    identity: str = typer.Argument(..., help="Logical identity name or alias email."),
    recipient: str = typer.Argument(..., help="External recipient email."),
    case_id: str | None = typer.Option(
        None,
        "--case-id",
        help="Optional case id to upsert identity / recipient / reverse alias.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Print JSON. Default omits reverse_alias_address (not an Agent payload).",
    ),
    include_transport: bool = typer.Option(
        False,
        "--include-transport",
        help=_INCLUDE_TRANSPORT_HELP,
    ),
) -> None:
    """INTERNAL: ensure a reverse-alias channel exists. Does not send mail.

    Operators on trusted machines only. Do **not** register this command as
    an LLM tool. Default human and ``--json`` omit the reverse alias; pass
    ``--include-transport`` to print it for a local Gmail To: hop.

    Agent-facing API is ``send_mail`` / ``reply_thread`` (not this command).
    The Agent → prepare-send → Gmail path is deprecated transitional.
    """
    mapping = _run_local(load_identities)
    store: CaseStore | None = None
    if case_id:
        try:
            store = CaseStore.open_default()
        except OSError as exc:
            typer.secho(f"cannot open case store: {exc}", err=True, fg=typer.colors.RED)
            raise typer.Exit(code=1) from exc
    try:
        with session() as s:
            try:
                result = prepare_send_transport(
                    identity,
                    recipient,
                    session=s,
                    mapping=mapping,
                    case_store=store,
                    case_id=case_id,
                )
            except ValueError as exc:
                typer.secho(str(exc), err=True, fg=typer.colors.RED)
                raise typer.Exit(code=1) from exc
    finally:
        if store is not None:
            store.close()
    _warn_internal_transport()
    if as_json:
        _emit_json(result.to_dict(include_transport=include_transport))
        return
    _print_prepare(result, include_transport=include_transport)


@case_app.command("upsert")
def case_upsert(
    case_id: str = typer.Argument(..., help="Stable case id (e.g. cursor-ultra-legacy)."),
    provider: str | None = typer.Option(None, "--provider"),
    identity: str | None = typer.Option(None, "--identity"),
    recipient: str | None = typer.Option(None, "--recipient"),
    gmail_thread_id: str | None = typer.Option(None, "--gmail-thread-id"),
    reverse_alias: str | None = typer.Option(
        None,
        "--reverse-alias",
        help="Internal transport address; stored, redacted on get/list.",
    ),
    status: str | None = typer.Option(None, "--status", help="open / waiting / resolved / …"),
    agent: str | None = typer.Option(None, "--agent"),
    external_ticket: str | None = typer.Option(None, "--external-ticket"),
    simplelogin_contact_id: int | None = typer.Option(
        None,
        "--simplelogin-contact-id",
        help="SimpleLogin contact id from create_contact (internal).",
    ),
    last_message_at: str | None = typer.Option(
        None,
        "--last-message-at",
        help="ISO timestamp of the last message on this case.",
    ),
    next_action: str | None = typer.Option(None, "--next-action"),
    as_json: bool = typer.Option(False, "--json", help="Print JSON (reverse alias redacted)."),
) -> None:
    """Insert or patch a case. Omitted flags leave existing fields."""
    def _do() -> Case:
        with CaseStore.open_default() as store:
            return store.upsert(
                case_id,
                provider=provider,
                identity=identity,
                recipient=recipient,
                gmail_thread_id=gmail_thread_id,
                reverse_alias=reverse_alias,
                status=status,
                agent=agent,
                external_ticket=external_ticket,
                simplelogin_contact_id=simplelogin_contact_id,
                last_message_at=last_message_at,
                next_action=next_action,
            )

    case = _run_local(_do)
    if as_json:
        _emit_json(case.to_dict(include_reverse=False))
        return
    _print_case(case)


@case_app.command("get")
def case_get(
    case_id: str = typer.Argument(..., help="Case id."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON (reverse alias redacted)."),
    include_transport: bool = typer.Option(
        False,
        "--include-transport",
        help="Operator dump: plaintext reverse alias + SimpleLogin contact id.",
    ),
) -> None:
    """Show one case. Reverse alias is redacted unless ``--include-transport``."""
    def _do() -> Case:
        with CaseStore.open_default() as store:
            found = store.get(case_id)
            if found is None:
                raise ValueError(f"case not found: {case_id}")
            return found

    case = _run_local(_do)
    if as_json:
        _emit_json(case.to_dict(include_transport=include_transport))
        return
    _print_case(case, include_reverse=include_transport)


@case_app.command("list")
def case_list(
    as_json: bool = typer.Option(False, "--json", help="Print JSON array (reverse alias redacted)."),
) -> None:
    """List cases (newest first). Reverse aliases are redacted."""
    def _do() -> list[Case]:
        with CaseStore.open_default() as store:
            return store.list()

    cases = _run_local(_do)
    if as_json:
        _emit_json([item.to_dict(include_reverse=False) for item in cases])
        return
    _print_case_table(cases)
