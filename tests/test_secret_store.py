"""SecretStore v1 acceptance tests. Design §6 T1–T20 and N1–N21."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from aliaster.agent import assert_agent_payload
from aliaster.exceptions import IdentityConfigError
from aliaster.secret_store import (
    ALREADY_DECLARED,
    AMBIGUOUS_WORKSPACE,
    BACKEND_FILE,
    BACKEND_KEYCHAIN,
    DECLARATION_INVALID,
    DECLARATION_FILENAME,
    ENV_GAC,
    ENV_GMAIL_CACHE,
    ENV_GMAIL_TOKEN,
    ENV_SIMPLELOGIN,
    ENV_SIMPLELOGIN_FILE,
    IDENTITIES_REQUIRED,
    KEYCHAIN_MISSING_SL,
    KEYCHAIN_UNAVAILABLE,
    KEYRING_SERVICE,
    PR64_ARTIFACT,
    SECRET_GMAIL_OAUTH_TOKEN,
    SECRET_GMAIL_REFRESH_CACHE,
    SECRET_SIMPLELOGIN_API_KEY,
    TOKEN_EXISTS,
    UNDECLARED_WRITE,
    UNKNOWN_SECRET,
    UNRECORDED_SOURCE,
    USE_MIGRATE,
    WORKSPACE_REQUIRED,
    Declaration,
    KeychainAdapter,
    KeychainRefreshSink,
    SecretStoreError,
    conflicting_source,
    declaration_path,
    describe_secret_store,
    inject_keychain,
    inspect_secret_backend,
    keychain_username,
    load_declaration,
    migrate_abort,
    migrate_to_file,
    migrate_to_keychain,
    new_store_id,
    probe_keychain,
    resolve_gmail_seed,
    resolve_simplelogin_key,
    secrets_init,
    secrets_set,
    write_authorized_user_to_keychain,
)
from aliaster.slctl.cli import app as root_app
from tests.secret_store_support import (
    CANARY,
    CANARY_REVERSE,
    CANARY_SL,
    EXAMPLE_ACCOUNT,
    HIMALAYA_IDENTITIES,
    MCP_IDENTITIES,
    CountingSpy,
    FakeKeyring,
    assert_canary_absent,
    authorized_user_bytes,
    declare_keychain,
    persist_watch_paths,
    put_managed_secrets,
    rejected_backend,
    sha256_bytes,
    sha256_file,
    sl_gmail_workspace,
    write_desktop_client,
    write_identities,
    write_secret_file,
    write_state_files,
)

_runner = CliRunner()
_SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.fixture
def keyring():
    ring = FakeKeyring()
    with inject_keychain(ring, available=True):
        yield ring


def _answers(tmp_path: Path, **env_over: str) -> Path:
    env = {
        "SIMPLELOGIN_API_KEY": CANARY_SL,
        "ALIASTER_DOMAIN_ALLOWLIST": "example.com",
        "GMAIL_OAUTH_TOKEN_PATH": "/abs/token.json",
        "ALIASTER_AGENT": "grok-bot",
    }
    env.update(env_over)
    payload = {
        "components": ["core", "policy", "alias.simplelogin", "transport.gmail", "mcp"],
        "env": env,
        "policy": {"agent": "grok-bot", "allow_domains": "example.com", "daily_quota": 20},
        "identities": [
            {
                "name": "cursor",
                "alias": "cursor@example.com",
                "mailbox": "personal",
                "send_mode": "allow",
            }
        ],
        "mailboxes": {"personal": {"account": "primary"}},
    }
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _install_flow(monkeypatch: pytest.MonkeyPatch, seed: dict | None = None):
    from aliaster.gmail_live import GMAIL_SCOPES

    payload = seed or json.loads(authorized_user_bytes())
    payload["scopes"] = list(GMAIL_SCOPES)

    class Credentials:
        def __init__(self, data):
            self.data = dict(data)
            self.token = data.get("token")
            self.refresh_token = data.get("refresh_token")
            self.granted_scopes = list(GMAIL_SCOPES)
            self.expired = True

        def has_scopes(self, scopes):
            return set(scopes).issubset(self.data.get("scopes", scopes))

        def to_json(self):
            return json.dumps(self.data)

        def refresh(self, request):
            self.token = "rotated-access-token"
            self.data["token"] = self.token
            self.expired = False

        @classmethod
        def from_authorized_user_info(cls, info, scopes=None):
            return cls(info)

    flow = MagicMock()
    flow.run_local_server.return_value = Credentials(payload)
    factory = MagicMock()
    factory.from_client_config.return_value = flow
    module = types.ModuleType("google_auth_oauthlib.flow")
    module.InstalledAppFlow = factory
    monkeypatch.setitem(sys.modules, "google_auth_oauthlib.flow", module)
    creds_mod = types.ModuleType("google.oauth2.credentials")
    creds_mod.Credentials = Credentials
    monkeypatch.setitem(sys.modules, "google.oauth2.credentials", creds_mod)
    requests_mod = types.ModuleType("google.auth.transport.requests")
    requests_mod.Request = object
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", requests_mod)
    return flow, Credentials


def _mcp_env(monkeypatch: pytest.MonkeyPatch, workspace: Path) -> None:
    write_identities(workspace, MCP_IDENTITIES)
    monkeypatch.setenv("ALIASTER_CONFIG", str(workspace / "identities.yaml"))
    monkeypatch.setenv("ALIASTER_CASES", str(workspace / "cases.db"))
    monkeypatch.setenv("ALIASTER_AGENT", "grok-bot")
    monkeypatch.setenv("ALIASTER_DOMAIN_ALLOWLIST", "example.com")
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)


# --- T1 -----------------------------------------------------------------


def test_t1_migrate_then_delete_sources_reads_keychain_only(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = sl_gmail_workspace(tmp_path)
    result = migrate_to_keychain(tmp_path)
    assert SECRET_SIMPLELOGIN_API_KEY in result.migrated + result.unchanged
    paths["sl"].unlink()
    paths["gmail"].unlink()
    reads: list[Path] = []
    real = __import__("aliaster.credential_files", fromlist=["_read_secret_file_bytes"])

    def spy(path, *args, **kwargs):
        reads.append(Path(path))
        return real._read_secret_file_bytes(path, *args, **kwargs)

    monkeypatch.setattr("aliaster.credential_files._read_secret_file_bytes", spy)
    sl = resolve_simplelogin_key(workspace=tmp_path, environ={}, dotenv={})
    seed = resolve_gmail_seed(
        workspace=tmp_path, environ={}, dotenv={}, gmail_transport=True
    )
    assert sl == CANARY_SL
    assert seed is not None
    assert seed.origin == "keychain"
    assert reads == []


# --- T2 -----------------------------------------------------------------


def test_t2_empty_gmail_token_path_denies_keychain_seed(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_id = new_store_id()
    write_identities(tmp_path, MCP_IDENTITIES)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    monkeypatch.setenv(ENV_GMAIL_TOKEN, "")
    seed = resolve_gmail_seed(
        workspace=tmp_path,
        environ={ENV_GMAIL_TOKEN: ""},
        dotenv={},
        gmail_transport=True,
    )
    assert seed is None
    from aliaster.template.mail_binding import _credential_present
    from aliaster.transport import DRIVER_GMAIL

    assert _credential_present(DRIVER_GMAIL, {ENV_GMAIL_TOKEN: ""}, workspace=tmp_path) is False
    adc_calls = {"n": 0}

    def boom():
        adc_calls["n"] += 1
        raise AssertionError("ADC must not run")

    monkeypatch.setattr("aliaster.gmail_live._try_adc", boom)
    _mcp_env(monkeypatch, tmp_path)
    monkeypatch.setenv(ENV_GMAIL_TOKEN, "")
    from aliaster.gmail import FakeGmailClient
    from aliaster.mcp import MailMcpServer

    with MailMcpServer.from_env(gmail_client=FakeGmailClient()) as server:
        assert server._gmail_token_digest == ""
    assert adc_calls["n"] == 0


# --- T3 -----------------------------------------------------------------


def test_t3_live_binding_requires_workspace_keyword(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    _install_flow(monkeypatch)
    seen: dict[str, object] = {}

    class Service:
        def users(self):
            return self

        def getProfile(self, userId="me"):
            return self

        def execute(self):
            return {"emailAddress": EXAMPLE_ACCOUNT}

    def build_service(creds):
        seen["creds"] = creds
        return Service()

    from aliaster.gmail_live import fetch_authorized_user_profile_email

    email = fetch_authorized_user_profile_email(
        {}, workspace=tmp_path, build_service=build_service
    )
    assert email == EXAMPLE_ACCOUNT
    assert seen["creds"] is not None
    with pytest.raises(TypeError):
        resolve_gmail_seed(environ={}, dotenv={})  # type: ignore[misc]
    with pytest.raises(TypeError):
        resolve_simplelogin_key(environ={}, dotenv={})  # type: ignore[misc]
    from aliaster.gmail_live import load_live_gmail_credentials

    with pytest.raises(TypeError):
        load_live_gmail_credentials(environ={})  # type: ignore[misc]
    with pytest.raises(TypeError):
        fetch_authorized_user_profile_email({})  # type: ignore[misc]
    from aliaster.gmail_live import LiveGmailClient

    with pytest.raises(TypeError):
        LiveGmailClient.from_env()  # type: ignore[misc]


# --- T4 / N1 ------------------------------------------------------------


def test_t4_n1_init_secret_backend_keychain_and_authorize(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_oauth import authorize_gmail
    from aliaster.runtime_config import template_workspace
    from aliaster.skill_install import configure_skill, install_skill

    out = tmp_path / "out"
    answers = _answers(tmp_path)
    _install_flow(monkeypatch)
    result = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(out),
            "--secret-backend",
            "keychain",
        ],
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    env_text = (out / ".env").read_text(encoding="utf-8") if (out / ".env").is_file() else ""
    assert "SIMPLELOGIN_API_KEY=" not in env_text
    assert "_KEYCHAIN" not in env_text
    assert not (out / ".aliaster").exists()
    assert (out / ".aliaster-secrets.json").is_file()
    assert template_workspace(out / "identities.yaml") is None
    declaration = load_declaration(out)
    assert declaration.backend == BACKEND_KEYCHAIN
    assert keyring.get_secret(declaration.store_id or "", SECRET_SIMPLELOGIN_API_KEY) == CANARY_SL
    client = write_desktop_client(tmp_path / "client.json")
    authorize_gmail(client_secrets_path=client, workspace=out)
    token_files = list(out.glob("*token*"))
    assert token_files == []
    seed = resolve_gmail_seed(workspace=out, environ={}, dotenv={}, gmail_transport=True)
    assert seed is not None and seed.origin == "keychain"
    dest, _ = install_skill(tmp_path / "skills")
    binding = configure_skill(
        tmp_path / "skills",
        config=out / "identities.yaml",
        cases=tmp_path / "cases.db",
        agent="grok-bot",
    )
    assert binding.is_file()
    assert dest.is_dir()
    assert_canary_absent(env_text, result.stdout, result.stderr, files=persist_watch_paths(out))


# --- T5 -----------------------------------------------------------------


def test_t5_reauthorize_overwrite_updates_seed_and_drops_cache(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail import FakeGmailClient
    from aliaster.gmail_oauth import authorize_gmail
    from aliaster.mcp import MailMcpServer

    store_id = new_store_id()
    write_identities(tmp_path, MCP_IDENTITIES)
    declare_keychain(tmp_path, store_id=store_id)
    first = authorized_user_bytes(token="first-access")
    put_managed_secrets(keyring, store_id, gmail=first)
    adapter = KeychainAdapter(keyring, store_id=store_id)
    adapter.put(
        SECRET_GMAIL_REFRESH_CACHE,
        json.dumps(
            {
                "seed_sha256": sha256_bytes(first),
                "credentials": json.loads(first),
            }
        ).encode("utf-8"),
        overwrite=True,
    )
    _mcp_env(monkeypatch, tmp_path)
    with MailMcpServer.from_env(gmail_client=FakeGmailClient()) as server:
        before = server._gmail_token_digest
        assert before == sha256_bytes(first)
        second = json.loads(authorized_user_bytes(token="second-access", refresh_token="refresh-2"))
        _install_flow(monkeypatch, second)
        authorize_gmail(
            client_secrets_path=write_desktop_client(tmp_path / "client.json"),
            workspace=tmp_path,
            overwrite=True,
        )
        assert adapter.get(SECRET_GMAIL_REFRESH_CACHE) is None
        server._refresh_file_credentials()
        assert server._gmail_token_digest != before
        assert server._gmail_token_digest == sha256_bytes(
            adapter.get(SECRET_GMAIL_OAUTH_TOKEN) or b""
        )


# --- T6 / N7 ------------------------------------------------------------


def test_t6_keychain_refresh_writes_cache_and_keeps_seed(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    seed_bytes = authorized_user_bytes(token="old-access", expiry="2020-01-01T00:00:00Z")
    put_managed_secrets(keyring, store_id, gmail=seed_bytes)
    _install_flow(monkeypatch)
    from aliaster.gmail_live import load_live_gmail_credentials, _refresh_if_needed

    creds = load_live_gmail_credentials(workspace=tmp_path, environ={})
    creds.expired = True
    _refresh_if_needed(creds)
    cache = KeychainAdapter(keyring, store_id=store_id).get(SECRET_GMAIL_REFRESH_CACHE)
    assert cache is not None
    payload = json.loads(cache)
    assert payload["seed_sha256"] == sha256_bytes(seed_bytes)
    assert payload["credentials"]["token"] == "rotated-access-token"
    again = load_live_gmail_credentials(workspace=tmp_path, environ={})
    assert again.token == "rotated-access-token"
    assert KeychainAdapter(keyring, store_id=store_id).get(SECRET_GMAIL_OAUTH_TOKEN) == seed_bytes


def test_n7_second_refresh_adopts_peer_cache(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = pytest.importorskip("google.oauth2.credentials")
    Credentials = module.Credentials

    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    seed_bytes = authorized_user_bytes()
    put_managed_secrets(keyring, store_id, gmail=seed_bytes)
    seed = json.loads(seed_bytes)
    first = KeychainRefreshSink(workspace=tmp_path, store_id=store_id, seed_bytes=seed_bytes)
    second = KeychainRefreshSink(workspace=tmp_path, store_id=store_id, seed_bytes=seed_bytes)
    first.load(seed)
    second.load(seed)

    real = Credentials.from_authorized_user_info(seed)
    refresh_prop = Credentials.refresh_token
    assert isinstance(refresh_prop, property)
    assert refresh_prop.fset is None
    with pytest.raises(AttributeError):
        real.refresh_token = "adopted-refresh"
    first._apply(
        real,
        {
            "token": "adopted-access",
            "refresh_token": "adopted-refresh",
            "expiry": "2031-01-01T00:00:00Z",
        },
    )
    assert real.token == "adopted-access"
    assert real.refresh_token == "adopted-refresh"

    errors: list[BaseException] = []

    def worker(sink: KeychainRefreshSink) -> None:
        creds = Credentials.from_authorized_user_info(seed)
        try:
            sink.refresh(creds, lambda _req: setattr(creds, "token", "peer-access"), None)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    contextvars = __import__("contextvars")
    ctx_one = contextvars.copy_context()
    ctx_two = contextvars.copy_context()
    threads = [
        threading.Thread(target=ctx_one.run, args=(worker, first)),
        threading.Thread(target=ctx_two.run, args=(worker, second)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    cache = KeychainAdapter(keyring, store_id=store_id).get(SECRET_GMAIL_REFRESH_CACHE)
    assert cache is not None
    assert b"cache changed" not in cache


# --- T7 / N15 -----------------------------------------------------------


def test_t7_set_and_migrate_leave_process_env_and_state_untouched(
    tmp_path: Path, keyring: FakeKeyring, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = sl_gmail_workspace(tmp_path)
    cases = tmp_path / "cases.db"
    cases.write_bytes(b"sqlite-placeholder")
    state_hash = sha256_file(tmp_path / ".aliaster" / "state.json")
    cases_hash = sha256_file(cases)
    assert ENV_SIMPLELOGIN not in os.environ
    migrate_to_keychain(tmp_path)
    secrets_set(
        tmp_path,
        SECRET_SIMPLELOGIN_API_KEY,
        b"replacement-sl-key",
        overwrite=True,
    )
    assert ENV_SIMPLELOGIN not in os.environ
    assert os.environ.get(ENV_SIMPLELOGIN) is None
    assert sha256_file(tmp_path / ".aliaster" / "state.json") == state_hash
    assert sha256_file(cases) == cases_hash
    assert_canary_absent(capsys=capsys, files=persist_watch_paths(tmp_path))
    raw = declaration_path(tmp_path).read_text(encoding="utf-8")
    assert CANARY_SL not in raw
    assert CANARY not in raw


# --- T8 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    ["symlink", "mode0644", "bad_json", "unknown_version"],
)
def test_t8_invalid_declaration_is_not_undeclared(tmp_path: Path, mutate: str) -> None:
    write_identities(tmp_path)
    path = declaration_path(tmp_path)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "backend": "file",
                "store_id": None,
                "managed": [],
                "migrated_from": {},
                "pending": None,
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    if mutate == "symlink":
        path.unlink()
        path.symlink_to("/tmp/aliaster-missing-declaration")
    elif mutate == "mode0644":
        path.chmod(0o644)
    elif mutate == "bad_json":
        path.write_text("{not-json", encoding="utf-8")
        path.chmod(0o600)
    else:
        path.write_text(json.dumps({"version": 99, "backend": "file"}), encoding="utf-8")
        path.chmod(0o600)
    with pytest.raises(SecretStoreError, match="SECRET_BACKEND_DECLARATION_INVALID"):
        load_declaration(tmp_path)
    source = Path(__file__).resolve().parents[1] / "src" / "aliaster" / "secret_store.py"
    text = source.read_text(encoding="utf-8")
    assert "state.json" not in text
    assert "cases.db" not in text


# --- T9 -----------------------------------------------------------------


def test_t9_himalaya_stays_on_main_file_path(tmp_path: Path, keyring: FakeKeyring) -> None:
    write_identities(tmp_path, HIMALAYA_IDENTITIES)
    himalaya = write_secret_file(tmp_path / "himalaya.toml", b"[accounts]\n")
    write_state_files(tmp_path, {"ALIASTER_HIMALAYA_CONFIG": str(himalaya)})
    secrets_init(tmp_path, backend=BACKEND_KEYCHAIN)
    from aliaster.credential_files import resolve_credential_environ

    resolved = resolve_credential_environ(
        workspace=tmp_path, environ={}, dotenv_path=tmp_path / ".env"
    )
    assert resolved.get("ALIASTER_HIMALAYA_CONFIG") == str(himalaya)
    assert not (tmp_path / ".aliaster" / "runtime").exists()
    xdg = Path(os.environ["XDG_CONFIG_HOME"]) / "aliaster" / "runtime"
    assert not xdg.exists()
    with pytest.raises(SecretStoreError, match="UNKNOWN_SECRET"):
        secrets_set(tmp_path, "himalaya-config", b"nope")


# --- T10 ----------------------------------------------------------------


def test_t10_pr64_pointer_env_is_fail_closed(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    with pytest.raises(SecretStoreError, match="PR64_ARTIFACT"):
        resolve_gmail_seed(
            workspace=tmp_path,
            environ={"GMAIL_OAUTH_TOKEN_KEYCHAIN": "anything"},
            dotenv={},
            gmail_transport=True,
        )
    seed = resolve_gmail_seed(
        workspace=tmp_path, environ={}, dotenv={}, gmail_transport=True
    )
    assert seed is not None and seed.sink is not None
    assert seed.sink.store_id == store_id
    usernames = {item[2] for item in keyring.calls}
    prefixes = {name.split("/", 1)[0] for name in usernames if "/" in name}
    assert store_id in prefixes
    assert all(name.startswith(store_id) or name.startswith("__aliaster_probe__") for name in usernames)


# --- T11 ----------------------------------------------------------------


def test_t11_undeclared_writes_are_rejected(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_oauth import authorize_gmail

    sl_gmail_workspace(tmp_path)
    before = resolve_simplelogin_key(workspace=tmp_path, environ={}, dotenv={})
    assert before is None
    from aliaster.credential_files import resolve_credential_environ

    file_sl = resolve_credential_environ(workspace=tmp_path, environ={})["SIMPLELOGIN_API_KEY"]
    _install_flow(monkeypatch)
    with pytest.raises(SecretStoreError, match="UNDECLARED_WRITE"):
        authorize_gmail(
            client_secrets_path=write_desktop_client(tmp_path / "client.json"),
            workspace=tmp_path,
        )
    with pytest.raises(SecretStoreError, match="UNDECLARED_WRITE"):
        secrets_set(tmp_path, SECRET_SIMPLELOGIN_API_KEY, b"new-key")
    answers = _answers(tmp_path)
    result = _runner.invoke(
        root_app,
        ["init", "--from-answers", str(answers), "--out-dir", str(tmp_path), "--force"],
    )
    assert result.exit_code == 1
    assert "UNDECLARED_WRITE" in result.stdout + result.stderr
    assert not declaration_path(tmp_path).exists()
    after = resolve_credential_environ(workspace=tmp_path, environ={})["SIMPLELOGIN_API_KEY"]
    assert after == file_sl


# --- T12 ----------------------------------------------------------------


def test_t12_authorize_token_without_workspace_writes_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_oauth import authorize_gmail

    _install_flow(monkeypatch)
    token = tmp_path / "private" / "token.json"
    token.parent.mkdir(mode=0o700)
    authorize_gmail(
        client_secrets_path=write_desktop_client(tmp_path / "private" / "client.json"),
        token_path=token,
    )
    assert token.is_file()
    assert stat.S_IMODE(token.stat().st_mode) == 0o600
    assert not (tmp_path / DECLARATION_FILENAME).exists()


# --- T13 / N5 -----------------------------------------------------------


def test_t13_n5_missing_sl_or_unavailable_keychain_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.mcp import MailMcpServer, main

    store_id = new_store_id()
    write_identities(tmp_path, MCP_IDENTITIES)
    sl_path = write_secret_file(tmp_path / "simplelogin-api-key", CANARY_SL)
    gmail_path = write_secret_file(tmp_path / "gmail-token.json", authorized_user_bytes())
    write_state_files(
        tmp_path,
        {
            "SIMPLELOGIN_API_KEY_FILE": str(sl_path),
            "GMAIL_OAUTH_TOKEN_PATH": str(gmail_path),
        },
    )
    declare_keychain(
        tmp_path,
        store_id=store_id,
        migrated_from={
            SECRET_SIMPLELOGIN_API_KEY: {
                "recorded_key": ENV_SIMPLELOGIN_FILE,
                "path": str(sl_path),
                "sha256": sha256_bytes(CANARY_SL.encode()),
            }
        },
    )
    _mcp_env(monkeypatch, tmp_path)
    reads: list[Path] = []

    def spy(path, *args, **kwargs):
        reads.append(Path(path))
        raise AssertionError("must not read migrated_from files")

    monkeypatch.setattr("aliaster.credential_files._read_secret_file_bytes", spy)
    with pytest.raises(SecretStoreError, match="KEYCHAIN_UNAVAILABLE"):
        MailMcpServer.from_env()
    monkeypatch.setattr("aliaster.mcp.MailMcpServer.from_env", MailMcpServer.from_env)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert sl_path not in reads
    ring = FakeKeyring()
    with inject_keychain(ring, available=True):
        with pytest.raises(SecretStoreError, match="not in the keychain"):
            resolve_simplelogin_key(workspace=tmp_path, environ={}, dotenv={})


# --- T14 ----------------------------------------------------------------


def test_t14_keychain_authorize_token_flag_rejects_before_browser(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_oauth import authorize_gmail

    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    flow, _creds = _install_flow(monkeypatch)
    missing = tmp_path / "would-be-token.json"
    with pytest.raises(SecretStoreError, match="CONFLICTING_SOURCE"):
        authorize_gmail(
            client_secrets_path=write_desktop_client(tmp_path / "client.json"),
            workspace=tmp_path,
            token_path=missing,
        )
    assert flow.run_local_server.call_count == 0
    assert not missing.exists()


# --- T15 / T16 ----------------------------------------------------------


def test_t15_unrecorded_dotenv_gmail_path_blocks_migrate(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    write_identities(tmp_path)
    other = write_secret_file(tmp_path / "other-token.json", authorized_user_bytes())
    (tmp_path / ".env").write_text(f"{ENV_GMAIL_TOKEN}={other}\n", encoding="utf-8")
    with pytest.raises(SecretStoreError, match="UNRECORDED_SOURCE|CONFLICTING_SOURCE"):
        migrate_to_keychain(tmp_path)
    assert load_declaration(tmp_path).is_undeclared
    assert keyring.data == {}


def test_t16_recorded_and_env_path_conflict_lists_names_only(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    paths = sl_gmail_workspace(tmp_path)
    other = write_secret_file(tmp_path / "other-token.json", authorized_user_bytes())
    with pytest.raises(SecretStoreError) as exc:
        migrate_to_keychain(
            tmp_path,
            environ={ENV_GMAIL_TOKEN: str(other)},
            dotenv={},
        )
    message = str(exc.value)
    assert "CONFLICTING_SOURCE" in message
    assert ENV_GMAIL_TOKEN in message
    assert str(paths["gmail"]) not in message
    assert str(other) not in message
    assert CANARY_SL not in message


# --- T17 ----------------------------------------------------------------


def test_t17_file_backend_never_touches_keychain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = CountingSpy()
    sl_gmail_workspace(tmp_path)
    secrets_init(tmp_path, backend=BACKEND_FILE)
    leftover_id = new_store_id()
    put_managed_secrets(spy, leftover_id)
    spy.calls.clear()
    with inject_keychain(spy, available=True):
        from aliaster.gmail_live import load_live_gmail_credentials, _refresh_if_needed

        _install_flow(monkeypatch)
        creds = load_live_gmail_credentials(
            workspace=tmp_path,
            environ={ENV_GMAIL_TOKEN: str(tmp_path / "gmail-token.json")},
        )
        creds.expired = True
        try:
            _refresh_if_needed(creds)
        except IdentityConfigError:
            pass
    assert spy.calls == []


# --- T18 ----------------------------------------------------------------


def test_t18_dotenv_file_pointer_requires_migrate(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail_oauth import authorize_gmail

    write_identities(tmp_path)
    sl = write_secret_file(tmp_path / "elsewhere" / "sl.key", CANARY_SL)
    (tmp_path / ".env").write_text(f"{ENV_SIMPLELOGIN_FILE}={sl}\n", encoding="utf-8")
    with pytest.raises(SecretStoreError, match="UNDECLARED_WRITE"):
        secrets_set(tmp_path, SECRET_SIMPLELOGIN_API_KEY, b"x")
    _install_flow(monkeypatch)
    with pytest.raises(SecretStoreError, match="UNDECLARED_WRITE"):
        authorize_gmail(
            client_secrets_path=write_desktop_client(tmp_path / "client.json"),
            workspace=tmp_path,
        )
    with pytest.raises(SecretStoreError, match="USE_MIGRATE"):
        secrets_init(tmp_path, backend=BACKEND_KEYCHAIN)
    from aliaster.credential_files import resolve_credential_environ

    resolved = resolve_credential_environ(workspace=tmp_path, environ={})
    assert resolved["SIMPLELOGIN_API_KEY"] == CANARY_SL
    assert load_declaration(tmp_path).is_undeclared


# --- T19 ----------------------------------------------------------------


def test_t19_secrets_require_workspace_and_ignore_global_pr64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sl_gmail_workspace(tmp_path)
    xdg = Path(os.environ["XDG_CONFIG_HOME"]) / "aliaster"
    xdg.mkdir(parents=True, exist_ok=True)
    (xdg / "secret-store.json").write_text("{}", encoding="utf-8")
    missing = _runner.invoke(root_app, ["secrets", "describe"])
    assert missing.exit_code == 1
    assert "WORKSPACE_REQUIRED" in missing.stdout + missing.stderr
    blocked = _runner.invoke(root_app, ["secrets", "describe", "--workspace", str(tmp_path)])
    assert blocked.exit_code == 1
    assert "PR64_ARTIFACT" in blocked.stdout + blocked.stderr
    from aliaster.credential_files import resolve_credential_environ

    resolved = resolve_credential_environ(workspace=tmp_path, environ={})
    assert resolved["SIMPLELOGIN_API_KEY"] == CANARY_SL


# --- T20 ----------------------------------------------------------------


def test_t20_symlink_policy_matches_main(tmp_path: Path, keyring: FakeKeyring) -> None:
    write_identities(tmp_path)
    real_sl = write_secret_file(tmp_path / "real-sl", CANARY_SL)
    sl_link = tmp_path / "sl-link"
    sl_link.symlink_to(real_sl)
    real_gmail = write_secret_file(tmp_path / "real-gmail.json", authorized_user_bytes())
    gmail_link = tmp_path / "gmail-link.json"
    gmail_link.symlink_to(real_gmail)
    write_state_files(
        tmp_path,
        {
            "SIMPLELOGIN_API_KEY_FILE": str(sl_link),
            "GMAIL_OAUTH_TOKEN_PATH": str(gmail_link),
        },
    )
    from aliaster.credential_files import _read_secret_file

    with pytest.raises(IdentityConfigError):
        _read_secret_file(sl_link, env_name=ENV_SIMPLELOGIN)
    with pytest.raises((SecretStoreError, IdentityConfigError)):
        migrate_to_keychain(tmp_path)
    from aliaster.credential_files import _read_secret_file_bytes

    data = _read_secret_file_bytes(gmail_link, env_name=ENV_GMAIL_TOKEN)
    assert data == real_gmail.read_bytes()


# --- N2 -----------------------------------------------------------------


def test_n2_mail_binding_probe_receives_workspace(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.template.mail_binding import _credential_present, default_transport_probe
    from aliaster.transport import DRIVER_GMAIL

    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    assert _credential_present(DRIVER_GMAIL, {}, workspace=tmp_path) is True
    seen: dict[str, object] = {}

    def fake_fetch(environ, *, workspace=None, **kwargs):
        seen["workspace"] = workspace
        return EXAMPLE_ACCOUNT

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", fake_fetch
    )
    result = default_transport_probe(DRIVER_GMAIL, {}, EXAMPLE_ACCOUNT, workspace=tmp_path)
    assert result.credential_present is True
    assert seen["workspace"] is not None
    assert Path(seen["workspace"]).resolve() == tmp_path.resolve()
    assert result.account_address == EXAMPLE_ACCOUNT


# --- N3 -----------------------------------------------------------------


def test_n3_gac_is_never_gmail_fallback_on_keychain(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    from aliaster.credential_files import consider_google_application_credentials

    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    gac = write_secret_file(tmp_path / "gac.json", authorized_user_bytes())
    assert (
        consider_google_application_credentials(
            workspace=tmp_path,
            environ={ENV_GAC: str(gac)},
            dotenv={},
            gmail_transport=True,
        )
        is False
    )
    with pytest.raises(SecretStoreError, match="CONFLICTING_SOURCE"):
        resolve_gmail_seed(
            workspace=tmp_path,
            environ={ENV_GAC: str(gac)},
            dotenv={},
            gmail_transport=True,
        )


# --- N4 -----------------------------------------------------------------


def test_n4_round_trip_migrate_keeps_fingerprints(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    from aliaster.credential_files import gmail_account_binding_record
    from aliaster.template.fingerprint import live_credential_material
    from aliaster.template.runtime_gate import credential_fingerprint

    paths = sl_gmail_workspace(tmp_path)
    vault = {
        "SIMPLELOGIN_API_KEY": "x",
        "GMAIL_OAUTH_TOKEN_PATH": "x",
    }
    file_env = {
        ENV_SIMPLELOGIN_FILE: str(paths["sl"]),
        ENV_GMAIL_TOKEN: str(paths["gmail"]),
    }
    before_fp = credential_fingerprint(
        vault, environ=file_env, dotenv_path=tmp_path / ".env", workspace=tmp_path
    )
    before_live = live_credential_material(tmp_path, environ=file_env)
    before_bind = gmail_account_binding_record(
        file_env, EXAMPLE_ACCOUNT, workspace=tmp_path
    )
    migrate_to_keychain(tmp_path)
    after_k = credential_fingerprint(
        vault, environ={}, dotenv_path=tmp_path / ".env", workspace=tmp_path
    )
    after_live = live_credential_material(tmp_path, environ={})
    after_bind = gmail_account_binding_record({}, EXAMPLE_ACCOUNT, workspace=tmp_path)
    assert after_k == before_fp
    assert after_live == before_live
    assert after_bind == before_bind
    paths["sl"].write_text("tampered-leftover-sl", encoding="utf-8")
    paths["sl"].chmod(0o600)
    paths["gmail"].write_bytes(authorized_user_bytes(token="tampered-leftover"))
    paths["gmail"].chmod(0o600)
    assert (
        credential_fingerprint(
            vault, environ={}, dotenv_path=tmp_path / ".env", workspace=tmp_path
        )
        == before_fp
    )
    migrate_to_file(tmp_path, overwrite=True)
    after_f = credential_fingerprint(
        vault, environ={}, dotenv_path=tmp_path / ".env", workspace=tmp_path
    )
    assert after_f == before_fp


# --- N6 / N16 -----------------------------------------------------------


def test_n6_n16_runtime_keychain_failure_is_tool_error(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.gmail import FakeGmailClient
    from aliaster.mcp import MailMcpServer

    store_id = new_store_id()
    write_identities(tmp_path, MCP_IDENTITIES)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    _mcp_env(monkeypatch, tmp_path)
    with MailMcpServer.from_env(gmail_client=FakeGmailClient()) as server:
        with inject_keychain(available=False):
            result = server.call_tool("mail.search_mail", {"query": ""})
        assert result.is_error
        assert_agent_payload(result.payload)
        assert_canary_absent(result.payload)
        leaked = server._safe_error(SecretStoreError(f"failed {CANARY_REVERSE}"))
        assert_agent_payload(leaked)
        assert CANARY_REVERSE not in str(leaked)
        assert CANARY_SL not in str(leaked)


# --- N8 / N9 ------------------------------------------------------------


def test_n8_n9_migrate_crash_and_source_change(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster import secret_store as store_mod

    sl_gmail_workspace(tmp_path)
    real_save = store_mod.save_declaration

    def crash_on_commit(declaration: Declaration) -> None:
        if declaration.backend == BACKEND_KEYCHAIN and declaration.pending is None:
            raise RuntimeError("crash before commit")
        return real_save(declaration)

    monkeypatch.setattr(store_mod, "save_declaration", crash_on_commit)
    with pytest.raises(RuntimeError, match="crash"):
        migrate_to_keychain(tmp_path)
    pending = load_declaration(tmp_path)
    assert pending.pending is not None
    assert pending.pending.to == BACKEND_KEYCHAIN
    from aliaster.credential_files import resolve_credential_environ

    assert resolve_credential_environ(workspace=tmp_path, environ={})["SIMPLELOGIN_API_KEY"] == CANARY_SL
    monkeypatch.setattr(store_mod, "save_declaration", real_save)
    done = migrate_to_keychain(tmp_path)
    assert done.backend == BACKEND_KEYCHAIN
    sl_gmail_workspace(tmp_path / "other")
    paths = sl_gmail_workspace(tmp_path / "tamper")
    real_put = KeychainAdapter.put

    def tamper(self, name, value, *, overwrite=False):
        real_put(self, name, value, overwrite=overwrite)
        paths["sl"].write_text("changed-during-migrate", encoding="utf-8")
        paths["sl"].chmod(0o600)

    monkeypatch.setattr(KeychainAdapter, "put", tamper)
    with pytest.raises(SecretStoreError, match="SOURCE_CHANGED"):
        migrate_to_keychain(tmp_path / "tamper")
    assert load_declaration(tmp_path / "tamper").pending is not None
    monkeypatch.setattr(KeychainAdapter, "put", real_put)
    aborted = migrate_abort(tmp_path / "tamper")
    assert aborted.is_undeclared or aborted.backend == BACKEND_FILE


def test_n8_abort_restores_undeclared_and_deletes_pending_items(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster import secret_store as store_mod

    sl_gmail_workspace(tmp_path)
    real_save = store_mod.save_declaration

    def crash_on_commit(declaration: Declaration) -> None:
        if declaration.backend == BACKEND_KEYCHAIN and declaration.pending is None:
            raise RuntimeError("crash")
        return real_save(declaration)

    monkeypatch.setattr(store_mod, "save_declaration", crash_on_commit)
    with pytest.raises(RuntimeError):
        migrate_to_keychain(tmp_path)
    pending = load_declaration(tmp_path)
    store_id = pending.pending.store_id if pending.pending else ""
    monkeypatch.setattr(store_mod, "save_declaration", real_save)
    restored = migrate_abort(tmp_path)
    assert restored.is_undeclared
    assert not declaration_path(tmp_path).exists()
    assert keyring.get_secret(store_id, SECRET_SIMPLELOGIN_API_KEY) is None


# --- N10 / N11 ----------------------------------------------------------


def test_n10_n11_keychain_env_conflicts_and_empty_deny(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    store_id = new_store_id()
    write_identities(tmp_path)
    declare_keychain(tmp_path, store_id=store_id)
    put_managed_secrets(keyring, store_id)
    keyring.calls.clear()
    with pytest.raises(SecretStoreError, match="CONFLICTING_SOURCE"):
        resolve_simplelogin_key(
            workspace=tmp_path, environ={ENV_SIMPLELOGIN: "other-key"}, dotenv={}
        )
    keyring.calls.clear()
    denied = resolve_simplelogin_key(
        workspace=tmp_path, environ={ENV_SIMPLELOGIN: ""}, dotenv={}
    )
    assert denied is None
    sl_gets = [
        call
        for call in keyring.calls
        if call[0] == "get" and call[2].endswith(SECRET_SIMPLELOGIN_API_KEY)
    ]
    assert sl_gets == []
    with pytest.raises(SecretStoreError, match="CONFLICTING_SOURCE"):
        resolve_gmail_seed(
            workspace=tmp_path,
            environ={ENV_GMAIL_CACHE: "/tmp/cache.json"},
            dotenv={},
            gmail_transport=True,
        )


# --- N12 ----------------------------------------------------------------


def test_n12_keychain_to_file_requires_overwrite_and_exact_mode(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    paths = sl_gmail_workspace(tmp_path)
    migrate_to_keychain(tmp_path)
    paths["gmail"].write_bytes(authorized_user_bytes(token="old-file"))
    paths["gmail"].chmod(0o600)
    with pytest.raises(SecretStoreError, match="EXISTS"):
        migrate_to_file(tmp_path)
    result = migrate_to_file(tmp_path, overwrite=True)
    assert result.backend == BACKEND_FILE
    info = paths["gmail"].stat()
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_nlink == 1
    spy = CountingSpy()
    with inject_keychain(spy, available=True):
        seed = resolve_gmail_seed(
            workspace=tmp_path,
            environ={ENV_GMAIL_TOKEN: str(paths["gmail"])},
            dotenv={},
            gmail_transport=True,
        )
        assert seed is not None and seed.origin == "file"
    assert spy.calls == []


# --- N13 ----------------------------------------------------------------


def test_n13_ambiguous_template_and_dotenv_workspaces(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    left = tmp_path / "template"
    right = tmp_path / "dotenv"
    left.mkdir()
    right.mkdir()
    write_identities(left)
    write_identities(right)
    secrets_init(left, backend=BACKEND_KEYCHAIN)
    secrets_init(right, backend=BACKEND_FILE)
    monkeypatch.setenv("ALIASTER_TEMPLATE_WORKSPACE", str(left))
    with pytest.raises(SecretStoreError, match="AMBIGUOUS_WORKSPACE"):
        resolve_gmail_seed(
            workspace=right, environ={}, dotenv={}, gmail_transport=True
        )


# --- N14 ----------------------------------------------------------------


def test_n14_example_identities_are_never_loaded(tmp_path: Path, keyring: FakeKeyring) -> None:
    example = tmp_path / "identities.example.yaml"
    example.write_text(MCP_IDENTITIES, encoding="utf-8")
    with pytest.raises(SecretStoreError, match="IDENTITIES_REQUIRED"):
        describe_secret_store(tmp_path)
    with pytest.raises(SecretStoreError, match="IDENTITIES_REQUIRED"):
        secrets_init(tmp_path, backend=BACKEND_FILE)
    answers = _answers(tmp_path)
    result = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(tmp_path),
            "--secret-backend",
            "file",
        ],
    )
    assert result.exit_code == 1
    assert "identities.example.yaml" in result.stdout + result.stderr
    assert "never" in (result.stdout + result.stderr).lower() or "EXAMPLE" in result.stdout + result.stderr
    assert not (tmp_path / "identities.yaml").exists()


# --- N17 ----------------------------------------------------------------


@pytest.mark.parametrize(
    "module",
    [
        "keyring.backends.null.Keyring",
        "keyring.backends.fail.Keyring",
        "keyring.backends.chainer.ChainerBackend",
        "keyring.backends.Windows.WinVaultKeyring",
        "keyring.backends.libsecret.Keyring",
        "keyring.backends.kwallet.DBusKeyring",
    ],
)
def test_n17_non_whitelist_backends_are_unavailable(module: str) -> None:
    with inject_keychain(rejected_backend(module), available=None):
        probe = probe_keychain()
        assert probe.available is False


# --- N18 ----------------------------------------------------------------


def test_n18_doctor_secret_backend_reports_names_only(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    from aliaster.doctor import CHECK_SECRET_BACKEND, run_doctor

    sl_gmail_workspace(tmp_path)
    migrate_to_keychain(tmp_path)
    report = run_doctor(
        config_path=tmp_path / "identities.yaml",
        workspace=tmp_path,
        environ={},
    )
    checks = [item for item in report.checks if item.name == CHECK_SECRET_BACKEND]
    assert checks
    detail = checks[0].detail
    assert "keychain" in detail
    assert "stale_sources" in detail
    assert CANARY_SL not in detail
    assert str(tmp_path / "simplelogin-api-key") not in detail
    info = inspect_secret_backend(tmp_path, environ={}, dotenv={})
    assert info["state"] == "keychain"
    assert SECRET_SIMPLELOGIN_API_KEY in info["stale_sources"]


# --- N19 ----------------------------------------------------------------


def test_n19_production_resolvers_pass_workspace_keyword() -> None:
    pattern = re.compile(r"resolve_(?:gmail_seed|simplelogin_key)\(")
    for path in _SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 50) : match.start()]
            if re.search(r"def\s+$", prefix) or "def resolve_" in prefix[-30:]:
                continue
            window = text[match.start() : match.start() + 500]
            assert "workspace=" in window, f"{path} missing workspace= near {window[:80]!r}"


# --- N20 ----------------------------------------------------------------


def test_n20_undeclared_mac_style_workspace_matches_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import gmail_account_binding_record, resolve_credential_environ
    from aliaster.gmail import FakeGmailClient
    from aliaster.mcp import MailMcpServer
    from aliaster.template.fingerprint import live_credential_material

    homeish = tmp_path / "config" / "aliaster" / "grokbot"
    homeish.mkdir(parents=True)
    sl = write_secret_file(homeish / "simplelogin-api-key", CANARY_SL)
    gmail = write_secret_file(homeish / "gmail-token.json", authorized_user_bytes())
    write_identities(tmp_path, MCP_IDENTITIES)
    write_state_files(
        tmp_path,
        {
            "SIMPLELOGIN_API_KEY_FILE": str(sl),
            "GMAIL_OAUTH_TOKEN_PATH": str(gmail),
        },
    )
    before = {path for path in tmp_path.rglob("*") if path.is_file()}
    resolved = resolve_credential_environ(workspace=tmp_path, environ={})
    assert resolved["SIMPLELOGIN_API_KEY"] == CANARY_SL
    file_env = {ENV_GMAIL_TOKEN: str(gmail), ENV_SIMPLELOGIN_FILE: str(sl)}
    live_credential_material(tmp_path, environ=file_env)
    gmail_account_binding_record(file_env, EXAMPLE_ACCOUNT, workspace=tmp_path)
    from aliaster.mcp import _gmail_token_digest_from_env

    monkeypatch.setenv(ENV_GMAIL_TOKEN, str(gmail))
    assert _gmail_token_digest_from_env(workspace=tmp_path) == sha256_file(gmail)
    assert not declaration_path(tmp_path).exists()
    after = {path for path in tmp_path.rglob("*") if path.is_file()}
    created = after - before
    assert declaration_path(tmp_path) not in created
    assert not any(path.name == DECLARATION_FILENAME for path in created)


# --- N21 ----------------------------------------------------------------


def test_n21_copied_workspace_store_id_mismatch_is_warned(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    write_identities(src)
    secrets_init(src, backend=BACKEND_KEYCHAIN)
    write_identities(dst)
    dst_decl = dst / DECLARATION_FILENAME
    dst_decl.write_bytes((src / DECLARATION_FILENAME).read_bytes())
    dst_decl.chmod(0o600)
    info = inspect_secret_backend(dst, environ={}, dotenv={})
    assert info["store_id_mismatch"] is True
    desc = describe_secret_store(dst)
    assert desc.store_id_mismatch is True


def test_init_without_secret_backend_requires_file_when_keychain_unavailable(
    tmp_path: Path,
) -> None:
    answers = _answers(tmp_path)
    out = tmp_path / "plain"
    result = _runner.invoke(
        root_app,
        ["init", "--from-answers", str(answers), "--out-dir", str(out)],
    )
    assert result.exit_code == 1
    text = result.stdout + result.stderr
    assert "KEYCHAIN_UNAVAILABLE" in text
    assert "--secret-backend file" in text
    assert not (out / "identities.yaml").exists()
    assert not (out / ".env").exists()
    assert not declaration_path(out).exists()


def test_init_without_secret_backend_defaults_to_keychain_when_available(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    answers = _answers(tmp_path)
    out = tmp_path / "kc"
    result = _runner.invoke(
        root_app,
        ["init", "--from-answers", str(answers), "--out-dir", str(out)],
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    declaration = load_declaration(out)
    assert declaration.backend == BACKEND_KEYCHAIN
    env_text = (out / ".env").read_text(encoding="utf-8") if (out / ".env").is_file() else ""
    assert "SIMPLELOGIN_API_KEY=" not in env_text
    assert keyring.get_secret(declaration.store_id or "", SECRET_SIMPLELOGIN_API_KEY) == CANARY_SL


def test_init_force_on_declared_workspace_is_already_declared(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    answers = _answers(tmp_path)
    file_out = tmp_path / "file-ws"
    created = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(file_out),
            "--secret-backend",
            "file",
        ],
    )
    assert created.exit_code == 0, created.stdout + created.stderr
    forced = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(file_out),
            "--force",
        ],
    )
    assert forced.exit_code == 1
    text = forced.stdout + forced.stderr
    assert "ALREADY_DECLARED" in text
    assert "UNDECLARED_WRITE" not in text
    assert load_declaration(file_out).backend == BACKEND_FILE

    key_out = tmp_path / "key-ws"
    keyed = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(key_out),
            "--secret-backend",
            "keychain",
        ],
    )
    assert keyed.exit_code == 0, keyed.stdout + keyed.stderr
    forced_key = _runner.invoke(
        root_app,
        [
            "init",
            "--from-answers",
            str(answers),
            "--out-dir",
            str(key_out),
            "--force",
        ],
    )
    assert forced_key.exit_code == 1
    key_text = forced_key.stdout + forced_key.stderr
    assert "ALREADY_DECLARED" in key_text
    assert "UNDECLARED_WRITE" not in key_text
    assert load_declaration(key_out).backend == BACKEND_KEYCHAIN


def test_doctor_keychain_matching_sl_is_not_conflict(
    tmp_path: Path, keyring: FakeKeyring
) -> None:
    from aliaster.doctor import CHECK_SECRET_BACKEND, STATUS_ERROR, run_doctor

    write_identities(tmp_path, MCP_IDENTITIES)
    secrets_init(tmp_path, backend=BACKEND_KEYCHAIN)
    secrets_set(
        tmp_path, SECRET_SIMPLELOGIN_API_KEY, CANARY_SL.encode(), overwrite=True
    )
    report = run_doctor(
        config_path=tmp_path / "identities.yaml",
        workspace=tmp_path,
        environ={},
    )
    checks = [item for item in report.checks if item.name == CHECK_SECRET_BACKEND]
    assert checks
    assert checks[0].code != "secret_backend_conflict"
    assert checks[0].status != STATUS_ERROR
    assert "conflicts=" not in checks[0].detail
    assert CANARY_SL not in checks[0].detail
    matched_info = inspect_secret_backend(
        tmp_path, environ={ENV_SIMPLELOGIN: CANARY_SL}, dotenv={}
    )
    assert ENV_SIMPLELOGIN not in matched_info["conflicts"]
    matched = run_doctor(
        config_path=tmp_path / "identities.yaml",
        workspace=tmp_path,
        environ={ENV_SIMPLELOGIN: CANARY_SL},
    )
    matched_checks = [
        item for item in matched.checks if item.name == CHECK_SECRET_BACKEND
    ]
    assert matched_checks
    assert matched_checks[0].code != "secret_backend_conflict"

    conflicted = run_doctor(
        config_path=tmp_path / "identities.yaml",
        workspace=tmp_path,
        environ={ENV_SIMPLELOGIN: "other-process-key"},
    )
    conflict_checks = [
        item for item in conflicted.checks if item.name == CHECK_SECRET_BACKEND
    ]
    assert conflict_checks
    assert conflict_checks[0].code == "secret_backend_conflict"
    assert ENV_SIMPLELOGIN in conflict_checks[0].detail
    assert "other-process-key" not in conflict_checks[0].detail
    assert CANARY_SL not in conflict_checks[0].detail


def test_config_from_env_keychain_honors_process_environ(
    tmp_path: Path, keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.slctl.config import Config
    from aliaster.slctl.exceptions import ConfigError

    write_identities(tmp_path)
    secrets_init(tmp_path, backend=BACKEND_KEYCHAIN)
    secrets_set(
        tmp_path, SECRET_SIMPLELOGIN_API_KEY, CANARY_SL.encode(), overwrite=True
    )
    dotenv = tmp_path / ".env"
    dotenv.write_text("ALIASTER_DOMAIN_ALLOWLIST=example.com\n", encoding="utf-8")
    monkeypatch.delenv(ENV_SIMPLELOGIN, raising=False)
    assert Config.from_env(dotenv_path=dotenv).api_key == CANARY_SL
    monkeypatch.setenv(ENV_SIMPLELOGIN, CANARY_SL)
    assert Config.from_env(dotenv_path=dotenv).api_key == CANARY_SL
    monkeypatch.setenv(ENV_SIMPLELOGIN, "other-process-key")
    with pytest.raises(SecretStoreError, match="CONFLICTING_SOURCE"):
        Config.from_env(dotenv_path=dotenv)
    monkeypatch.setenv(ENV_SIMPLELOGIN, "")
    with pytest.raises(ConfigError, match="SIMPLELOGIN_API_KEY"):
        Config.from_env(dotenv_path=dotenv)


def test_init_keychain_write_failure_rolls_back_and_rerun_recovers(
    tmp_path: Path,
) -> None:
    class LockedOnSecret(FakeKeyring):
        def set_password(self, service: str, username: str, password: str) -> None:
            if username.endswith(SECRET_SIMPLELOGIN_API_KEY):
                raise OSError("keychain locked")
            super().set_password(service, username, password)

    answers = _answers(tmp_path)
    out = tmp_path / "half"
    with inject_keychain(LockedOnSecret(), available=True):
        result = _runner.invoke(
            root_app,
            [
                "init",
                "--from-answers",
                str(answers),
                "--out-dir",
                str(out),
                "--secret-backend",
                "keychain",
            ],
        )
    assert result.exit_code == 1
    assert not (out / "identities.yaml").exists()
    assert not (out / ".env").exists()
    assert not declaration_path(out).exists()
    assert not (out / ".aliaster-secrets.lock").exists()

    good = FakeKeyring()
    with inject_keychain(good, available=True):
        again = _runner.invoke(
            root_app,
            [
                "init",
                "--from-answers",
                str(answers),
                "--out-dir",
                str(out),
                "--secret-backend",
                "keychain",
            ],
        )
    assert again.exit_code == 0, again.stdout + again.stderr
    declaration = load_declaration(out)
    assert declaration.backend == BACKEND_KEYCHAIN
    assert (
        good.get_secret(declaration.store_id or "", SECRET_SIMPLELOGIN_API_KEY)
        == CANARY_SL
    )
