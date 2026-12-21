"""OAuth boundary tests; no browser, sockets, Google account, or mail writes."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import subprocess
import sys
import traceback
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from aliaster.exceptions import IdentityConfigError
from aliaster.gmail_live import GMAIL_SCOPES, _credentials_from_file
from aliaster.gmail_oauth import CREDENTIAL_FILE_MAX_BYTES, authorize_gmail, read_credential_file
from aliaster.slctl.gmail_cli import app


SEED = {
    "type": "authorized_user", "client_id": "test-client", "client_secret": "secret-client",
    "refresh_token": "secret-refresh", "token": "secret-old-access",
    "scopes": list(GMAIL_SCOPES), "expiry": "2020-01-01T00:00:00Z",
}


class Credentials:
    refresh_calls = 0

    def __init__(self, data):
        self.data = dict(data)
        self.token = data.get("token")
        self.refresh_token = data.get("refresh_token")
        self.expired = True
        self.granted_scopes = list(GMAIL_SCOPES)

    @classmethod
    def from_authorized_user_info(cls, info, scopes=None):
        return cls(info)

    def has_scopes(self, scopes):
        return set(scopes).issubset(self.data.get("scopes", []))

    def to_json(self):
        return json.dumps(self.data)

    def refresh(self, request):
        Credentials.refresh_calls += 1
        self.token = "secret-new-access"
        self.refresh_token = "secret-rotated-refresh"
        self.data.update(token=self.token, refresh_token=self.refresh_token, expiry="2030-01-01T00:00:00Z")
        self.expired = False

    def before_request(self, request, method, url, headers):
        self.refresh(request)
        headers["authorization"] = "Bearer " + self.token


@pytest.fixture
def credentials_module(monkeypatch):
    module = types.ModuleType("google.oauth2.credentials")
    module.Credentials = Credentials
    monkeypatch.setitem(sys.modules, "google.oauth2.credentials", module)
    Credentials.refresh_calls = 0
    return Credentials


@pytest.fixture
def flow_module(monkeypatch):
    flow = MagicMock()
    flow.run_local_server.return_value = Credentials(SEED)
    factory = MagicMock()
    factory.from_client_config.return_value = flow
    module = types.ModuleType("google_auth_oauthlib.flow")
    module.InstalledAppFlow = factory
    monkeypatch.setitem(sys.modules, "google_auth_oauthlib.flow", module)
    return factory, flow


@pytest.fixture
def client_json(tmp_path):
    path = tmp_path / "client.json"
    path.write_text(json.dumps({"installed": {
        "client_id": "test-client", "client_secret": "secret-client",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }}))
    path.chmod(0o600)
    return path


def _seed(tmp_path: Path) -> Path:
    path = tmp_path / "seed.json"
    path.write_text(json.dumps(SEED))
    path.chmod(0o400)  # The runtime must work with a read-only injected seed.
    return path


def test_authorize_desktop_loopback_pkce_offline_private_token(tmp_path, client_json, flow_module):
    factory, flow = flow_module
    target = tmp_path / "private" / "token.json"
    authorize_gmail(client_secrets_path=client_json, token_path=target)
    factory.from_client_config.assert_called_once()
    assert factory.from_client_config.call_args.kwargs == {
        "scopes": list(GMAIL_SCOPES), "autogenerate_code_verifier": True,
    }
    kwargs = flow.run_local_server.call_args.kwargs
    assert (kwargs["host"], kwargs["bind_addr"], kwargs["port"]) == ("127.0.0.1", "127.0.0.1", 0)
    assert kwargs["open_browser"] is True
    assert kwargs["authorization_prompt_message"] is None
    assert kwargs["access_type"] == "offline" and kwargs["prompt"] == "consent"
    assert kwargs["timeout_seconds"] == 180
    assert json.loads(target.read_bytes())["refresh_token"] == "secret-refresh"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert not list(target.parent.glob("*.tmp"))


def test_existing_token_requires_overwrite_before_opening_browser(tmp_path, client_json, flow_module):
    factory, _ = flow_module
    target = tmp_path / "token.json"
    target.write_text("existing")
    target.chmod(0o600)
    with pytest.raises(IdentityConfigError, match="--overwrite"):
        authorize_gmail(client_secrets_path=client_json, token_path=target)
    assert target.read_text() == "existing"
    factory.from_client_config.assert_not_called()
    authorize_gmail(client_secrets_path=client_json, token_path=target, overwrite=True)
    assert json.loads(target.read_bytes())["type"] == "authorized_user"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory", "public-directory", "project", "relative"])
def test_unsafe_output_fails_before_oauth(tmp_path, client_json, flow_module, kind):
    factory, _ = flow_module
    target = tmp_path / "token.json"
    if kind == "symlink":
        target.symlink_to(tmp_path / "missing.json")
    elif kind == "hardlink":
        os.link(client_json, target)
    elif kind == "directory":
        target.mkdir()
    elif kind == "public-directory":
        target = tmp_path / "public" / "token.json"
        target.parent.mkdir(mode=0o755)
    elif kind == "project":
        (tmp_path / ".git").write_text("gitdir: /elsewhere")
    elif kind == "relative":
        target = Path("token.json")
    with pytest.raises(IdentityConfigError, match="private directory"):
        authorize_gmail(client_secrets_path=client_json, token_path=target, overwrite=True)
    factory.from_client_config.assert_not_called()


@pytest.mark.parametrize("field,value", [("token_uri", "https://attacker.invalid/token"), ("auth_uri", "http://accounts.google.com/o/oauth2/auth")])
def test_untrusted_oauth_endpoints_are_rejected(tmp_path, client_json, flow_module, field, value):
    data = json.loads(client_json.read_bytes())
    data["installed"][field] = value
    client_json.write_text(json.dumps(data))
    with pytest.raises(IdentityConfigError, match="Desktop app"):
        authorize_gmail(client_secrets_path=client_json, token_path=tmp_path / "token.json")
    flow_module[0].from_client_config.assert_not_called()


def test_web_client_is_rejected(tmp_path, client_json, flow_module):
    config = json.loads(client_json.read_bytes())
    config["web"] = config.pop("installed")
    client_json.write_text(json.dumps(config))
    with pytest.raises(IdentityConfigError, match="Desktop app"):
        authorize_gmail(client_secrets_path=client_json, token_path=tmp_path / "token.json")
    flow_module[0].from_client_config.assert_not_called()


def test_callback_exception_and_library_logs_do_not_expose_secrets(tmp_path, client_json, flow_module, caplog):
    _, flow = flow_module
    def failed(**kwargs):
        logging.getLogger("oauthlib").critical("secret-credential-value")
        raise RuntimeError("secret-credential-value code=secret-code")
    flow.run_local_server.side_effect = failed
    old_level = logging.root.manager.disable
    target = tmp_path / "token.json"
    with pytest.raises(IdentityConfigError) as error:
        authorize_gmail(client_secrets_path=client_json, token_path=target)
    assert "secret-credential" not in str(error.value)
    assert "secret-credential" not in caplog.text
    assert error.value.__suppress_context__
    assert logging.root.manager.disable == old_level
    assert not target.exists()


@pytest.mark.parametrize("failure", ["no-refresh", "partial-grant", "missing-scope"])
def test_incomplete_consent_does_not_save_token(tmp_path, client_json, flow_module, failure):
    credential = flow_module[1].run_local_server.return_value
    if failure == "no-refresh":
        credential.refresh_token = None
    elif failure == "partial-grant":
        credential.granted_scopes = [GMAIL_SCOPES[0]]
    else:
        credential.data["scopes"] = [GMAIL_SCOPES[0]]
    target = tmp_path / "token.json"
    with pytest.raises(IdentityConfigError, match="required scopes"):
        authorize_gmail(client_secrets_path=client_json, token_path=target)
    assert not target.exists()


def test_atomic_failure_preserves_existing_token(tmp_path, client_json, flow_module, monkeypatch):
    target = tmp_path / "token.json"
    target.write_text("old-token")
    target.chmod(0o600)
    def fail(*args, **kwargs):
        raise OSError("secret-sensitive-filesystem-value")
    monkeypatch.setattr("aliaster.gmail_oauth.os.replace", fail)
    with pytest.raises(IdentityConfigError) as error:
        authorize_gmail(client_secrets_path=client_json, token_path=target, overwrite=True)
    assert "secret-sensitive" not in str(error.value)
    assert target.read_text() == "old-token"
    assert not list(tmp_path.glob("*.tmp"))


def test_consent_race_does_not_clobber_new_output(tmp_path, client_json, flow_module):
    target = tmp_path / "token.json"
    def race(**kwargs):
        target.write_text("other-writer")
        target.chmod(0o600)
        return Credentials(SEED)
    flow_module[1].run_local_server.side_effect = race
    with pytest.raises(IdentityConfigError, match="--overwrite"):
        authorize_gmail(client_secrets_path=client_json, token_path=target)
    assert target.read_text() == "other-writer"


def test_cli_reports_no_credentials(tmp_path, client_json, flow_module):
    target = tmp_path / "token.json"
    result = CliRunner().invoke(app, ["--client-secrets", str(client_json), "--token", str(target)])
    assert result.exit_code == 0, result.output
    assert "authorization complete" in result.output
    assert "secret-" not in result.output


def test_refresh_cache_persists_rotation_and_leaves_readonly_seed_unchanged(tmp_path, credentials_module):
    seed = _seed(tmp_path)
    before = seed.read_bytes()
    cache = tmp_path / "runtime" / "refresh.json"
    creds = _credentials_from_file(seed, refresh_cache_path=cache)
    # Models an SDK-triggered refresh in a long-running client, not just startup.
    headers = {}
    creds.before_request(object(), "GET", "https://gmail.invalid", headers)
    assert headers["authorization"] == "Bearer secret-new-access"
    assert seed.read_bytes() == before
    assert stat.S_IMODE(seed.stat().st_mode) == 0o400
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600
    saved = json.loads(cache.read_bytes())
    assert saved["seed_sha256"] == hashlib.sha256(before).hexdigest()
    assert saved["credentials"]["refresh_token"] == "secret-rotated-refresh"
    loaded = _credentials_from_file(seed, refresh_cache_path=cache)
    assert loaded.token == "secret-new-access"
    assert loaded.refresh_token == "secret-rotated-refresh"


def test_unconfigured_cache_never_writes_injected_file(tmp_path, credentials_module):
    seed = _seed(tmp_path)
    before = seed.read_bytes()
    creds = _credentials_from_file(seed)
    creds.refresh(object())
    assert seed.read_bytes() == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["seed.json"]


def test_changed_seed_invalidates_old_cache(tmp_path, credentials_module):
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    creds = _credentials_from_file(seed, refresh_cache_path=cache)
    creds.refresh(object())
    seed.chmod(0o600)
    changed = dict(SEED, refresh_token="new-account-refresh")
    seed.write_text(json.dumps(changed))
    newer = _credentials_from_file(seed, refresh_cache_path=cache)
    assert newer.refresh_token == "new-account-refresh"
    with pytest.raises(IdentityConfigError, match="seed changed"):
        creds.refresh(object())


def test_two_clients_cannot_overwrite_each_others_refresh(tmp_path, credentials_module):
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    first = _credentials_from_file(seed, refresh_cache_path=cache)
    second = _credentials_from_file(seed, refresh_cache_path=cache)
    first.refresh(object())
    saved = cache.read_bytes()
    with pytest.raises(IdentityConfigError, match="cache changed"):
        second.refresh(object())
    assert Credentials.refresh_calls == 1  # Fail before refreshing stale credentials.
    assert cache.read_bytes() == saved


@pytest.mark.parametrize("kind", ["same-seed", "symlink", "public-file", "wrong-client", "invalid-json"])
def test_unsafe_or_corrupt_cache_fails_closed(tmp_path, credentials_module, kind):
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    if kind == "same-seed":
        cache = seed
    elif kind == "symlink":
        cache.symlink_to(tmp_path / "missing")
    elif kind == "public-file":
        cache.write_text("{}")
        cache.chmod(0o644)
    else:
        body = {
            "seed_sha256": hashlib.sha256(seed.read_bytes()).hexdigest(),
            "credentials": dict(SEED, client_id="wrong-client"),
        }
        cache.write_text("not json" if kind == "invalid-json" else json.dumps(body))
        cache.chmod(0o600)
    with pytest.raises(IdentityConfigError):
        _credentials_from_file(seed, refresh_cache_path=cache)


def test_refresh_failure_does_not_replace_cache_or_leak_error(tmp_path, credentials_module, monkeypatch):
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    creds = _credentials_from_file(seed, refresh_cache_path=cache)
    def fail(self, request):
        raise RuntimeError("secret-refresh-provider-error")
    monkeypatch.setattr(Credentials, "refresh", fail)
    with pytest.raises(IdentityConfigError) as error:
        creds.refresh(object())
    assert "secret-refresh-provider" not in str(error.value)
    assert not cache.exists()


def test_real_google_credentials_sdk_hook_can_persist_without_network(tmp_path, monkeypatch):
    module = pytest.importorskip("google.oauth2.credentials")
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    def fake_refresh(self, request):
        self.token = "new-sdk-access"
    monkeypatch.setattr(module.Credentials, "refresh", fake_refresh)
    creds = _credentials_from_file(seed, refresh_cache_path=cache)
    headers = {}
    creds.before_request(object(), "GET", "https://gmail.invalid", headers)
    assert headers["authorization"] == "Bearer new-sdk-access"
    assert json.loads(cache.read_bytes())["credentials"]["token"] == "new-sdk-access"


@pytest.mark.parametrize("entrypoint", ["seed", "refresh", "client"])
def test_fifo_credentials_fail_without_waiting_for_a_writer(tmp_path, entrypoint):
    fifo = tmp_path / "secret-token-path.fifo"
    os.mkfifo(fifo, 0o600)
    script = """
from pathlib import Path
import sys
from aliaster.exceptions import IdentityConfigError
from aliaster.gmail_live import load_live_gmail_credentials
from aliaster.gmail_oauth import RefreshCache, authorize_gmail
path = Path(sys.argv[1])
try:
    if sys.argv[2] == 'seed':
        load_live_gmail_credentials(workspace=None, environ={'GMAIL_OAUTH_TOKEN_PATH': str(path)})
    elif sys.argv[2] == 'client':
        authorize_gmail(client_secrets_path=path, token_path=path.parent / 'token.json')
    else:
        cache = RefreshCache(path=path.parent / 'refresh.json', seed_path=path, seed_bytes=b'{}')
        cache.load({})
        cache.refresh(None, lambda request: sys.exit(3), None)
except IdentityConfigError as error:
    print(str(error))
else:
    sys.exit(2)
"""
    # A process timeout makes this a finite regression test even if a future
    # implementation accidentally restores blocking open() on FIFO input.
    result = subprocess.run(
        [sys.executable, "-c", script, str(fifo), entrypoint],
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert (
        "readable regular file" in result.stdout
        or "not a regular file" in result.stdout
    )
    assert "secret-token-path" not in result.stdout + result.stderr


@pytest.mark.parametrize("entrypoint", ["seed", "refresh", "client"])
def test_oversized_credentials_fail_before_loading_or_refreshing(tmp_path, credentials_module, flow_module, entrypoint):
    seed = _seed(tmp_path)
    cache = tmp_path / "refresh.json"
    creds = _credentials_from_file(seed, refresh_cache_path=cache)
    seed.chmod(0o600)
    with seed.open("wb") as stream:
        stream.truncate(CREDENTIAL_FILE_MAX_BYTES + 1)
    with pytest.raises(IdentityConfigError, match="no larger than 1 MiB"):
        if entrypoint == "seed":
            _credentials_from_file(seed)
        elif entrypoint == "refresh":
            creds.refresh(object())
        else:
            authorize_gmail(client_secrets_path=seed, token_path=tmp_path / "token.json")
    assert Credentials.refresh_calls == 0
    flow_module[0].from_client_config.assert_not_called()
    assert not cache.exists()


def test_seed_reader_preserves_readonly_symlinked_host_injection(tmp_path):
    seed = _seed(tmp_path)
    link = tmp_path / "injected.json"
    link.symlink_to(seed)
    assert read_credential_file(link) == seed.read_bytes()


def test_seed_reader_rechecks_open_descriptor_type(tmp_path, monkeypatch):
    import aliaster.gmail_oauth as oauth

    seed = _seed(tmp_path)
    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # The path is a regular file, but the object actually opened is not.
        # Only fstat on the opened fd can catch that replacement.
        monkeypatch.setattr(oauth.os, "open", lambda *args, **kwargs: os.dup(directory_fd))
        with pytest.raises(IdentityConfigError, match="readable regular file"):
            read_credential_file(seed)
    finally:
        os.close(directory_fd)


def test_credential_read_error_hides_original_os_error_and_path(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("secret-access-token and secret-filesystem-path")
    monkeypatch.setattr("aliaster.gmail_oauth.os.open", fail)
    with pytest.raises(IdentityConfigError) as error:
        read_credential_file(tmp_path / "secret-input-token.json")
    rendered = "".join(traceback.format_exception(error.value))
    assert "secret-access-token" not in rendered
    assert "secret-filesystem-path" not in rendered
    assert error.value.__cause__ is None and error.value.__suppress_context__


def test_cache_path_resolution_failure_is_sanitized(tmp_path, monkeypatch):
    from aliaster.gmail_oauth import RefreshCache

    def fail(*args, **kwargs):
        raise OSError("secret-access-token and secret-filesystem-path")
    monkeypatch.setattr(Path, "resolve", fail)
    with pytest.raises(IdentityConfigError) as error:
        RefreshCache(path=tmp_path / "cache.json", seed_path=tmp_path / "seed.json", seed_bytes=b"{}")
    rendered = "".join(traceback.format_exception(error.value))
    assert "secret-access-token" not in rendered
    assert "secret-filesystem-path" not in rendered
    assert error.value.__cause__ is None and error.value.__suppress_context__
